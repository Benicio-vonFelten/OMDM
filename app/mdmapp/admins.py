"""Admin users (roles, 2FA reset, password reset) and API tokens (read-only, or read + everyday device actions)."""
import base64
import hashlib
import io
import re
import secrets
import time

import qrcode
import qrcode.image.svg
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import compliance, config, db, roles, security, ui, winpolicy
from .more import compliant, dname
from .web import MESSAGES, _osstatus, admin_ctx, admin_post, app, back, page

MESSAGES.update({"adminsaved": "Saved.", "admindeleted": "Admin deleted.", "tokendeleted": "Token deleted.",
                 "lastadmin": "There must always be at least one admin.", "notself": "You can't do that to your own account."})
USER_RE = re.compile(r"^[\w.@+\-]{1,64}$")
TOKEN_PREFIX = "mdmapi_"


def _need_admin(sess):
    if sess.get("role") != "admin":
        raise HTTPException(403, f"Your role ({sess.get('role')}) can't do this - ask an admin.")


def _qr(uri):
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


def _secret_page(request, sess, title, username, password=None, totp=None):
    ctx = {"title": title, "username": username, "password": password}
    if totp:
        uri = security.totp_uri(totp, username)
        ctx.update(qr=_qr(uri), totp=totp)
    resp = page(request, "admin_secret.html", sess, **ctx)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _admins():
    with db.conn() as c:
        return c.execute("""SELECT a.*, (SELECT COUNT(*) FROM passkeys p WHERE p.admin_id=a.id) AS npasskeys
                            FROM admins a ORDER BY username""").fetchall()


@app.get("/admin/admins", response_class=HTMLResponse)
def admins_page(request: Request):
    ip, sess = admin_ctx(request)
    _need_admin(sess)
    with db.conn() as c:
        tokens = c.execute("SELECT * FROM api_tokens ORDER BY created DESC").fetchall()
    from . import windows
    return page(request, "admins.html", sess, admins=_admins(), roles=roles.ROLES, tokens=tokens, now=time.time(),
                win=windows.settings(), win_host=windows.win_host(), winmeta=winpolicy.meta(),
                apns_topic=config.get().topic, apns_until=(config.get().apns_not_after or "")[:10],
                apns_error=db.get_setting("apns_error", "") or "")


@app.post("/admin/admins", response_class=HTMLResponse)
async def admin_create(request: Request):
    ip, sess, form = await admin_post(request)
    user = str(form.get("username", "")).strip()
    role = str(form.get("role", ""))
    if not USER_RE.match(user) or role not in roles.ROLES:
        return page(request, "admins.html", sess, admins=_admins(), roles=roles.ROLES, tokens=[], now=time.time(),
                    error="Username: letters, numbers and . _ @ + - (max 64), and pick a role.")
    pw, totp = secrets.token_urlsafe(15), security.new_totp_secret()
    with db.conn() as c:
        if c.execute("SELECT 1 FROM admins WHERE username=?", (user,)).fetchone():
            return page(request, "admins.html", sess, admins=_admins(), roles=roles.ROLES, tokens=[], now=time.time(),
                        error="This username exists already.")
        c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created, role) VALUES (?,?,?,?,?)",
                  (user, security.hash_password(pw), totp, time.time(), role))
    db.audit(sess["username"], ip, "admin-create", user, role)
    return _secret_page(request, sess, "New admin created", user, pw, totp)


def _target(c, aid, sess):
    row = c.execute("SELECT * FROM admins WHERE id=?", (aid,)).fetchone()
    if not row:
        raise HTTPException(404)
    return row


def _admin_count(c):
    return c.execute("SELECT COUNT(*) FROM admins WHERE role='admin'").fetchone()[0]


@app.post("/admin/admins/{aid}/{what}", response_class=HTMLResponse)
async def admin_change(request: Request, aid: int, what: str):
    ip, sess, form = await admin_post(request)
    with db.tx() as c:
        row = _target(c, aid, sess)
        own = row["id"] == sess["admin_id"]
        if what == "role":
            role = str(form.get("role", ""))
            if role not in roles.ROLES:
                raise HTTPException(400)
            if own:
                return back("/admin/admins", "notself")
            if row["role"] == "admin" and role != "admin" and _admin_count(c) <= 1:
                return back("/admin/admins", "lastadmin")
            c.execute("UPDATE admins SET role=? WHERE id=?", (role, aid))
            c.execute("DELETE FROM sessions WHERE admin_id=?", (aid,))      # new role from the next login
            detail = role
        elif what == "delete":
            if own:
                return back("/admin/admins", "notself")
            if row["role"] == "admin" and _admin_count(c) <= 1:
                return back("/admin/admins", "lastadmin")
            for t in ("sessions", "passkeys"):
                c.execute(f"DELETE FROM {t} WHERE admin_id=?", (aid,))
            c.execute("DELETE FROM admins WHERE id=?", (aid,))
            detail = ""
        elif what in ("reset-2fa", "reset-password"):
            if own:
                return back("/admin/admins", "notself")
            pw = totp = None
            if what == "reset-2fa":
                totp = security.new_totp_secret()
                c.execute("UPDATE admins SET totp_secret=?, totp_last_step=0, passkey_only=0 WHERE id=?", (totp, aid))
            else:
                pw = secrets.token_urlsafe(15)
                c.execute("UPDATE admins SET pw_hash=? WHERE id=?", (security.hash_password(pw), aid))
            c.execute("DELETE FROM sessions WHERE admin_id=?", (aid,))
            detail = ""
        else:
            raise HTTPException(404)
    db.audit(sess["username"], ip, f"admin-{what}", row["username"], detail)
    if what in ("reset-2fa", "reset-password"):
        return _secret_page(request, sess, "2FA reset" if totp else "Password reset", row["username"], pw, totp)
    return back("/admin/admins", "admindeleted" if what == "delete" else "adminsaved")


# ---------------- API tokens ----------------
def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


@app.post("/admin/tokens", response_class=HTMLResponse)
async def token_create(request: Request):
    ip, sess, form = await admin_post(request)
    name = str(form.get("name", "")).strip()[:60] or "API token"
    try:
        days = int(form.get("days", "365"))
    except ValueError:
        days = 365
    expires = time.time() + days * 86400 if days > 0 else None
    scope = "actions" if form.get("scope") == "actions" else "read"
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    with db.conn() as c:
        c.execute("""INSERT INTO api_tokens (name, token_hash, prefix, created_by, created, expires, scope)
                     VALUES (?,?,?,?,?,?,?)""", (name, _hash(token), token[:12], sess["username"], time.time(), expires, scope))
    db.audit(sess["username"], ip, "token-create", name,
             f"{scope}, " + (f"expires in {days} days" if expires else "no expiry"))
    resp = page(request, "token_secret.html", sess, tname=name, token=token, base=config.get().base_url)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/admin/tokens/{tid}/delete")
async def token_delete(request: Request, tid: int):
    ip, sess, form = await admin_post(request)
    with db.conn() as c:
        row = c.execute("SELECT name FROM api_tokens WHERE id=?", (tid,)).fetchone()
        c.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
    if row:
        db.audit(sess["username"], ip, "token-delete", row["name"], "")
    return back("/admin/admins", "tokendeleted")


def api_auth(request: Request, scope="read"):
    """Bearer token, only from the admin networks (like the web admin). scope "actions" needs an actions token."""
    ip = security.client_ip(request)
    if not security.is_admin_net(ip):
        raise HTTPException(404)
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer ") or len(auth) > 200:
        raise HTTPException(401)
    token = auth[7:].strip()
    now = time.time()
    with db.conn() as c:
        row = c.execute("SELECT * FROM api_tokens WHERE token_hash=?", (_hash(token),)).fetchone()
        if not row or (row["expires"] and row["expires"] < now):
            raise HTTPException(401)
        if scope == "actions" and (row["scope"] or "read") != "actions":
            raise HTTPException(403, "this token is read-only")
        if not row["last_used"] or now - row["last_used"] > 60:
            c.execute("UPDATE api_tokens SET last_used=?, last_ip=? WHERE id=?", (now, ip, row["id"]))
    return row


def _device_json(d, cfg):
    sec = db.jload(d["security"], {}) or {}
    geo = db.jload(d["geo"], {}) or {}
    o = _osstatus(d) or {}
    comp = compliant(d, cfg)
    ios = d["platform"] == "ios"
    return {"udid": d["udid"], "label": d["label"], "name": d["name"], "display_name": dname(d),
            "platform": d["platform"] or "macos", "model": d["model"], "serial": d["serial"],
            "os_version": d["os_version"], "os_status": o.get("state"), "os_latest": o.get("latest"),
            "status": d["status"], "state": ui.state(d)[0], "last_seen": d["last_seen"], "enrolled_at": d["enrolled_at"],
            "last_inventory": d["last_inventory"], "public_ip": d["public_ip"], "location": geo or None,
            "encrypted": (str(sec.get("bitlocker", "")).lower() in ("1", "true") if d["platform"] == "windows" else
                          bool(sec.get("PasscodePresent")) if ios else bool(sec.get("FDE_Enabled"))) if sec else None,
            "compliant": None if comp is None else not comp, "compliance_issues": comp or []}


def _nocache(data, status=200):
    return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/devices")
def api_devices(request: Request):
    api_auth(request)
    cfg = compliance.settings()
    with db.conn() as c:
        rows = c.execute("SELECT * FROM devices ORDER BY COALESCE(label, name)").fetchall()
    return _nocache({"devices": [_device_json(d, cfg) for d in rows]})


@app.get("/api/v1/devices/{udid}")
def api_device(request: Request, udid: str):
    api_auth(request)
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (udid,)).fetchone()
    if not d:
        raise HTTPException(404)
    out = _device_json(d, compliance.settings())
    out["apps"] = db.jload(d["apps"], []) or []
    out["profiles"] = db.jload(d["profiles"], []) or []
    from .web import bluetooth_last, has_cellular
    info = db.jload(d["info"], {}) or {}
    if (d["platform"] or "") == "ios" and has_cellular(d):
        out["data_roaming"] = info.get("DataRoamingEnabled")
        out["personal_hotspot"] = info.get("PersonalHotspotEnabled")
    with db.conn() as c:
        if (d["platform"] or "macos") in ("macos", "ios"):
            out["bluetooth_last_set"] = bluetooth_last(c, udid)
        out["commands"] = [{"id": r["uuid"], "type": r["request_type"], "summary": r["summary"], "status": r["status"],
                            "by": r["created_by"], "created": r["created"], "updated": r["updated"]}
                           for r in c.execute("SELECT * FROM commands WHERE udid=? ORDER BY created DESC LIMIT 20", (udid,))]
    return _nocache(out)


@app.get("/api/v1/apps")
def api_apps(request: Request):
    api_auth(request)
    from .more import _app_index
    return _nocache({"apps": [{"id": e["id"], "name": e["name"], "devices": len(e["devices"]),
                               "versions": dict(e["versions"])} for e in _app_index().values()]})


# ---------------- API: everyday device actions (actions tokens only) ----------------
# Erase, unenroll and remove stay in the web interface (typed device name + fresh 2FA code).
API_ACTIONS = {"refresh", "lock", "unlock", "restart", "shutdown", "cancel", "roaming-on", "roaming-off",
               "hotspot-on", "hotspot-off", "bluetooth-on", "bluetooth-off"}


@app.post("/api/v1/devices/{udid}/actions/{action}")
async def api_device_action(request: Request, udid: str, action: str):
    tok = api_auth(request, "actions")
    if action not in API_ACTIONS:
        raise HTTPException(404)
    try:
        body = await request.json() if int(request.headers.get("content-length") or 0) else {}
    except ValueError:
        raise HTTPException(400, "body must be JSON")
    if not isinstance(body, dict) or len(str(body)) > 2000:
        raise HTTPException(400, "body must be a small JSON object")
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(_api_action, request, tok, udid, action, body)


def _api_action(request, tok, udid, action, body):
    from . import windows
    from .web import ActionError, build_items, send_items
    ip = security.client_ip(request)
    who = f"api:{tok['name']}"
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (udid,)).fetchone()
    if not d or d["status"] == "removed":
        raise HTTPException(404)
    if d["status"] != "approved" and action != "refresh":
        return _nocache({"error": "device is not approved yet"}, 409)
    form = {"ack": "1" if body.get("confirm") is True else "", "message": str(body.get("message") or "")[:200],
            "phone": str(body.get("phone") or "")[:40], "cmd": str(body.get("cmd") or "")[:64]}
    if action == "lock" and not form["ack"]:
        return _nocache({"error": 'locking needs {"confirm": true}'}, 400)
    if (d["platform"] or "") == "windows":
        try:
            summary = windows.actions_for(udid, action, form, who)
        except ValueError as e:
            return _nocache({"error": str(e) or "not supported on Windows"}, 409)
        db.audit(who, ip, f"windows-{action}", udid, "via API")
        return _nocache({"queued": True, "summary": summary})
    if action in ("unlock", "cancel"):
        return _nocache({"error": f"{action} is only for Windows PCs"}, 409)
    try:
        items, kind, need = build_items(action, form, d)
    except ActionError as e:
        return _nocache({"error": str(e)}, 409)
    ok, pushfail, pin = send_items(d, items, kind, need, who, ip)
    if not ok:
        return _nocache({"error": "device is not approved yet"}, 409)
    out = {"queued": True, "push": "failed - the device gets it at its next check-in" if pushfail else "sent"}
    if pin:
        out["pin"] = pin                                   # Mac lock: needed to unlock it again
    return _nocache(out)

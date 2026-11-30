"""First start without any admin: a one-time setup code is printed to the logs; whoever has it (and is on the LAN)
creates the first admin in the browser. Afterwards /setup is gone for good."""
import hashlib
import hmac
import secrets
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from . import db, security

MIN_PW = 10


def needed():
    with db.conn() as c:
        return c.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0


def new_code():
    """Called at startup while no admin exists; the code is shown only in the logs."""
    if not needed():
        return None
    code = "-".join(secrets.token_hex(3).upper() for _ in range(3))
    db.set_setting("setup_code", {"hash": hashlib.sha256(code.encode()).hexdigest(), "created": time.time()})
    print("\n" + "=" * 64 + f"\n  OMDM first start - open https://<your server>/setup from your LAN\n"
          f"  setup code: {code}\n" + "=" * 64 + "\n", flush=True)
    return code


def register(app, templates, page_plain):
    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request):
        ip = security.client_ip(request)
        if not security.is_admin_net(ip) or not needed():
            raise HTTPException(404)
        return page_plain(request, "setup.html", {"error": None})

    @app.post("/setup", response_class=HTMLResponse)
    async def setup_do(request: Request):
        ip = security.client_ip(request)
        if not security.is_admin_net(ip) or not needed():
            raise HTTPException(404)
        with db.conn() as c:
            if security.login_blocked(c, ip, "#setup"):
                raise HTTPException(429)
        form = await request.form()
        code = str(form.get("code", "")).strip().upper()
        user = str(form.get("username", "")).strip()
        pw = str(form.get("password", ""))
        org = str(form.get("org", "")).strip()[:60]
        saved = db.get_setting("setup_code", None) or {}
        ok = saved.get("hash") and hmac.compare_digest(hashlib.sha256(code.encode()).hexdigest(), saved["hash"])
        err = None
        if not ok:
            with db.conn() as c:
                security.record_failure(c, ip, "#setup")
            err = "Wrong setup code - see the app's log (docker compose logs app)."
        elif not user or len(user) > 64 or any(ch.isspace() for ch in user):
            err = "Choose a username without spaces."
        elif len(pw) < MIN_PW:
            err = f"The password needs at least {MIN_PW} characters."
        if err:
            return page_plain(request, "setup.html", {"error": err})
        totp = security.new_totp_secret()
        with db.tx() as c:
            if c.execute("SELECT COUNT(*) FROM admins").fetchone()[0]:
                raise HTTPException(404)
            c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created, role) VALUES (?,?,?,?,?)",
                      (user, security.hash_password(pw), totp, time.time(), "admin"))
            c.execute("DELETE FROM settings WHERE key='setup_code'")
        if org:
            db.set_setting("org_name", org)
        db.audit(user, ip, "setup", "-", "first admin created")
        from .admins import _qr
        resp = page_plain(request, "setup_done.html", {"qr": _qr(security.totp_uri(totp, user)), "totp": totp, "user": user})
        resp.headers["Cache-Control"] = "no-store"
        return resp

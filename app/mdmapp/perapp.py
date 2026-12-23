"""Per-App VPN wizard for iPhone/iPad: pick a device, a VPN and the apps - one button installs the VPN profile if it is
missing and connects the apps to it. The VPN is any library profile with a com.apple.vpn.managed.applayer payload; what
ties an app to it is the payload's VPNUUID in the app's attributes."""
import plistlib
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import commands, db, managedapps, nanomdm
from .web import (_lib_payload, _lib_profile, admin_ctx, admin_post, app, dname, enqueue, page, plat_ok, pop_flash,
                  profiles_run, put_flash)

APPLAYER = "com.apple.vpn.managed.applayer"
SAFARI = "com.apple.mobilesafari"            # cannot be connected as an app: the profile's SafariDomains decide
OPEN = ("queued", "NotNow")                  # command states: the device has not carried it out yet


def vpn_of(row):
    """The Per-App VPN of a library profile, or None. {id, name, title, uuid, app, starts}"""
    if row["ptype"] != "custom" or not plat_ok(row["platform"], "ios"):
        return None
    try:
        content = plistlib.loads(_lib_payload(row)).get("PayloadContent") or []
    except Exception:
        return None
    for item in content:
        if isinstance(item, dict) and item.get("PayloadType") == APPLAYER and isinstance(item.get("VPNUUID"), str):
            vpn = item.get("VPN") if isinstance(item.get("VPN"), dict) else item.get("IKEv2") or {}
            return {"id": row["id"], "name": row["name"], "title": str(item.get("UserDefinedName") or row["name"])[:120],
                    "uuid": item["VPNUUID"], "app": str(item.get("VPNSubType") or "")[:200],
                    # iOS 27 ignores OnDemandMatchAppEnabled unless OnDemandEnabled is set too
                    "starts": bool(item.get("OnDemandMatchAppEnabled", True) and vpn.get("OnDemandEnabled"))}
    return None


def vpns():
    with db.conn() as c:
        rows = c.execute("SELECT * FROM config_profiles ORDER BY name").fetchall()
    return [v for v in map(vpn_of, rows) if v]


def _devices():
    with db.conn() as c:
        return sorted(c.execute("SELECT * FROM devices WHERE status='approved' AND platform='ios'").fetchall(),
                      key=lambda d: dname(d).lower())


def _pick(udid):
    d = next((d for d in _devices() if d["udid"] == udid), None)
    if not d:
        raise HTTPException(404)
    return d


def _apps(d):
    """bundle ID -> name, as last reported by the device."""
    return {a["id"]: a.get("name") or a["id"] for a in db.jload(d["apps"], []) or [] if a.get("id")}


def profile_state(c, d, prof):
    """Is the current version of this library profile on the device? 'on', 'sending', 'failed' or 'missing'"""
    last = c.execute("""SELECT p.action, p.created, cm.status, cm.updated FROM profile_deployments p LEFT JOIN commands cm
                        ON cm.uuid=p.command_uuid WHERE p.profile_id=? AND p.udid=? ORDER BY p.created DESC LIMIT 1""",
                     (prof["id"], d["udid"])).fetchone()
    if not last or last["action"] != "install" or last["created"] < (prof["updated"] or prof["created"]):
        return "missing"
    if last["status"] in OPEN:
        return "sending"
    if last["status"] != "Acknowledged":
        return "failed"
    there = prof["identifier"] in {p.get("id") for p in db.jload(d["profiles"], []) or []}
    # the profile list is read again a little after the device confirmed; until then the confirmation counts
    return "on" if there or (last["updated"] or 0) > (d["last_inventory"] or 0) else "missing"


def describe(r, names):
    """managed_apps row (joined with its command) -> (css class, text, hint, still open?). names: VPNUUID -> VPN name"""
    state, want, has = r["state"], r["want"], r["vpnuuid"]
    if r["cstatus"] in ("failed", "Error", "CommandFormatError"):
        return "bad", "Failed", r["cerror"] or "The device refused the request.", False
    if state == managedapps.REQUESTED:
        if r["cstatus"] == "NotNow":
            return "wait", "Device is locked", "The request appears once the device is unlocked.", True
        return "wait", "Sent", "Waiting for the device to answer.", True
    if state in managedapps.ASKING:
        return "wait", "Waiting for the user", "Unlock the device and accept the request to manage this app.", True
    if state in managedapps.WAITING:
        return "wait", "In progress", state, True
    if state in managedapps.DECLINED:
        return "bad", "Declined on the device", "Tick the app and connect it again to ask once more.", False
    if state not in managedapps.MANAGED:
        return "bad", "Not managed", "Tick the app and connect it again.", False
    if has is None or (want is not None and has != want and r["cstatus"] in OPEN):
        return "wait", "Checking", "Reading which VPN the app uses.", True
    if want is not None and has != want:
        return "bad", "VPN not changed", "The device still has the old setting. Try again.", False
    if has:
        return "good", "Connected", names.get(has, "a VPN that is not in the library"), False
    return "off", "No VPN", "Uses the normal network.", False


def _status_ctx(d, listed):
    names, apps = {v["uuid"]: v["title"] for v in listed}, _apps(d)
    with db.conn() as c:
        rows = c.execute("""SELECT m.*, cm.status AS cstatus, cm.error AS cerror FROM managed_apps m
                            LEFT JOIN commands cm ON cm.uuid=m.command_uuid WHERE m.udid=?""", (d["udid"],)).fetchall()
        wanted = {r["want"] or r["vpnuuid"] for r in rows}
        # a question the device has not answered yet: the table is about to change even if no app is waiting
        asked = c.execute("""SELECT 1 FROM commands WHERE udid=? AND status IN ('queued','NotNow') AND created>? AND request_type
                             IN ('ManagedApplicationList','ManagedApplicationAttributes') LIMIT 1""",
                          (d["udid"], time.time() - 600)).fetchone()
        used = [dict(v, state=profile_state(c, d, _lib_profile(v["id"]))) for v in listed if v["uuid"] in wanted]
    out = []
    for r in rows:
        css, text, hint, is_open = describe(r, names)
        out.append({"id": r["bundle_id"], "name": apps.get(r["bundle_id"], r["bundle_id"]), "css": css, "text": text,
                    "hint": hint, "open": is_open, "vpn": bool(r["vpnuuid"]), "updated": r["updated"]})
    out.sort(key=lambda x: (not x["open"], x["css"] == "off", x["name"].lower()))
    return {"d": d, "rows": out, "used": used,
            "pending": bool(asked) or any(x["open"] for x in out) or any(v["state"] == "sending" for v in used)}


@app.get("/admin/perapp", response_class=HTMLResponse)
def perapp_page(request: Request, udid: str = "", vpn: int = 0):
    ip, sess = admin_ctx(request)
    devs, listed = _devices(), vpns()
    d = _pick(udid) if udid else (devs[0] if len(devs) == 1 else None)
    ctx = {"d": None, "rows": [], "used": [], "pending": False, "own": [], "apple": []}
    if d:
        ctx.update(_status_ctx(d, listed))
        connected = {r["id"]: r["hint"] for r in ctx["rows"] if r["css"] == "good"}
        hidden = {v["app"] for v in listed} | {SAFARI}         # an app cannot go through the tunnel it runs itself
        apps = sorted(({"id": k, "name": n, "now": connected.get(k)} for k, n in _apps(d).items() if k not in hidden),
                      key=lambda a: a["name"].lower())
        ctx["own"] = [a for a in apps if not a["id"].startswith("com.apple.")]
        ctx["apple"] = [a for a in apps if a["id"].startswith("com.apple.")]
        have = set(_apps(d))
        listed = [dict(v, lacks=v["app"] if v["app"] and "." in v["app"] and v["app"] not in have else None) for v in listed]
    chosen = vpn if vpn in {v["id"] for v in listed} else (listed[0]["id"] if len(listed) == 1 else None)
    return page(request, "perapp.html", sess, devs=devs, vpns=listed, chosen=chosen, result=pop_flash(sess, "perapp"), **ctx)


@app.get("/admin/perapp/status", response_class=HTMLResponse)
def perapp_status(request: Request, udid: str):
    """The status table alone: the page fetches it again while something is open."""
    ip, sess = admin_ctx(request)
    return page(request, "_perapp_status.html", sess, **_status_ctx(_pick(udid), vpns()))


@app.post("/admin/perapp/connect")
async def perapp_connect(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_connect, sess, ip, form)


@app.post("/admin/perapp/disconnect")
async def perapp_disconnect(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_disconnect, sess, ip, form)


@app.post("/admin/perapp/check")
async def perapp_check(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_check, sess, ip, form)


def _done(sess, d, vpn_id=0, **result):
    put_flash(sess, "perapp", {"error": None, "done": [], "skipped": [], "pushfail": False, **result})
    return RedirectResponse(f"/admin/perapp?udid={d['udid']}" + (f"&vpn={vpn_id}" if vpn_id else "") + "#managed", status_code=303)


def _request(sess, ip, d, bundle, name, uuid):
    """Asks for one app: takes it over if it is not managed yet, else only changes its VPN. -> push failed?"""
    now = time.time()
    with db.tx() as c:
        row = c.execute("SELECT state FROM managed_apps WHERE udid=? AND bundle_id=?", (d["udid"], bundle)).fetchone()
        managed = bool(row) and row["state"] in managedapps.MANAGED
        # stored before it is sent: the answer can be faster than this function
        c.execute("""INSERT INTO managed_apps (udid, bundle_id, state, want, updated) VALUES (?,?,?,?,?)
                     ON CONFLICT(udid, bundle_id) DO UPDATE SET state=excluded.state, want=excluded.want,
                     command_uuid=NULL, updated=excluded.updated""",
                  (d["udid"], bundle, row["state"] if managed else managedapps.REQUESTED, uuid, now))
    item = commands.app_vpn(bundle, name, uuid) if managed else commands.manage_app(bundle, name, uuid)
    cid, push_err = enqueue(d["udid"], *item, sess["username"])
    with db.conn() as c:
        c.execute("UPDATE managed_apps SET command_uuid=? WHERE udid=? AND bundle_id=? AND want=?", (cid, d["udid"], bundle, uuid))
    db.audit(sess["username"], ip, item[0], d["udid"], item[2])
    return bool(push_err)


def _connect(sess, ip, form):
    d = _pick(str(form.get("udid", "")))
    listed = vpns()
    v = next((v for v in listed if str(v["id"]) == str(form.get("vpn", ""))), None)
    apps = _apps(d)
    picked = list(dict.fromkeys(b for b in form.getlist("app") if b in apps and b != SAFARI))[:200]
    if not v:
        return _done(sess, d, error="Choose a VPN.")
    if not picked:
        return _done(sess, d, v["id"], error="Tick at least one app.")
    if v["app"] and "." in v["app"] and v["app"] not in apps:
        return _done(sess, d, v["id"], error=f"The app that runs this VPN ({v['app']}) is not on the device. Install it there first.")
    done, skipped, pushfail = [], [], False
    with db.conn() as c:
        state = profile_state(c, d, _lib_profile(v["id"]))
        same = {r["bundle_id"] for r in c.execute("SELECT * FROM managed_apps WHERE udid=? AND vpnuuid=?", (d["udid"], v["uuid"]))
                if r["state"] in managedapps.MANAGED and r["want"] in (None, v["uuid"])}
    if state in ("missing", "failed"):           # first: the apps are cut off if they are tied to a VPN that is not there
        res = profiles_run(sess["username"], ip, [v["id"]], [d["udid"]], False, "install")
        if res["skipped"]:
            return _done(sess, d, v["id"], error=f"The VPN profile was not sent, so no app was changed: {'; '.join(res['skipped'])}")
        done.append(f"VPN profile \"{v['name']}\"")
    for b in picked:
        if b == v["app"]:
            skipped.append(f"{apps[b]}: it runs this VPN itself")
        elif b in same:
            skipped.append(f"{apps[b]}: uses this VPN already")
        else:
            try:
                pushfail = _request(sess, ip, d, b, apps[b], v["uuid"]) or pushfail
                done.append(apps[b])
            except nanomdm.NanoError as e:
                skipped.append(f"{apps[b]}: {str(e)[:120]}")
    return _done(sess, d, v["id"], done=done, skipped=skipped, pushfail=pushfail)


def _disconnect(sess, ip, form):
    d, bundle = _pick(str(form.get("udid", ""))), str(form.get("app", ""))
    with db.conn() as c:
        row = c.execute("SELECT * FROM managed_apps WHERE udid=? AND bundle_id=?", (d["udid"], bundle)).fetchone()
    if not row or row["state"] not in managedapps.MANAGED:
        return _done(sess, d, error="This app is not managed on the device.")
    name = _apps(d).get(bundle, bundle)
    try:
        pushfail = _request(sess, ip, d, bundle, name, "")
    except nanomdm.NanoError as e:
        return _done(sess, d, error=str(e)[:200])
    return _done(sess, d, done=[f"{name}: back to the normal network"], pushfail=pushfail)


def _check(sess, ip, form):
    d = _pick(str(form.get("udid", "")))
    try:
        _, push_err = managedapps.check_now(d["udid"], enqueue, sess["username"])
    except nanomdm.NanoError as e:
        return _done(sess, d, error=str(e)[:200])
    return _done(sess, d, done=["Question about managed apps"], pushfail=bool(push_err))

"""Per-App VPN wizard for iPhone/iPad: pick a device, a VPN and the apps - one button installs the VPN profile if it is
missing and connects the apps to it. The VPN is any library profile with a com.apple.vpn.managed.applayer payload; what
ties an app to it is the payload's VPNUUID in the app's attributes. The Wi-Fi networks on which the VPN stays off are an
on-demand rule in the same payload, the websites that use it in Safari are its SafariDomains."""
import base64
import plistlib
import re
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import commands, db, managedapps, nanomdm, secretbox
from .web import (_deployed_udids, _lib_payload, _lib_profile, admin_ctx, admin_post, app, dname, enqueue, page, plat_ok,
                  pop_flash, profiles_run, put_flash)

APPLAYER = "com.apple.vpn.managed.applayer"
SAFARI = "com.apple.mobilesafari"            # cannot be connected as an app: the profile's SafariDomains decide
OPEN = ("queued", "NotNow")                  # command states: the device has not carried it out yet
MAX_WIFI = 50
MAX_SITES = 200                              # iOS 18.2 was reported to stop starting the VPN for other apps at 250 and more
SITE = re.compile(r"(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+(?=[a-z0-9-]*[a-z])[a-z0-9]([a-z0-9-]*[a-z0-9])?")


def _applayer(data):
    """profile -> (plist, its first Per-App VPN payload, the dictionary with that VPN's on-demand settings), or None"""
    try:
        profile = plistlib.loads(data)
        content = profile.get("PayloadContent") or []
    except Exception:
        return None
    for item in content:
        if isinstance(item, dict) and item.get("PayloadType") == APPLAYER and isinstance(item.get("VPNUUID"), str):
            return profile, item, next((item[k] for k in ("VPN", "IKEv2") if isinstance(item.get(k), dict)), {})
    return None


def _starts(item, vpn):
    # iOS 27 ignores OnDemandMatchAppEnabled unless OnDemandEnabled is set too
    return bool(item.get("OnDemandMatchAppEnabled", True) and vpn.get("OnDemandEnabled"))


def _rules(vpn):
    return vpn["OnDemandRules"] if isinstance(vpn.get("OnDemandRules"), list) else []


def _is_wifi_rule(rule):
    """Off on some Wi-Fi networks and no other condition: the rule this page shows and changes. All others stay as they are."""
    return (isinstance(rule, dict) and rule.get("Action") == "Disconnect" and rule.get("InterfaceTypeMatch", "WiFi") == "WiFi"
            and isinstance(rule.get("SSIDMatch"), list) and bool(rule["SSIDMatch"])
            and set(rule) <= {"Action", "InterfaceTypeMatch", "SSIDMatch"})


def _wifi_of(vpn):
    return list(dict.fromkeys(str(s) for r in _rules(vpn) if _is_wifi_rule(r) for s in r["SSIDMatch"]))


def with_wifi(data, ssids):
    """The profile with its VPN off on these Wi-Fi networks, and on no others. A Per-App VPN uses Disconnect rules only;
    while one matches, the connected apps go around the VPN instead of losing their network."""
    profile, _, vpn = _applayer(data)
    old = _rules(vpn)
    at = next((i for i, r in enumerate(old) if _is_wifi_rule(r)), 0)       # the first matching rule wins: keep the place
    rules = [r for r in old if not _is_wifi_rule(r)]
    if ssids:
        rules.insert(at, {"Action": "Disconnect", "InterfaceTypeMatch": "WiFi", "SSIDMatch": list(ssids)})
    if rules:
        vpn["OnDemandRules"] = rules
    else:
        vpn.pop("OnDemandRules", None)
    return plistlib.dumps(profile)


def _sites_of(item):
    found = item.get("SafariDomains")
    return list(dict.fromkeys(str(s) for s in found)) if isinstance(found, list) else []


def with_sites(data, sites):
    """The profile with its VPN used by Safari for these websites, and for no others."""
    profile, item, _ = _applayer(data)
    if sites:
        item["SafariDomains"] = list(sites)
    else:
        item.pop("SafariDomains", None)
    return plistlib.dumps(profile)


def _few(names):
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def keep_lists(old, new):
    """A new file for a VPN of the library -> (file, what it took over from the old one, as text). An export of the VPN app
    does not know the networks and websites set here; a file that has its own is left alone."""
    was, now = _applayer(old), _applayer(new)
    kept = []
    if was and now:
        ssids, sites = _wifi_of(was[2]), _sites_of(was[1])
        if ssids and _starts(*now[1:]) and not _rules(now[2]):
            new = with_wifi(new, ssids)
            kept.append(f"its VPN stays off on these Wi-Fi networks: {', '.join(ssids)}")
        if sites and "SafariDomains" not in now[1]:
            new = with_sites(new, sites)
            kept.append(f"Safari still uses its VPN for: {_few(sites)}")
    return new, "; ".join(kept)


def vpn_of(row):
    """The Per-App VPN of a library profile, or None. {id, name, title, uuid, app, starts, wifi, sites}"""
    if row["ptype"] != "custom" or not plat_ok(row["platform"], "ios"):
        return None
    try:
        found = _applayer(_lib_payload(row))
    except Exception:                        # cannot be decrypted
        return None
    if not found:
        return None
    _, item, vpn = found
    return {"id": row["id"], "name": row["name"], "title": str(item.get("UserDefinedName") or row["name"])[:120],
            "uuid": item["VPNUUID"], "app": str(item.get("VPNSubType") or "")[:200], "starts": _starts(item, vpn),
            "wifi": _wifi_of(vpn), "sites": _sites_of(item)}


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
    """Is the current version of this library profile on the device? 'on', 'sending', 'failed', 'outdated' or 'missing'"""
    last = c.execute("""SELECT p.action, p.created, cm.status, cm.updated FROM profile_deployments p LEFT JOIN commands cm
                        ON cm.uuid=p.command_uuid WHERE p.profile_id=? AND p.udid=? ORDER BY p.created DESC LIMIT 1""",
                     (prof["id"], d["udid"])).fetchone()
    if not last or last["action"] != "install":
        return "missing"
    if last["created"] < (prof["updated"] or prof["created"]):
        return "outdated"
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
        used = [dict(v, state=profile_state(c, d, _lib_profile(v["id"]))) for v in listed if v["uuid"] in wanted or v["sites"]]
    used = [v for v in used if v["uuid"] in wanted or v["state"] != "missing"]       # websites alone: only where it was sent
    out = []
    for r in rows:
        css, text, hint, is_open = describe(r, names)
        out.append({"id": r["bundle_id"], "name": apps.get(r["bundle_id"], r["bundle_id"]), "css": css, "text": text,
                    "hint": hint, "open": is_open, "vpn": bool(r["vpnuuid"]), "updated": r["updated"]})
    out += [{"id": SAFARI, "name": "Safari", "css": "good", "text": "Connected", "hint": f"{v['title']}, for {_few(v['sites'])}",
             "open": False, "vpn": False, "updated": None} for v in used if v["sites"] and v["state"] == "on"]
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
        listed = [dict(v, lacks=v["app"] if v["app"] and "." in v["app"] and v["app"] not in have else None,
                       on=len(_deployed_udids(v["id"]))) for v in listed]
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


@app.post("/admin/perapp/save")
async def perapp_save(request: Request):
    ip, sess, form = await admin_post(request)
    return await run_in_threadpool(_save, sess, ip, form)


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


def _lines(form, name):
    """The lines typed into a field, without blank ones and repeats, or None if the form does not have it"""
    field = form.get(name)
    if not isinstance(field, str):
        return None
    return list(dict.fromkeys(s for s in (line.strip() for line in re.split(r"\r\n|\r|\n", field)) if s))


def _site(typed):
    """A domain, or an address copied from the browser -> the domain, None if there is none in it"""
    s = re.split(r"[/?#]", typed.lower().split("://", 1)[-1], maxsplit=1)[0]
    s = re.sub(r":\d*$", "", s).strip(".")
    if len(s) > 253:
        return None
    try:
        s = s.encode("idna").decode()
    except UnicodeError:
        return None
    return s if len(s) <= 253 and SITE.fullmatch(s) else None


def _sites_form(form, v):
    """The websites typed for this VPN, one per line. Raises ValueError."""
    typed = _lines(form, f"safari-{v['id']}")
    if typed is None:
        return v["sites"]
    sites = []
    for s in typed:
        site = s if s in v["sites"] else _site(s)      # what the uploaded profile brought along may stay as it is
        if not site:
            raise ValueError(f"\"{s[:60]}\" is not the domain of a website. Write it like example.com, one per line.")
        sites.append(site)
    sites = list(dict.fromkeys(sites))
    if len(sites) > MAX_SITES and sites != v["sites"]:
        raise ValueError(f"{MAX_SITES} websites at most.")
    return sites


def _wifi_form(form, v):
    """The networks typed for this VPN, one per line. Raises ValueError."""
    ssids = _lines(form, f"wifi-{v['id']}")
    if ssids is None:
        return v["wifi"]
    for s in ssids:
        if len(s.encode()) > 32 or re.search(r"[\x00-\x1f\x7f]", s):
            raise ValueError(f"\"{s[:60]}\" cannot be the name of a Wi-Fi network (32 bytes at most, one name per line).")
    if len(ssids) > MAX_WIFI:
        raise ValueError(f"{MAX_WIFI} Wi-Fi networks at most.")
    if ssids and not v["starts"]:
        raise ValueError("This VPN does not start by itself, so Wi-Fi networks have no effect on it.")
    return ssids


def _save_lists(sess, ip, v, ssids, sites):
    """Puts the lists into the library profile and sends it to every device that has it. -> text for the page, not sent"""
    data, text = _lib_payload(_lib_profile(v["id"])), []
    if ssids != v["wifi"]:
        data = with_wifi(data, ssids)
        db.audit(sess["username"], ip, "perapp-wifi", v["name"], f"VPN off on: {', '.join(ssids) or '-'}")
        text.append(f"\"{v['title']}\" is off on these Wi-Fi networks: {', '.join(ssids)}." if ssids else
                    f"\"{v['title']}\" is used on every Wi-Fi network.")
    if sites != v["sites"]:
        data = with_sites(data, sites)
        db.audit(sess["username"], ip, "perapp-safari", v["name"], f"Safari uses the VPN for: {', '.join(sites) or '-'}")
        text.append(f"Safari uses \"{v['title']}\" for {_few(sites)}." if sites else f"Safari does not use \"{v['title']}\".")
    if not text:
        return None, []
    with db.conn() as c:
        c.execute("UPDATE config_profiles SET payload_enc=?, updated=? WHERE id=?",
                  (secretbox.seal(base64.b64encode(data).decode()), time.time(), v["id"]))
    res = {"done": [], "skipped": []}
    if _deployed_udids(v["id"]):             # removed and installed again: an update in place can keep the old rules
        res = profiles_run(sess["username"], ip, [v["id"]], [], False, "repush")
        if res["done"]:
            text.append(f"Sent to {len(res['done'])} device{'s' if len(res['done']) > 1 else ''}.")
    return " ".join(text), res["skipped"]


def _save(sess, ip, form):
    d = _pick(str(form.get("udid", "")))
    v = next((v for v in vpns() if str(v["id"]) == str(form.get("vpn", ""))), None)
    if not v:
        return _done(sess, d, error="Choose a VPN.")
    try:
        ssids, sites = _wifi_form(form, v), _sites_form(form, v)
    except ValueError as e:
        return _done(sess, d, v["id"], error=str(e))
    saved, skipped = _save_lists(sess, ip, v, ssids, sites)
    saved = saved or "Nothing was changed."
    if sites and d["udid"] not in _deployed_udids(v["id"]):
        saved += " This device does not have the VPN yet: press Connect to send it."
    return _done(sess, d, v["id"], saved=saved, skipped=skipped)


def _connect(sess, ip, form):
    d = _pick(str(form.get("udid", "")))
    listed = vpns()
    v = next((v for v in listed if str(v["id"]) == str(form.get("vpn", ""))), None)
    apps = _apps(d)
    picked = list(dict.fromkeys(b for b in form.getlist("app") if b in apps and b != SAFARI))[:200]
    if not v:
        return _done(sess, d, error="Choose a VPN.")
    try:                                         # typed, but "Save" not pressed: it counts
        ssids, sites = _wifi_form(form, v), _sites_form(form, v)
    except ValueError as e:
        return _done(sess, d, v["id"], error=str(e))
    if not picked and not sites:
        return _done(sess, d, v["id"], error="Tick at least one app or enter a website for Safari.")
    if v["app"] and "." in v["app"] and v["app"] not in apps:
        return _done(sess, d, v["id"], error=f"The app that runs this VPN ({v['app']}) is not on the device. Install it there first.")
    saved, skipped = _save_lists(sess, ip, v, ssids, sites)
    done, pushfail, prof = [], False, _lib_profile(v["id"])
    with db.conn() as c:
        state = profile_state(c, d, prof)
        same = {r["bundle_id"] for r in c.execute("SELECT * FROM managed_apps WHERE udid=? AND vpnuuid=?", (d["udid"], v["uuid"]))
                if r["state"] in managedapps.MANAGED and r["want"] in (None, v["uuid"])}
    if state in ("missing", "failed", "outdated"):   # first: the apps are cut off if they are tied to a VPN that is not there
        problem = None
        try:
            if state == "outdated":              # like _save_lists: the new version may have other on-demand rules
                enqueue(d["udid"], *commands.remove_profile(prof["identifier"])[:3], sess["username"])
            problem = "; ".join(profiles_run(sess["username"], ip, [v["id"]], [d["udid"]], False, "install")["skipped"])
        except nanomdm.NanoError as e:
            problem = str(e)[:120]
        if problem:
            return _done(sess, d, v["id"], saved=saved, error=f"The VPN profile was not sent, so no app was changed: {problem}")
        done.append(f"VPN profile \"{v['name']}\"")
    elif not picked and not saved:
        saved = f"This device has \"{v['title']}\" already."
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
    return _done(sess, d, v["id"], saved=saved, done=done, skipped=skipped, pushfail=pushfail)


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

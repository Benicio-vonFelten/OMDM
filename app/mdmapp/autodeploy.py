"""Opt-in: library items marked "auto" are installed on a device when it gets approved.
Off for every item by default - nothing is sent unless an admin ticks "Auto" on an item."""
import time

from fastapi import HTTPException, Request

from . import commands, db, nanomdm, windows, winpolicy
from .web import (PLATFORM_NAMES, ActionError, MESSAGES, Unsupported, _lib_payload, admin_post, app, back,
                  build_items, enqueue)

MESSAGES.update({"autosaved": "Saved - applies to devices approved from now on."})
KINDS = {"profile": "config_profiles", "wifi": "wifi_networks", "package": "packages"}


def items_for(d):
    """[(kind, id, name, items)] that apply to this device's platform."""
    plat = d["platform"] or "macos"
    out = []
    if plat == "windows":        # only Windows policy profiles; Wi-Fi and .pkg are Apple-only here
        with db.conn() as c:
            for p in c.execute("SELECT * FROM config_profiles WHERE auto_deploy=1 AND platform='windows' ORDER BY name"):
                out.append(("winprofile", p["id"], p["name"], winpolicy.items_of(_lib_payload(p))))
        return out
    with db.conn() as c:
        profs = c.execute("SELECT * FROM config_profiles WHERE auto_deploy=1 ORDER BY name").fetchall()
        nets = c.execute("SELECT id, name FROM wifi_networks WHERE auto_deploy=1 ORDER BY name").fetchall()
        pkgs = c.execute("SELECT id, name FROM packages WHERE auto_deploy=1 ORDER BY name").fetchall()
    for p in profs:
        if p["platform"] in ("all", plat):
            out.append(("profile", p["id"], p["name"], [commands.install_profile(_lib_payload(p), f"Profile: {p['name']}")]))
    for kind, rows, action, key in (("wifi", nets, "wifi", "network"), ("package", pkgs, "install", "package"),
                                    ):
        for r in rows:
            try:
                items, _, _ = build_items(action, {key: str(r["id"])}, d)
            except (Unsupported, ActionError):
                continue                     # e.g. Mac package for an iPhone
            out.append((kind, r["id"], r["name"], items))
    return out


def run(udid, admin, ip):
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (udid,)).fetchone()
    if not d or d["status"] != "approved":
        return []
    done = []
    for kind, iid, name, items in items_for(d):
        if kind == "winprofile":
            cid = windows.queue_policy(udid, name, items, f"{admin} (auto)")
            with db.conn() as c:
                c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                          (iid, udid, cid, "install", time.time()))
            db.audit(admin, ip, "auto-deploy", udid, f"Windows policies: {name}")
            done.append(name)
            continue
        for rt, cmd, summary in items:
            try:
                cid, _ = enqueue(udid, rt, cmd, summary, f"{admin} (auto)")
            except nanomdm.NanoError as e:
                db.audit(admin, ip, "auto-deploy FAILED", udid, f"{name}: {str(e)[:80]}")
                continue
            if kind == "profile":
                with db.conn() as c:
                    c.execute("INSERT INTO profile_deployments (profile_id, udid, command_uuid, action, created) VALUES (?,?,?,?,?)",
                              (iid, udid, cid, "install", time.time()))
            db.audit(admin, ip, "auto-deploy", udid, summary)
            done.append(name)
    return done


@app.post("/admin/auto/{kind}/{iid}")
async def set_auto(request: Request, kind: str, iid: int):
    ip, sess, form = await admin_post(request)
    if kind not in KINDS:
        raise HTTPException(404)
    on = 1 if form.get("on") == "1" else 0
    with db.conn() as c:
        row = c.execute(f"SELECT name FROM {KINDS[kind]} WHERE id=?", (iid,)).fetchone()
        if not row:
            raise HTTPException(404)
        c.execute(f"UPDATE {KINDS[kind]} SET auto_deploy=? WHERE id=?", (on, iid))
    db.audit(sess["username"], ip, "auto-deploy " + ("on" if on else "off"), row["name"], kind)
    back_to = str(form.get("back", ""))
    return back(back_to if back_to in ("/admin/profiles", "/admin/wifi", "/admin/packages") else "/admin/profiles", "autosaved")


def summary():
    with db.conn() as c:
        return [r[0] for r in c.execute("""SELECT name FROM config_profiles WHERE auto_deploy=1 UNION ALL
            SELECT name FROM wifi_networks WHERE auto_deploy=1 UNION ALL SELECT name FROM packages WHERE auto_deploy=1
            """)]


from .web import templates  # noqa: E402
templates.env.globals["auto_summary"] = summary

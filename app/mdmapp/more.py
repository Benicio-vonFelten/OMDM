"""Device labels, compliance, CSV export, app inventory, audit log filters, health page."""
import csv
import io
import os
import re
import shutil
import time
from collections import Counter
from datetime import datetime, timezone

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import compliance, config, db, nanomdm, osfeed, ui
from .web import HEARTBEAT, _osstatus, admin_ctx, admin_post, app, back, fmt_ts, page, templates, MESSAGES

MESSAGES.update({"labelsaved": "Label saved.", "rulessaved": "Compliance rules saved."})
LABEL_RE = re.compile(r"^[\w .\-]{0,60}$")


def dname(d):
    return (d["label"] if "label" in d.keys() and d["label"] else None) or d["name"] or d["serial"] or d["udid"]


def compliant(d, cfg=None):
    return compliance.check(d, _osstatus, cfg)


templates.env.globals["compliant"] = compliant


# ---------------- label (MDM-only name, the device keeps its own) ----------------
@app.post("/admin/label/{udid}")
async def set_label(request: Request, udid: str):
    ip, sess, form = await admin_post(request)
    label = str(form.get("label", "")).strip()
    if not LABEL_RE.match(label):
        raise HTTPException(400, "letters, numbers, space, . _ - (max 60)")
    with db.conn() as c:
        if not c.execute("UPDATE devices SET label=? WHERE udid=?", (label or None, udid)).rowcount:
            raise HTTPException(404)
    db.audit(sess["username"], ip, "label", udid, label or "(removed)")
    return back(f"/admin/devices/{udid}", "labelsaved")


# ---------------- CSV ----------------
def _cell(v):
    """Values starting with = + - @ would run as formulas in Excel/Numbers - prefix them."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def csv_response(name, header, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([_cell(x) for x in r])
    return Response(buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@app.get("/admin/export/devices.csv")
def export_devices(request: Request):
    ip, sess = admin_ctx(request)
    cfg = compliance.settings()
    with db.conn() as c:
        devices = c.execute("SELECT * FROM devices ORDER BY COALESCE(label, name)").fetchall()
    rows = []
    for d in devices:
        sec = db.jload(d["security"], {}) or {}
        geo = db.jload(d["geo"], {}) or {}
        o = _osstatus(d)
        comp = compliant(d, cfg)
        ios = d["platform"] == "ios"
        rows.append([d["label"] or "", d["name"] or "", {"ios": "iOS", "windows": "Windows"}.get(d["platform"], "macOS"), d["model"] or "", d["serial"] or "",
                     d["os_version"] or "", (o or {}).get("state", "unknown"), d["status"],
                     "unknown" if comp is None else ("yes" if not comp else "no: " + ", ".join(comp)),
                     ui.state(d)[1], fmt_ts(d["last_seen"]), fmt_ts(d["enrolled_at"]), d["public_ip"] or "",
                     ", ".join(x for x in (geo.get("city"), geo.get("country")) if x),
                     ("passcode " + ("set" if sec.get("PasscodePresent") else "none")) if ios and sec else
                     (("FileVault " + ("on" if sec.get("FDE_Enabled") else "off")) if sec else ""), d["udid"]])
    db.audit(sess["username"], ip, "export", "devices.csv", f"{len(rows)} devices")
    return csv_response("devices.csv", ["Label", "Device name", "Platform", "Model", "Serial", "OS", "OS status", "Status",
                                        "Compliant", "Last reported", "Last seen", "Enrolled", "Public IP", "Location",
                                        "Encryption", "UDID"], rows)


# ---------------- app inventory across devices ----------------
def _app_index():
    with db.conn() as c:
        devices = c.execute("SELECT udid, label, name, serial, platform, apps FROM devices WHERE status!='removed'").fetchall()
    apps = {}
    for d in devices:
        for a in db.jload(d["apps"], []) or []:
            key = a.get("id") or a.get("name") or "?"
            e = apps.setdefault(key, {"id": a.get("id") or "", "name": a.get("name") or key, "devices": [], "versions": Counter()})
            e["devices"].append((d, a.get("version") or ""))
            e["versions"][a.get("version") or "?"] += 1
    return apps


@app.get("/admin/apps", response_class=HTMLResponse)
def apps_page(request: Request, q: str = "", app_id: str = ""):
    ip, sess = admin_ctx(request)
    idx = _app_index()
    if app_id:
        e = idx.get(app_id)
        if not e:
            raise HTTPException(404)
        return page(request, "apps.html", sess, one=e, dname=dname)
    q = q.strip().lower()[:80]
    rows = sorted((e for e in idx.values() if not q or q in e["name"].lower() or q in e["id"].lower()),
                  key=lambda e: (-len(e["devices"]), e["name"].lower()))
    return page(request, "apps.html", sess, rows=rows[:500], total=len(rows), q=q)


@app.get("/admin/export/apps.csv")
def export_apps(request: Request):
    ip, sess = admin_ctx(request)
    rows = []
    for e in sorted(_app_index().values(), key=lambda e: e["name"].lower()):
        for d, v in e["devices"]:
            rows.append([e["name"], e["id"], v, dname(d), d["serial"] or "", d["udid"]])
    db.audit(sess["username"], ip, "export", "apps.csv", f"{len(rows)} rows")
    return csv_response("apps.csv", ["App", "Bundle ID", "Version", "Device", "Serial", "UDID"], rows)


# ---------------- compliance ----------------
@app.get("/admin/compliance", response_class=HTMLResponse)
def compliance_page(request: Request, tab: str = ""):
    ip, sess = admin_ctx(request)
    cfg = compliance.settings()
    with db.conn() as c:
        devices = c.execute("SELECT * FROM devices WHERE status='approved' ORDER BY COALESCE(label, name)").fetchall()
    res = [(d, compliant(d, cfg)) for d in devices]
    return page(request, "compliance.html", sess, cfg=cfg, rules=compliance.RULES, res=res, dname=dname, tab=tab)


@app.post("/admin/compliance")
async def compliance_save(request: Request):
    ip, sess, form = await admin_post(request)
    try:
        days = max(1, min(365, int(form.get("days", "7"))))
    except ValueError:
        days = 7
    rules = {k: form.get(f"rule_{k}") == "1" for k in compliance.RULES}
    db.set_setting("compliance", {"rules": rules, "days": days})
    db.audit(sess["username"], ip, "compliance-rules", "-", ", ".join(k for k, v in rules.items() if v) + f"; {days} days")
    return RedirectResponse("/admin/compliance?tab=rules&m=rulessaved", status_code=303)


# ---------------- audit log ----------------
def _audit_query(f):
    where, args = [], []
    if f.get("admin"):
        where.append("admin=?"); args.append(f["admin"])
    if f.get("action"):
        where.append("action=?"); args.append(f["action"])
    if f.get("q"):
        where.append("(target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')")
        like = "%" + re.sub(r"([%_\\])", r"\\\1", f["q"]) + "%"
        args += [like, like, like]
    for key, op in (("from", ">="), ("to", "<")):
        if f.get(key):
            try:
                t = time.mktime(time.strptime(f[key], "%Y-%m-%d")) + (86400 if key == "to" else 0)
                where.append(f"ts {op} ?"); args.append(t)
            except ValueError:
                pass
    return (" WHERE " + " AND ".join(where)) if where else "", args


def _audit_filters(request):
    qp = request.query_params
    return {k: (qp.get(k) or "").strip()[:100] for k in ("admin", "action", "q", "from", "to")}


@app.get("/admin/audit", response_class=HTMLResponse)
def audit_page2(request: Request, p: int = 1):
    ip, sess = admin_ctx(request)
    f = _audit_filters(request)
    w, args = _audit_query(f)
    p = max(1, min(p, 10000))
    with db.conn() as c:
        total = c.execute("SELECT COUNT(*) FROM audit" + w, args).fetchone()[0]
        rows = c.execute("SELECT * FROM audit" + w + " ORDER BY id DESC LIMIT 100 OFFSET ?", args + [(p - 1) * 100]).fetchall()
        admins = [r[0] for r in c.execute("SELECT DISTINCT admin FROM audit ORDER BY admin")]
        actions = [r[0] for r in c.execute("SELECT DISTINCT action FROM audit ORDER BY action")]
        names = {r["udid"]: dname(r) for r in c.execute("SELECT udid, label, name, serial FROM devices")}
    qs = "&".join(f"{k}={v}" for k, v in f.items() if v)
    return page(request, "audit.html", sess, rows=rows, f=f, admins=admins, actions=actions, total=total, p=p,
                pages=max(1, (total + 99) // 100), qs=qs, names=names)


@app.get("/admin/export/audit.csv")
def export_audit(request: Request):
    ip, sess = admin_ctx(request)
    w, args = _audit_query(_audit_filters(request))
    with db.conn() as c:
        rows = c.execute("SELECT * FROM audit" + w + " ORDER BY id DESC LIMIT 100000", args).fetchall()
    return csv_response("audit.csv", ["Time", "Admin", "IP", "Action", "Target", "Detail"],
                        [[fmt_ts(r["ts"]), r["admin"], r["ip"], r["action"], r["target"], r["detail"]] for r in rows])


# ---------------- health ----------------
def _age(path):
    try:
        return time.time() - os.path.getmtime(path)
    except OSError:
        return None


@app.get("/admin/health", response_class=HTMLResponse)
def health_page(request: Request):
    ip, sess = admin_ctx(request)
    cfg = config.get()
    checks = []

    def add(name, ok, detail, warn=False):
        checks.append({"name": name, "state": "ok" if ok else ("warn" if warn else "bad"), "detail": detail})

    try:
        add("NanoMDM", True, "demo - no real devices" if cfg.demo else f"running, version {nanomdm.version()}")
    except Exception as e:
        add("NanoMDM", False, f"not reachable: {str(e)[:120]}")
    days = None
    try:
        exp = datetime.fromisoformat(cfg.apns_not_after.replace("Z", "+00:00"))
        days = (exp - datetime.now(timezone.utc)).days
    except (ValueError, AttributeError):
        pass
    if days is None:
        add("Apple push certificate", False, "expiry unknown - upload it under Admins", warn=True)
    else:
        add("Apple push certificate", days > 30, f"{days} days left", warn=days > 0)
    du = shutil.disk_usage(cfg.data_dir)
    free = du.free / du.total
    add("Disk space (data)", free > 0.1, f"{du.free / 1e9:.1f} GB free of {du.total / 1e9:.1f} GB", warn=free > 0.03)
    try:
        dbsize = os.path.getsize(cfg.db_path)
        add("Database", True, f"{dbsize / 1e6:.1f} MB")
    except OSError:
        add("Database", False, "missing")
    age = _age(os.path.join(cfg.data_dir, "geo", "dbip-city-ipv4.mmdb"))
    add("IP location database", age is not None and age < 62 * 86400,
        "missing" if age is None else f"updated {ui.ago(time.time() - age)}", warn=age is not None)
    age = _age(os.path.join(cfg.data_dir, "macos-versions.json"))
    add("Apple OS version list", age is not None and age < 2 * 86400,
        "not loaded yet" if age is None else f"updated {ui.ago(time.time() - age)}", warn=True)
    age = _age(os.path.join(cfg.data_dir, "windows-versions.json"))
    add("Windows version list", age is not None and age < 2 * 86400,
        "not loaded yet" if age is None else f"updated {ui.ago(time.time() - age)}", warn=True)
    for key, title, every in (("ping", "Device wake-up (every 10 min)", 600), ("inventory", "Inventory refresh (hourly)", 3600)):
        t = HEARTBEAT.get(key)
        up = time.time() - HEARTBEAT["started"]
        if t:
            add(title, time.time() - t < every * 2.5, f"last run {ui.ago(t)}")
        else:
            add(title, up < every * 1.5, "waiting for first run" if up < every * 1.5 else "never ran", warn=up < every * 1.5)
    with db.conn() as c:
        stuck = c.execute("SELECT COUNT(*) FROM commands WHERE status IN ('queued','NotNow') AND created < ?",
                          (time.time() - 3 * 86400,)).fetchone()[0]
        counts = Counter(r[0] for r in c.execute("SELECT status FROM devices"))
    add("Old unanswered commands", stuck == 0, f"{stuck} older than 3 days" if stuck else "none", warn=True)
    add("Devices", True, ", ".join(f"{n} {k}" for k, n in counts.items()) or "none yet")
    up = update_available()
    how = "docker compose pull && docker compose up -d" if config.SHARED_SECRETS else "git pull && ./install.sh"
    checked = (db.get_setting("latest_release", None) or {}).get("tag")
    add("OMDM version", not up, f"{config.VERSION} - {up['tag']} is available ({how})" if up else
        f"{config.VERSION} (latest)" if checked else config.VERSION, warn=True)
    add("Apple push certificate uploaded", bool(cfg.topic), cfg.topic or "missing - upload it under Admins")
    return page(request, "health.html", sess, checks=checks)


# ---------------- new OMDM version available? ----------------
RELEASES = "https://api.github.com/repos/Benicio-vonFelten/omdm/releases/latest"


def _vtuple(v):
    try:
        return tuple(int(x) for x in v.lstrip("v").split("-")[0].split("."))
    except ValueError:
        return (0,)


def release_check():
    import json
    import urllib.request
    req = urllib.request.Request(RELEASES, headers={"User-Agent": "omdm", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        d = json.load(r)
    tag = str(d.get("tag_name", ""))[:40]
    db.set_setting("latest_release", {"tag": tag, "url": str(d.get("html_url", ""))[:300], "checked": time.time()})
    return tag


def update_available():
    rel = db.get_setting("latest_release", None) or {}
    tag = rel.get("tag", "")
    return rel if tag and _vtuple(tag) > _vtuple(config.VERSION) else None


def release_loop(stop):
    if stop.wait(60):
        return
    while True:
        try:
            release_check()
        except Exception as e:  # noqa: BLE001
            print(f"release check: {e}", flush=True)
        if stop.wait(86400):
            return


templates.env.globals["update_available"] = update_available

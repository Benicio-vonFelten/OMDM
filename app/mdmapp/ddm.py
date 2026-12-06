"""Declarative device management (DDM) - the small part OMDM uses: enforced OS updates and their status.

Since OS 27, Apple only accepts software update management through DDM (the MDM commands ScheduleOSUpdate & co. were
removed). NanoMDM forwards the device's DeclarativeManagement check-ins here (flag -dm, see deploy/), signed with
the webhook HMAC key. Declarations follow apple/device-management (declarative/declarations, protocol/*.yaml):

  tokens                         -> {"SyncTokens": {"DeclarationsToken", "Timestamp"}}
  declaration-items              -> {"Declarations": {"Activations", "Configurations", "Assets", "Management"}, "DeclarationsToken"}
  declaration/<kind>/<identifier> -> one declaration {"Type", "Identifier", "ServerToken", "Payload"}
  status (PUT, JSON)             -> status report; kept per device (software update state)

Everything a device sends is untrusted: only known keys are kept, sizes are capped."""
import base64
import datetime as dt
import hashlib
import json
import re
import time

from . import config, db, profiles

STATUS_ITEMS = ["softwareupdate.install-state", "softwareupdate.pending-version", "softwareupdate.failure-reason",
                "softwareupdate.install-reason", "device.operating-system.version",
                "device.operating-system.build-version", "management.declarations"]
_VERSION = re.compile(r"^\d{1,3}(\.\d{1,3}){0,3}$")
_BUILD = re.compile(r"^[0-9A-Za-z]{3,16}$")
_LOCAL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")
MAX_STATUS = 256 * 1024


def ident(name):
    return f"{profiles.ID_PREFIX}.ddm.{name}"


def _token(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:40]


def _decl(typ, name, payload):
    d = {"Type": typ, "Identifier": ident(name), "Payload": payload}
    d["ServerToken"] = _token(d)                  # computed over the whole content: changes with every change
    return d


def get_update(c, udid):
    return c.execute("SELECT * FROM os_updates WHERE udid=?", (udid,)).fetchone()


def declarations(c, udid):
    """All declarations for this device: a status subscription, the enforced update (if any) and one activation."""
    configs = [_decl("com.apple.configuration.management.status-subscriptions", "status",
                     {"StatusItems": [{"Name": n} for n in STATUS_ITEMS]})]
    up = get_update(c, udid)
    if up:
        payload = {"TargetOSVersion": up["version"], "TargetLocalDateTime": up["deadline"]}
        if up["build"]:
            payload["TargetBuildVersion"] = up["build"]
        configs.append(_decl("com.apple.configuration.softwareupdate.enforcement.specific", "osupdate", payload))
    activation = _decl("com.apple.activation.simple", "activation",
                       {"StandardConfigurations": sorted(x["Identifier"] for x in configs)})
    return [activation] + configs


def sync_tokens(c, udid):
    decls = declarations(c, udid)
    row = c.execute("SELECT ddm_changed FROM devices WHERE udid=?", (udid,)).fetchone()
    changed = (row["ddm_changed"] if row and row["ddm_changed"] else 0) or time.time()
    stamp = dt.datetime.fromtimestamp(changed, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"DeclarationsToken": _token([(d["Identifier"], d["ServerToken"]) for d in decls]), "Timestamp": stamp}


def tokens_data(c, udid):
    """Data for the DeclarativeManagement MDM command: makes the device sync right away."""
    return json.dumps({"SyncTokens": sync_tokens(c, udid)}).encode()


def _merge(old, new, depth=0):
    """Status reports usually only contain what changed: merge into what we have (bounded)."""
    if depth > 6 or not isinstance(new, dict):
        return new
    out = dict(old) if isinstance(old, dict) else {}
    for k, v in list(new.items())[:100]:
        out[str(k)[:80]] = _merge(out.get(str(k)[:80]), v, depth + 1)
    return out


def _clean(v, depth=0):
    if depth > 7:
        return None
    if isinstance(v, dict):
        return {str(k)[:80]: _clean(x, depth + 1) for k, x in list(v.items())[:100]}
    if isinstance(v, list):
        return [_clean(x, depth + 1) for x in v[:100]]
    if isinstance(v, str):
        return v[:500]
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return str(v)[:200]


def store_status(c, udid, body):
    if len(body) > MAX_STATUS:
        return
    try:
        rep = json.loads(body)
    except ValueError:
        return
    if not isinstance(rep, dict):
        return
    items = rep.get("StatusItems") if isinstance(rep.get("StatusItems"), dict) else {}
    keep = {k: _clean(items[k]) for k in ("softwareupdate", "device", "management") if k in items}
    row = c.execute("SELECT ddm_status FROM devices WHERE udid=?", (udid,)).fetchone()
    old = {} if rep.get("FullReport") else (db.jload(row["ddm_status"], {}) if row else {}) or {}
    merged = _merge(old, keep)
    errs = rep.get("Errors")
    if isinstance(errs, list) and errs:
        merged["errors"] = _clean(errs[:20])
    c.execute("UPDATE devices SET ddm_status=?, ddm_at=? WHERE udid=?", (json.dumps(merged)[:MAX_STATUS], time.time(), udid))


def handle(udid, endpoint, body):
    """-> (http_status, bytes). endpoint as the device sent it (e.g. 'declaration/configuration/x')."""
    endpoint = endpoint.strip("/")
    with db.conn() as c:
        if not c.execute("SELECT 1 FROM devices WHERE udid=? AND status!='removed'", (udid,)).fetchone():
            return 404, b""
        if endpoint == "tokens":
            return 200, json.dumps({"SyncTokens": sync_tokens(c, udid)}).encode()
        if endpoint == "declaration-items":
            decls = declarations(c, udid)
            kinds = {"Activations": [], "Configurations": [], "Assets": [], "Management": []}
            for d in decls:
                kind = "Activations" if d["Type"].startswith("com.apple.activation.") else "Configurations"
                kinds[kind].append({"Identifier": d["Identifier"], "ServerToken": d["ServerToken"]})
            return 200, json.dumps({"Declarations": kinds,
                                    "DeclarationsToken": sync_tokens(c, udid)["DeclarationsToken"]}).encode()
        m = re.fullmatch(r"declaration/(activation|configuration|asset|management)/([\w.\-]{1,200})", endpoint)
        if m:
            for d in declarations(c, udid):
                if d["Identifier"] == m.group(2):
                    return 200, json.dumps(d).encode()
            return 404, b""
        if endpoint == "status":
            store_status(c, udid, body)
            return 200, b""
    return 404, b""


# ---------------- choosing a version and a deadline ----------------

def check_version(v):
    v = (v or "").strip()
    if not _VERSION.match(v):
        raise ValueError("choose a version")
    return v


def device_tz(info):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    name = (info or {}).get("TimeZone")
    if isinstance(name, str) and name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return config.get().tz


def deadline(when, custom, info, now=None):
    """-> 'yyyy-mm-ddThh:mm:ss' in the device's local time (the format Apple wants, no time zone)."""
    tz = device_tz(info)
    now = (now or dt.datetime.now(tz)).astimezone(tz).replace(microsecond=0)
    if when == "asap":
        t = now + dt.timedelta(minutes=15)       # the device downloads first; installs when ready, at the latest then
    elif when == "tonight":
        t = now.replace(hour=22, minute=0, second=0)
        if t <= now + dt.timedelta(minutes=30):
            t += dt.timedelta(days=1)
    elif when == "tomorrow":
        t = (now + dt.timedelta(days=1)).replace(hour=8, minute=0, second=0)
    elif when == "custom":
        try:
            t = dt.datetime.strptime((custom or "").strip()[:16], "%Y-%m-%dT%H:%M").replace(tzinfo=tz)
        except ValueError:
            raise ValueError("enter a date and time")
        if t < now - dt.timedelta(minutes=5):
            raise ValueError("the time is in the past")
        if t > now + dt.timedelta(days=365):
            raise ValueError("at most one year ahead")
    else:
        raise ValueError("choose when the update must be installed")
    s = t.strftime("%Y-%m-%dT%H:%M:%S")
    assert _LOCAL.match(s)
    return s


def summary(d, up):
    """Human-readable state for the device page: (text, css_class)."""
    if not up:
        return None
    st = db.jload(d["ddm_status"], {}) or {}
    su = st.get("softwareupdate") or {}
    from .osfeed import vt
    if vt(d["os_version"]) >= vt(up["version"]):
        return ("installed", "good")
    # did the device accept the declaration? (management.declarations)
    for x in ((st.get("management") or {}).get("declarations") or {}).get("configurations") or []:
        if isinstance(x, dict) and x.get("identifier") == ident("osupdate") and x.get("valid") not in (None, "valid", "unknown"):
            why = "; ".join(str(r.get("description") or r.get("code")) for r in (x.get("reasons") or []) if isinstance(r, dict))
            return (f"refused by the device{': ' + why if why else ''}", "bad")
    state = su.get("install-state")
    if state == "failed":
        fail = su.get("failure-reason") or {}
        return (f"failed: {fail.get('reason') or 'no reason given'}" if isinstance(fail, dict) else "failed", "bad")
    labels = {"none": "waiting for the device", "downloading": "downloading", "prepared": "downloaded, ready to install",
              "installing": "installing"}
    if d["ddm_at"] is None:
        return ("sent - waiting for the device to confirm", "")
    return (labels.get(state, "waiting for the device"), "")


def b64(data):
    return base64.b64encode(data).decode()

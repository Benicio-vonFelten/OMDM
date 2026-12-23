"""Processes NanoMDM webhook events. Everything in here comes from devices and is treated as
untrusted data: only known fields are kept, sizes are capped, results are only accepted for
commands that were really sent to that same device."""
import base64
import binascii
import json
import plistlib
import re
import threading
import time

from . import commands, db, managedapps

_UDID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
MAX_APPS = 3000
MAX_PROFILES = 300

# after the device confirms one of these, the inventory is read again (profiles, apps, security state change)
REFRESH_AFTER = {"InstallProfile", "RemoveProfile", "InstallApplication", "RemoveApplication",
                 "InstallEnterpriseApplication"}
REFRESH_DELAY = 15          # seconds: give the device time to apply the change before asking
_refresh_lock = threading.Lock()
_refresh_timers = {}        # udid -> Timer; several confirmations in a row lead to one refresh


def schedule_refresh(udid, enqueue, delay=None):
    """Reads the inventory of this device again `delay` seconds after the last confirmed change."""
    def run():
        with _refresh_lock:
            if _refresh_timers.get(udid) is not timer:
                return                          # replaced by a newer confirmation
            _refresh_timers.pop(udid, None)
        try:
            with db.conn() as c:
                row = c.execute("SELECT platform, status FROM devices WHERE udid=?", (udid,)).fetchone()
                if not row or row["status"] == "removed":
                    return
                # an inventory request that the device hasn't answered yet is enough
                if c.execute("""SELECT 1 FROM commands WHERE udid=? AND request_type='DeviceInformation'
                                AND status IN ('queued','NotNow') AND created > ?""",
                             (udid, time.time() - 120)).fetchone():
                    return
            for rt, cmd, summary in commands.inventory(row["platform"] or "macos"):
                enqueue(udid, rt, cmd, summary, "system")
        except Exception as e:                  # a timer thread must never take the app down
            print("refresh after change:", e, flush=True)

    timer = threading.Timer(REFRESH_DELAY if delay is None else delay, run)
    timer.daemon = True
    with _refresh_lock:
        old = _refresh_timers.get(udid)
        if old:
            old.cancel()
        _refresh_timers[udid] = timer
    timer.start()


def _raw(event_part):
    try:
        data = base64.b64decode(event_part.get("raw_payload") or "", validate=True)
        p = plistlib.loads(data)
        return p if isinstance(p, dict) else {}
    except (binascii.Error, ValueError, plistlib.InvalidFileException, TypeError):
        return {}


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else (str(v)[:n] if isinstance(v, (int, float, bool)) else None)


def _plain(v, depth=0):
    """Plist value -> JSON-safe value (bytes/dates become strings), bounded depth and size."""
    if depth > 6:
        return None
    if isinstance(v, dict):
        return {str(k)[:100]: _plain(x, depth + 1) for k, x in list(v.items())[:200]}
    if isinstance(v, list):
        return [_plain(x, depth + 1) for x in v[:200]]
    if isinstance(v, (bytes, bytearray)):
        return f"<{len(v)} bytes>"
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v[:1000] if isinstance(v, str) else v
    return str(v)[:200]


def _device_event(ev):
    ids = ev.get("ids") or {}
    if ids.get("type") not in (None, "Device"):
        return None                      # user channel: not managed here
    udid = ev.get("udid") or ids.get("id") or ""
    return udid if _UDID.match(udid) else None


def handle(event, enqueue):
    """enqueue(udid, request_type, cmd, summary, admin) -> queues a command (injected for tests)."""
    topic = event.get("topic")
    now = time.time()
    if topic in ("mdm.Authenticate", "mdm.TokenUpdate", "mdm.CheckOut"):
        ce = event.get("checkin_event") or {}
        udid = _device_event(ce)
        if not udid:
            return
        p = _raw(ce)
        with db.tx() as c:
            row = c.execute("SELECT status FROM devices WHERE udid=?", (udid,)).fetchone()
            if topic == "mdm.Authenticate":
                fields = (_s(p.get("SerialNumber"), 40), _s(p.get("Model") or p.get("ProductName"), 60),
                          _s(p.get("DeviceName"), 120), _s(p.get("OSVersion"), 30))
                plat = commands.platform_of(p.get("ProductName"), p.get("Model"), p.get("ModelName"))
                if row is None:
                    c.execute("""INSERT INTO devices (udid, serial, model, name, os_version, status, last_seen, platform)
                                 VALUES (?,?,?,?,?, 'pending', ?, ?)""", (udid, *fields, now, plat))
                else:
                    # re-enrolment of a removed Mac starts again as pending
                    status = "pending" if row["status"] == "removed" else row["status"]
                    c.execute("""UPDATE devices SET serial=COALESCE(?,serial), model=COALESCE(?,model),
                                 name=COALESCE(?,name), os_version=COALESCE(?,os_version), status=?, last_seen=?,
                                 platform=? WHERE udid=?""", (*fields, status, now, plat, udid))
                c.execute("DELETE FROM managed_apps WHERE udid=?", (udid,))     # a new enrollment manages no apps yet
            elif topic == "mdm.TokenUpdate" and row is not None:
                c.execute("UPDATE devices SET last_seen=?, enrolled_at=COALESCE(enrolled_at, ?) WHERE udid=?",
                          (now, now, udid))
            elif topic == "mdm.CheckOut" and row is not None:
                c.execute("UPDATE devices SET status='removed', last_seen=? WHERE udid=?", (now, udid))
        if topic == "mdm.TokenUpdate" and row is not None and ce.get("token_update_tally") == 1:
            with db.conn() as c:
                plat = (c.execute("SELECT platform FROM devices WHERE udid=?", (udid,)).fetchone() or ["macos"])[0]
            for rt, cmd, summary in commands.inventory(plat or "macos"):   # first inventory after enrolment
                enqueue(udid, rt, cmd, summary, "system")
        return

    if topic == "mdm.Connect":
        ae = event.get("acknowledge_event") or {}
        udid = _device_event(ae)
        if not udid:
            return
        p = _raw(ae)
        status = _s(ae.get("status") or p.get("Status"), 40) or ""
        cid = _s(ae.get("command_uuid") or p.get("CommandUUID"), 64)
        refresh = False
        with db.tx() as c:
            if not c.execute("SELECT 1 FROM devices WHERE udid=?", (udid,)).fetchone():
                return
            c.execute("UPDATE devices SET last_seen=? WHERE udid=?", (now, udid))
            if status == "NotNow":       # answers, but postpones commands (asleep / logged out / locked)
                c.execute("UPDATE devices SET last_notnow=? WHERE udid=?", (now, udid))
            elif status in ("Acknowledged", "Error", "CommandFormatError"):
                c.execute("UPDATE devices SET last_ack=? WHERE udid=?", (now, udid))
            if not cid or status == "Idle":
                return
            cmd = c.execute("SELECT request_type, payload_enc FROM commands WHERE uuid=? AND udid=?", (cid, udid)).fetchone()
            if not cmd:
                return                                  # not ours / not for this device: ignore
            err = None
            if status in ("Error", "CommandFormatError"):
                chain = p.get("ErrorChain") or []
                # whole chain incl. domain + code: the first message is often vague ("Unhandled exception")
                msgs = []
                for e in chain if isinstance(chain, list) else []:
                    if isinstance(e, dict):
                        txt = _s(e.get("USEnglishDescription")) or _s(e.get("LocalizedDescription")) or ""
                        code = f"{_s(e.get('ErrorDomain'), 80) or '?'} {_s(e.get('ErrorCode'), 20) or ''}".strip()
                        msgs.append(f"{txt} [{code}]" if txt else f"[{code}]")
                for k in ("RejectionReason", "Reason"):
                    if p.get(k):
                        msgs.append(f"{k}: {_s(p.get(k), 200)}")
                err = "; ".join(m for m in msgs if m)[:1500] or status
            c.execute("UPDATE commands SET status=?, error=?, updated=? WHERE uuid=?",
                      (status if status in ("Acknowledged", "Error", "CommandFormatError", "NotNow") else "unknown",
                       err, now, cid))
            if status == "Acknowledged":
                _store_result(c, udid, cmd["request_type"], p, now)
                # a custom command (payload kept) may have asked for some apps only
                managedapps.store(c, udid, cmd["request_type"], p, now, complete=not cmd["payload_enc"])
                refresh = cmd["request_type"] in REFRESH_AFTER
        if status == "Acknowledged":
            managedapps.answered(udid, cmd["request_type"], enqueue)
        if refresh:
            schedule_refresh(udid, enqueue)


def _store_result(c, udid, rt, p, now):
    if rt == "DeviceInformation":
        q = p.get("QueryResponses")
        if isinstance(q, dict):
            info = _plain(q)
            c.execute("""UPDATE devices SET info=?, last_inventory=?, name=COALESCE(?,name),
                         os_version=COALESCE(?,os_version), serial=COALESCE(?,serial), model=COALESCE(?,model)
                         WHERE udid=?""",
                      (json.dumps(info), now, _s(q.get("DeviceName"), 120), _s(q.get("OSVersion"), 30),
                       _s(q.get("SerialNumber"), 40), _s(q.get("ModelName") or q.get("Model"), 60), udid))
            if q.get("IsMDMLostModeEnabled") is False:      # out of Lost Mode: don't keep where the device was
                c.execute("UPDATE devices SET location=NULL WHERE udid=?", (udid,))
    elif rt == "DeviceLocation":
        try:
            lat, lon = float(p.get("Latitude")), float(p.get("Longitude"))
        except (TypeError, ValueError):
            return
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            acc = p.get("HorizontalAccuracy")
            loc = {"lat": lat, "lon": lon, "acc": float(acc) if isinstance(acc, (int, float)) else None,
                   "at": now, "ts": _s(p.get("Timestamp"), 40)}
            c.execute("UPDATE devices SET location=? WHERE udid=?", (json.dumps(loc), udid))
    elif rt == "SecurityInfo":
        si = p.get("SecurityInfo")
        if isinstance(si, dict):
            c.execute("UPDATE devices SET security=? WHERE udid=?", (json.dumps(_plain(si)), udid))
    elif rt == "InstalledApplicationList":
        apps = p.get("InstalledApplicationList")
        if isinstance(apps, list):
            keep = [{"name": _s(a.get("Name"), 120) or "", "id": _s(a.get("Identifier"), 200),
                     "version": _s(a.get("ShortVersion") or a.get("Version"), 40)}
                    for a in apps[:MAX_APPS] if isinstance(a, dict)]
            c.execute("UPDATE devices SET apps=? WHERE udid=?", (json.dumps(keep), udid))
    elif rt == "ProfileList":
        pl = p.get("ProfileList")
        if isinstance(pl, list):
            keep = [{"id": _s(x.get("PayloadIdentifier"), 255), "name": _s(x.get("PayloadDisplayName"), 120) or "",
                     "managed": bool(x.get("IsManaged")), "org": _s(x.get("PayloadOrganization"), 120)}
                    for x in pl[:MAX_PROFILES] if isinstance(x, dict)]
            c.execute("UPDATE devices SET profiles=? WHERE udid=?", (json.dumps(keep), udid))

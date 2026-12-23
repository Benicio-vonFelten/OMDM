"""Apps this MDM manages on iPhones/iPads: what the device last said about each one and which Per-App VPN it uses.

Taking over an app the user installed needs the user's consent, and iOS never reports the answer by itself. So after
a request the device is asked for its managed apps a few times, further and further apart. A refusal is reported only
once (Apple: "transient"), which is why every answer is stored instead of being read when a page is opened."""
import threading

from . import commands, db

ASKING = {"Prompting", "PromptingForLogin", "PromptingForManagement"}           # a dialog is open on the device
WAITING = ASKING | {"Queued", "NeedsRedemption", "Redeeming", "ValidatingPurchase", "Installing"}
MANAGED = {"Managed", "PromptingForUpdate", "PromptingForUpdateLogin", "ValidatingUpdate", "Updating", "UpdateRejected"}
DECLINED = {"ManagementRejected", "UserRejected"}
REQUESTED = "Requested"                     # ours: sent, the device has not answered yet
GONE = "NotManaged"                         # ours: the device no longer lists it

CHECK_DELAYS = (5, 10, 20, 40, 80, 160)     # seconds between two looks, about 5 minutes in all
_lock = threading.Lock()
_checks = {}                                # udid -> [timer, step]


def _text(v, n=200):
    return v[:n] if isinstance(v, str) else None


def store(c, udid, rt, p, now, complete=True):
    """Keeps what an acknowledged answer says about managed apps.
    complete: a ManagedApplicationList of all apps, so one that is missing is not managed any more."""
    if rt == "InstallApplication":
        state = "Failed" if p.get("RejectionReason") else _text(p.get("State"), 40)
        if state:
            c.execute("UPDATE managed_apps SET state=?, updated=? WHERE udid=? AND bundle_id=?",
                      (state, now, udid, _text(p.get("Identifier"))))
    elif rt == "Settings":                   # confirmed: what the device said before is out of date, answered() asks again
        c.execute("UPDATE managed_apps SET vpnuuid=NULL WHERE udid=? AND want IS NOT NULL AND vpnuuid IS NOT want", (udid,))
    elif rt == "ManagedApplicationList" and isinstance(p.get("ManagedApplicationList"), dict):
        seen = {k[:200]: _text(v.get("Status"), 40) or "Unknown"
                for k, v in list(p["ManagedApplicationList"].items())[:1000] if isinstance(k, str) and isinstance(v, dict)}
        for bundle, state in seen.items():
            c.execute("""INSERT INTO managed_apps (udid, bundle_id, state, updated) VALUES (?,?,?,?)
                         ON CONFLICT(udid, bundle_id) DO UPDATE SET state=excluded.state, updated=excluded.updated""",
                      (udid, bundle, state, now))
        for r in c.execute("SELECT bundle_id, state FROM managed_apps WHERE udid=?", (udid,)).fetchall() if complete else []:
            if r["bundle_id"] not in seen and r["state"] in WAITING | MANAGED:
                c.execute("UPDATE managed_apps SET state=?, vpnuuid=NULL, updated=? WHERE udid=? AND bundle_id=?",
                          (GONE, now, udid, r["bundle_id"]))
    elif rt == "ManagedApplicationAttributes" and isinstance(p.get("ApplicationAttributes"), list):
        for a in p["ApplicationAttributes"][:1000]:
            if isinstance(a, dict):
                attrs = a.get("Attributes") if isinstance(a.get("Attributes"), dict) else {}
                c.execute("UPDATE managed_apps SET vpnuuid=?, updated=? WHERE udid=? AND bundle_id=?",
                          (_text(attrs.get("VPNUUID"), 64) or "", now, udid, _text(a.get("Identifier"))))


def answered(udid, rt, enqueue):
    """After an answer was stored: asks the device for whatever is still open."""
    if rt not in ("InstallApplication", "Settings", "ManagedApplicationList"):
        return
    with db.conn() as c:
        rows = c.execute("SELECT * FROM managed_apps WHERE udid=?", (udid,)).fetchall()
    waiting = any(r["state"] in WAITING for r in rows)
    if rt == "InstallApplication":
        if any(r["want"] is not None for r in rows):
            _watch(udid, enqueue, restart=True)
        return
    if rt == "ManagedApplicationList":
        if waiting:
            _watch(udid, enqueue)
        else:
            _stop(udid)
    every = rt == "ManagedApplicationList" and not waiting       # settled: read them all, else only what is unclear
    ids = [r["bundle_id"] for r in rows if r["state"] in MANAGED and
           (every or r["vpnuuid"] is None or (r["want"] is not None and r["vpnuuid"] != r["want"]))]
    if ids:
        enqueue(udid, *commands.managed_app_attributes(ids), "system")


def check_now(udid, enqueue, admin):
    """The admin asks: read the managed apps now, and keep looking while something is open."""
    _stop(udid)
    return enqueue(udid, *commands.managed_apps(), admin)


def _stop(udid):
    with _lock:
        timer, _ = _checks.pop(udid, (None, 0))
        if timer:
            timer.cancel()


def _watch(udid, enqueue, restart=False):
    with _lock:
        timer, step = _checks.get(udid, (None, -1))
        if timer:
            timer.cancel()
        step = 0 if restart else step + 1
        timer = None
        if step < len(CHECK_DELAYS):
            timer = threading.Timer(CHECK_DELAYS[step], _ask, (udid, enqueue))
            timer.daemon = True
            timer.start()
        _checks[udid] = [timer, step]        # stays after the last look: a late answer must not start over


def _ask(udid, enqueue):
    try:
        with db.conn() as c:
            row = c.execute("SELECT status FROM devices WHERE udid=?", (udid,)).fetchone()
        if row and row["status"] == "approved":
            enqueue(udid, *commands.managed_apps(), "system")
    except Exception as e:
        print("managed apps check:", e, flush=True)

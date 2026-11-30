"""Compliance rules: which devices are "OK" and why not. Rules are switched on/off on the Compliance page."""
import json
import time

from . import db

RULES = {   # key: (title, default on, applies to)
    "encryption": ("FileVault on (Mac) / passcode set (iPhone, iPad)", True, "all"),
    "os_current": ("Latest OS update installed", True, "all"),
    "reported": ("Reported recently (see days below)", True, "all"),
    "sip": ("System Integrity Protection on (Mac)", True, "macos"),
    "firewall": ("Firewall on (Mac)", False, "macos"),
}
DEFAULT = {"rules": {k: v[1] for k, v in RULES.items()}, "days": 7}


def settings():
    s = db.get_setting("compliance", None) or {}
    out = {"rules": {**DEFAULT["rules"], **(s.get("rules") or {})}, "days": DEFAULT["days"]}
    try:
        out["days"] = max(1, min(365, int(s.get("days", DEFAULT["days"]))))
    except (TypeError, ValueError):
        pass
    return out


def check(d, osstatus, cfg=None):
    """None = not known yet (no inventory), [] = compliant, otherwise list of reasons."""
    cfg = cfg or settings()
    on = cfg["rules"]
    if d["status"] != "approved":
        return None
    sec = db.jload(d["security"], {}) or {}
    info = db.jload(d["info"], {}) or {}
    if not sec and not info:
        return None
    plat = d["platform"] or "macos"
    ios = plat == "ios"
    bad = []
    if plat == "windows":                     # values from DeviceStatus CSP, kept in devices.info
        bl = str(info.get("bitlocker") or "").strip().lower()
        if on.get("encryption") and bl and bl not in ("1", "true"):
            bad.append("BitLocker off")
        if on.get("os_current"):
            o = osstatus(d)
            if o and o.get("state") == "update":
                bad.append(f"update to {o.get('latest')} missing")
            elif o and o.get("state") == "eol":
                bad.append(f"Windows {o.get('version') or ''} no longer gets updates".replace("  ", " "))
        if on.get("firewall") and str(info.get("firewall") or "") == "1":
            bad.append("firewall off")
        if on.get("reported") and d["last_seen"] and time.time() - d["last_seen"] > cfg["days"] * 86400:
            bad.append(f"not seen for more than {cfg['days']} days")
        return bad
    if on.get("encryption") and sec:
        if ios and not sec.get("PasscodePresent"):
            bad.append("no passcode")
        if not ios and not sec.get("FDE_Enabled"):
            bad.append("FileVault off")
    if on.get("os_current"):
        o = osstatus(d)
        if o and o.get("state") == "update":
            bad.append(f"update to {o.get('latest')} missing" if o.get("latest") else "OS update missing")
    if on.get("reported") and d["last_seen"] and time.time() - d["last_seen"] > cfg["days"] * 86400:
        bad.append(f"not seen for more than {cfg['days']} days")
    if not ios and on.get("sip") and info and info.get("SystemIntegrityProtectionEnabled") is False:
        bad.append("SIP off")
    if not ios and on.get("firewall") and sec and not (sec.get("FirewallSettings") or {}).get("FirewallEnabled"):
        bad.append("firewall off")
    return bad

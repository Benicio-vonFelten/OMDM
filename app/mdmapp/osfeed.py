"""Latest macOS versions from Apple's Software Lookup Service (https://gdmf.apple.com/v2/pmv, documented in
Apple's Platform Deployment guide). Its TLS certificate chains to the Apple Root CA, which is not in the
usual trust stores - so we verify against Apple's root (apple-root-ca.pem, SHA-256 B0:B1:73:0E...F0:24).
Fetched every 6 h; the last good answer is cached on disk (the service sometimes answers 403)."""
import json
import os
import re
import ssl
import threading
import time
import urllib.request

from . import config

URL = "https://gdmf.apple.com/v2/pmv"
CA = os.path.join(os.path.dirname(__file__), "apple-root-ca.pem")
_lock = threading.Lock()
_cache = {"versions": None, "mtime": 0}


def _path():
    return os.path.join(config.get().data_dir, "macos-versions.json")


def refresh():
    ctx = ssl.create_default_context(cafile=CA)
    req = urllib.request.Request(URL, headers={"User-Agent": "omdm (+https://github.com/Benicio-vonFelten/omdm)"})
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        data = json.loads(r.read(20 * 1024 * 1024))
    out = {"fetched": time.time()}
    for os_name in ("macOS", "iOS"):
        rows = []
        for x in (data.get("PublicAssetSets") or {}).get(os_name) or []:
            v = str(x.get("ProductVersion", ""))
            if re.fullmatch(r"\d+(\.\d+){0,3}", v):
                rows.append({"version": v, "devices": [str(d) for d in (x.get("SupportedDevices") or [])][:5000]})
        out[os_name] = rows
    if not out["macOS"]:
        raise ValueError("no macOS versions in the answer")
    tmp = _path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f)
    os.replace(tmp, _path())


def _load():
    try:
        m = os.path.getmtime(_path())
    except OSError:
        return None
    with _lock:
        if _cache["mtime"] != m:
            try:
                with open(_path()) as f:
                    _cache.update(versions=json.load(f), mtime=m)
            except (OSError, ValueError):
                return None
        return _cache["versions"]


def vt(v):
    try:
        return tuple(int(p) for p in str(v).split(" ")[0].split(".")[:4])
    except ValueError:
        return ()


def status(os_version, device_id=None, platform="macos"):
    """-> dict(state, latest, newest) or None when unknown.
    state: 'current'  = newest version this Mac can get
           'update'   = a newer release of its own macOS line exists (security fixes missing) -> red
           'upgrade'  = up to date, but a newer macOS is available for this Mac -> hint"""
    feed = _load()
    mine = vt(os_version)
    if not feed or not mine:
        return None
    rows = feed.get("iOS" if platform == "ios" else "macOS") or []
    if not rows:
        return None
    if device_id:
        fit = [r for r in rows if device_id in r["devices"]]
        rows = fit or rows
    same = [r["version"] for r in rows if vt(r["version"])[:1] == mine[:1]]
    newest = max((r["version"] for r in rows), key=vt)
    latest_same = max(same, key=vt) if same else None
    if latest_same and mine < vt(latest_same):
        return {"state": "update", "latest": latest_same, "newest": newest}
    if vt(newest) > mine:
        return {"state": "upgrade", "latest": latest_same or os_version, "newest": newest}
    return {"state": "current", "latest": os_version, "newest": newest}


def available(os_version, device_id=None, platform="macos"):
    """Newer OS versions Apple currently offers for this device (newest first). Only versions in Apple's feed can
    be enforced (apple/device-management: softwareupdate.enforcement.specific notes)."""
    feed = _load()
    mine = vt(os_version)
    if not feed or not mine:
        return []
    rows = feed.get("iOS" if platform == "ios" else "macOS") or []
    if device_id:
        rows = [r for r in rows if device_id in r["devices"]]
    return sorted({r["version"] for r in rows if vt(r["version"]) > mine}, key=vt, reverse=True)


def loop(stop):
    while True:
        try:
            refresh()
        except Exception as e:                  # keep the old cache
            print("macOS version feed:", str(e)[:200], flush=True)
        if stop.wait(6 * 3600):
            return

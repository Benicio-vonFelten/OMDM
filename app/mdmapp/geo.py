"""Approximate location from a public IP: DB-IP "IP to City Lite" (CC BY 4.0, attribution required:
https://db-ip.com). The databases are downloaded by install.sh into <data>/geo/ and refreshed monthly."""
import ipaddress
import os
import threading

import maxminddb

from . import config

_lock = threading.Lock()
_readers = {}          # version -> (mtime, reader)


def _reader(version):
    path = os.path.join(config.get().data_dir, "geo", f"dbip-city-ipv{version}.mmdb")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return None
    with _lock:
        cur = _readers.get(version)
        if not cur or cur[0] != mtime:              # reload after the monthly update
            try:
                _readers[version] = (mtime, maxminddb.open_database(path))
            except (OSError, ValueError, maxminddb.InvalidDatabaseError):
                return None
        return _readers[version][1]


def lookup(ip):
    """{'city', 'region', 'country', 'lat', 'lon'} or None (private address / no database)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not a.is_global:
        return None
    r = _reader(a.version)
    if not r:
        return None
    try:
        rec = r.get(str(a)) or {}
    except (ValueError, maxminddb.InvalidDatabaseError):
        return None
    if not rec:
        return None
    return {"city": str(rec.get("city") or "")[:80], "region": str(rec.get("state1") or "")[:80],
            "country": str(rec.get("country_code") or "")[:2],
            "lat": rec.get("latitude"), "lon": rec.get("longitude")}


NPM_META = "https://registry.npmjs.org/@ip-location-db/dbip-city-mmdb/latest"
MAX_AGE = 32 * 86400


def update(force=False):
    """Downloads DB-IP City Lite (CC BY 4.0) from the npm package @ip-location-db/dbip-city-mmdb when missing or
    older than a month. install.sh setups also do this by cron; doing both is harmless."""
    import json
    import tarfile
    import time
    import urllib.request
    d = os.path.join(config.get().data_dir, "geo")
    os.makedirs(d, exist_ok=True)
    target = os.path.join(d, "dbip-city-ipv4.mmdb")
    if not force and os.path.exists(target) and time.time() - os.path.getmtime(target) < MAX_AGE:
        return False
    ua = {"User-Agent": "omdm (+https://github.com/Benicio-vonFelten/omdm)"}
    with urllib.request.urlopen(urllib.request.Request(NPM_META, headers=ua), timeout=30) as r:
        url = json.load(r)["dist"]["tarball"]
    if not url.startswith("https://registry.npmjs.org/"):
        raise ValueError("unexpected download location")
    wanted = {"package/dbip-city-ipv4.mmdb": "dbip-city-ipv4.mmdb", "package/dbip-city-ipv6.mmdb": "dbip-city-ipv6.mmdb"}
    with urllib.request.urlopen(urllib.request.Request(url, headers=ua), timeout=120) as r:
        with tarfile.open(fileobj=r, mode="r|gz") as tar:
            for m in tar:
                name = wanted.get(m.name)
                if not name or not m.isfile() or m.size > 400 * 1024 * 1024:
                    continue
                tmp = os.path.join(d, name + ".tmp")
                with tar.extractfile(m) as src, open(tmp, "wb") as dst:
                    while chunk := src.read(1024 * 1024):
                        dst.write(chunk)
                os.replace(tmp, os.path.join(d, name))
    return True


def update_loop(stop):
    while True:
        try:
            update()
        except Exception as e:  # noqa: BLE001 - locations just stay empty / old
            print(f"IP location database: {e}", flush=True)
        if stop.wait(86400):
            return

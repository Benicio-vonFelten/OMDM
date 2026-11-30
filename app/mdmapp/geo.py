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

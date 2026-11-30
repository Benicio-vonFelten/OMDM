"""Tiny client for NanoMDM's API (only reachable inside the Docker network)."""
import base64
import json
import re
import urllib.error
import urllib.request

from . import config

_UDID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class NanoError(RuntimeError):
    pass


def _call(method, path, body=None, ctype=None, timeout=20):
    s = config.get()
    req = urllib.request.Request(s.nanomdm_url + path, data=body, method=method)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"nanomdm:{s.nanomdm_api_key}".encode()).decode())
    if ctype:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()[:100000]
        try:
            res = json.loads(raw)           # NanoMDM answers 500 + JSON when e.g. only the push failed
            if isinstance(res, dict) and ("status" in res or "command_error" in res or "push_error" in res):
                return res
        except ValueError:
            pass
        raise NanoError(f"NanoMDM {e.code}: {raw[:300].decode(errors='replace')}")
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise NanoError(f"NanoMDM not reachable: {e}")


def enqueue(udid, plist_bytes, push=True):
    if not _UDID.match(udid):
        raise NanoError("invalid device id")
    q = "" if push else "?nopush=1"
    res = _call("PUT", f"/v1/enqueue/{udid}{q}", plist_bytes, "application/x-apple-plist")
    st = (res.get("status") or {}).get(udid) or {}
    err = res.get("command_error") or st.get("command_error")
    if err:
        raise NanoError(f"command not queued: {err}")
    return st.get("push_error") or res.get("push_error")   # queued, but the push to Apple failed


def push(udid):
    if not _UDID.match(udid):
        raise NanoError("invalid device id")
    return _call("GET", f"/v1/push/{udid}")


def version():
    """NanoMDM answers /version without auth - used as a health check.
    (v0.9.0 cannot read a stored push certificate back, so its expiry comes from install.sh.)"""
    s = config.get()
    try:
        with urllib.request.urlopen(s.nanomdm_url + "/version", timeout=5) as r:
            return json.loads(r.read() or b"{}").get("version", "?")
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise NanoError(f"NanoMDM not reachable: {e}")


def forward_mdm(method, body, headers):
    """Forwards a Mac's /mdm request to NanoMDM unchanged. Returns (status, content_type, body)."""
    s = config.get()
    req = urllib.request.Request(s.nanomdm_url + "/mdm", data=body if method != "GET" else None, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", "") if e.headers else "", e.read()[:100000]
    except (urllib.error.URLError, OSError):
        return 502, "text/plain", b"MDM backend not reachable"

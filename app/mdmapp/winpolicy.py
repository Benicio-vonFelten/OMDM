"""Windows policies (Policy CSP) for the profile library. The list comes from Microsoft's DDF v2 files
(tools/gen_winpolicies.py). A "Windows policies" profile is a list of {loc, fmt, value}; deploying it sends one
Replace per setting, removing it sends one Delete per setting."""
import json
import pathlib
import re


_CACHE = {"mtime": None, "data": ({"count": 0, "source": "not loaded"}, {})}


def path():
    from . import config
    return pathlib.Path(config.get().data_dir) / "winpolicies.json"


def _data():
    """Built on this server from Microsoft's DDF zip (Admins page); reloaded when the file changes."""
    p = path()
    try:
        m = p.stat().st_mtime
    except OSError:
        return _CACHE["data"]
    if m != _CACHE["mtime"]:
        d = json.loads(p.read_text())
        _CACHE.update(mtime=m, data=(d["meta"], {x["id"]: x for x in d["policies"]}))
    return _CACHE["data"]


def save(built):
    import os
    p = path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(built, separators=(",", ":")))
    os.replace(tmp, p)


def meta():
    return _data()[0]


def get(pid):
    return _data()[1].get(pid)


def search(q, limit=60, offset=0):
    """-> (results, total). Empty search = the whole list (sorted by area), page by page."""
    q = (q or "").strip().lower()[:80]
    words = q.split()
    hits = [p for p in _data()[1].values()
            if not words or all(w in " ".join((p["title"], p["name"], p["area"], p.get("cat", ""), p["desc"], p["loc"])).lower()
                                for w in words)]
    return hits[offset:offset + limit], len(hits)


class PolicyError(ValueError):
    pass


def check(pid, value):
    """-> {"loc", "fmt", "value", "title"}; raises PolicyError for anything not allowed by Microsoft's definition."""
    p = get(pid)
    if not p:
        raise PolicyError("unknown policy")
    v = str(value if value is not None else "").strip()
    k = p["kind"]
    if k == "admx":
        if v not in ("enabled", "disabled"):
            raise PolicyError(f"{p['title']}: choose enabled or disabled")
        v = f"<{v}/>"
    elif k == "enum":
        if v not in [e[0] for e in p.get("enum", [])]:
            raise PolicyError(f"{p['title']}: not one of the allowed values")
    elif k in ("range", "int"):
        if not re.fullmatch(r"-?\d{1,10}", v):
            raise PolicyError(f"{p['title']}: a whole number is needed")
        if "min" in p and not p["min"] <= int(v) <= p["max"]:
            raise PolicyError(f"{p['title']}: must be between {p['min']} and {p['max']}")
    elif k == "bool":
        if v not in ("true", "false"):
            raise PolicyError(f"{p['title']}: true or false")
    else:
        if len(v) > 4000 or any(ord(ch) < 32 and ch not in "\t" for ch in v):
            raise PolicyError(f"{p['title']}: too long or invalid characters")
    return {"loc": p["loc"], "fmt": p["fmt"], "value": v, "title": p["title"], "id": pid}


def build(form):
    """Form field "settings" = JSON list of {id, value} (filled by the editor) -> payload bytes."""
    try:
        raw = json.loads(str(form.get("settings", "[]"))[:200000])
    except ValueError:
        raise PolicyError("settings could not be read")
    if not isinstance(raw, list) or not raw:
        raise PolicyError("add at least one policy")
    items, seen = [], set()
    for r in raw[:300]:
        if not isinstance(r, dict):
            raise PolicyError("settings could not be read")
        it = check(str(r.get("id", "")), r.get("value"))
        if it["loc"] not in seen:
            seen.add(it["loc"])
            items.append(it)
    return json.dumps(items).encode()


def items_of(payload):
    return json.loads(payload)

"""Display helpers: online state, "1 d 1 h ago", storage donut, small location map (OpenStreetMap tiles,
fetched and cached by the server so the admin's browser only talks to the MDM)."""
import math
import os
import re
import time
import urllib.request

from . import config

ONLINE_WINDOW = 15 * 60          # devices are pinged every 10 min; answered within 15 min = online
TILE_UA = "omdm/1.0 (+https://github.com/Benicio-vonFelten/omdm)"


def ago(ts):
    if not ts:
        return "never"
    s = max(0, int(time.time() - ts))
    if s < 60:
        return "just now"
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    parts = [f"{d} d"] if d else []
    if h and len(parts) < 2:
        parts.append(f"{h} h")
    if m and not d and len(parts) < 2:
        parts.append(f"{m} min")
    return " ".join(parts) + " ago"


def online(d):
    return bool(d["last_seen"]) and time.time() - d["last_seen"] < ONLINE_WINDOW and d["status"] != "removed"


def state(d):
    """("on"|"sleep"|"off", text). Asleep = it still answers Apple's wake-up (Power Nap / dark wake) but its
    latest answer to a command was NotNow, i.e. it postpones work until someone uses it."""
    if not online(d):
        return "off", ago(d["last_seen"])
    keys = d.keys()
    nn = d["last_notnow"] if "last_notnow" in keys else None
    ack = d["last_ack"] if "last_ack" in keys else None
    if nn and nn > (ack or 0) and time.time() - nn < ONLINE_WINDOW:
        return "sleep", "Asleep"
    return "on", "Reachable"


def donut(used, total, r=42):
    """SVG arc values for a storage ring (no inline styles needed)."""
    try:
        frac = max(0.0, min(1.0, float(used) / float(total)))
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    circ = 2 * math.pi * r
    return {"r": r, "circ": round(circ, 2), "dash": round(circ * frac, 2), "pct": round(frac * 100)}


# ---------- map ----------
def mapview(lat, lon, zoom=8, width=360, height=220, acc=None):
    """Tiles (with SVG positions) around lat/lon and the marker position."""
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return None
    if not (-85 < lat < 85 and -180 <= lon <= 180):
        return None
    n = 2 ** zoom
    x = (lon + 180) / 360 * n * 256
    y = (1 - math.log(math.tan(math.radians(lat)) + 1 / math.cos(math.radians(lat))) / math.pi) / 2 * n * 256
    left, top = x - width / 2, y - height / 2
    tiles = []
    for tx in range(int(left // 256), int((left + width) // 256) + 1):
        for ty in range(int(top // 256), int((top + height) // 256) + 1):
            if 0 <= ty < n:
                tiles.append({"z": zoom, "x": tx % n, "y": ty, "px": round(tx * 256 - left), "py": round(ty * 256 - top)})
    r = None
    if isinstance(acc, (int, float)) and acc > 0:      # accuracy circle: metres -> pixels at this latitude
        r = max(8, min(round(acc / (156543.03 * math.cos(math.radians(lat)) / n)), 150))
    return {"tiles": tiles, "mx": round(width / 2), "my": round(height / 2), "w": width, "h": height,
            "lat": round(lat, 5), "lon": round(lon, 5), "zoom": zoom, "r": r}


def tile(z, x, y):
    """PNG bytes of an OpenStreetMap tile, cached 30 days on disk (OSM tile usage policy: cache, identify)."""
    if not (0 <= z <= 16 and 0 <= x < 2 ** z and 0 <= y < 2 ** z):
        return None
    path = os.path.join(config.get().data_dir, "tiles", str(z), str(x), f"{y}.png")
    try:
        if time.time() - os.path.getmtime(path) < 30 * 86400:
            with open(path, "rb") as f:
                return f.read()
    except OSError:
        pass
    req = urllib.request.Request(f"https://tile.openstreetmap.org/{z}/{x}/{y}.png", headers={"User-Agent": TILE_UA})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = r.read(512 * 1024)
    except OSError:
        return None
    if not data.startswith(b"\x89PNG"):
        return None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


# ---------- dashboard charts (server-side SVG) ----------
PALETTE = ["#2f6fde", "#38d6c4", "#4b5563", "#c4b5fd", "#f59e0b", "#9ca3af", "#ef4444", "#22c55e"]


def ring(segments, r=40):
    """segments: [(label, count, color)] -> data for a multi-segment donut (empty segments dropped)."""
    total = sum(c for _, c, _ in segments)
    circ = 2 * math.pi * r
    out, done = [], 0.0
    for label, count, color in segments:
        if count <= 0 or total == 0:
            continue
        frac = count / total
        out.append({"label": label, "count": count, "color": color, "dash": round(circ * frac, 2),
                    "offset": round(-circ * done, 2)})
        done += frac
    return {"r": r, "circ": round(circ, 2), "segs": out, "total": total,
            "legend": [{"label": l, "count": c, "color": col} for l, c, col in segments]}


def _fit(s, n):
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def bars(items, width=240, row=28, label_w=88):
    """items: [(label, count)] -> horizontal bar chart data."""
    items = [i for i in items if i[1] > 0]
    top = max([c for _, c in items] or [1])
    span = width - label_w - 30
    return {"w": width, "h": max(row * len(items), row), "lw": label_w,
            "rows": [{"label": _fit(str(l), label_w // 8), "count": c, "y": i * row, "len": max(2, round(span * c / top))}
                     for i, (l, c) in enumerate(items)]}


def columns(items, width=240, height=150):
    """items: [(label, count)] -> vertical column chart data (e.g. enrolments per month)."""
    top = max([c for _, c in items] or [1]) or 1
    n = max(len(items), 1)
    slot = width / n
    plot = height - 34
    return {"w": width, "h": height, "base": plot + 14,
            "cols": [{"label": l, "count": c, "x": round(i * slot + slot * 0.25), "bw": round(slot * 0.5),
                      "bh": round(plot * c / top) if c else 0, "cx": round(i * slot + slot / 2)}
                     for i, (l, c) in enumerate(items)]}

"""Latest Windows builds from Microsoft's release health pages (Windows 10 and 11 release information).
The history tables list every update with its type: "B" = monthly security update, "D" = optional preview,
"OOB" = out-of-band fix. A PC counts as up to date when it has the newest non-preview build of its version."""
import json
import os
import threading
import time
import urllib.request
from html.parser import HTMLParser

from . import config

URLS = ["https://learn.microsoft.com/en-us/windows/release-health/release-information",
        "https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information"]
UA = "omdm (+https://github.com/Benicio-vonFelten/omdm)"
_LOCK = threading.Lock()
_CACHE = {"mtime": None, "data": None}


class _Tables(HTMLParser):
    """Collects every <table> as a list of rows of cell texts."""

    def __init__(self):
        super().__init__()
        self.tables, self._row, self._cell, self._depth = [], None, None, 0

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.tables.append([])
            self._depth += 1
        elif tag == "tr" and self._depth:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join("".join(self._cell).split()))
            self._cell = None
        elif tag == "tr" and self._row is not None and self.tables:
            self.tables[-1].append(self._row)
            self._row = None
        elif tag == "table" and self._depth:
            self._depth -= 1

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)


def _split(build):
    try:
        major, minor = build.strip().split(".")[:2]
        return int(major), int(minor)
    except ValueError:
        return None


def parse(html):
    """-> {"builds": {major: {"latest": minor, "latest_any": minor, "date": ...}}, "versions": {major: {...}}}"""
    p = _Tables()
    p.feed(html)
    builds, versions = {}, {}
    for t in p.tables:
        if not t:
            continue
        head = [h.lower() for h in t[0]]
        if "update type" in head and "build" in head:            # release history
            iu, ib, idate = head.index("update type"), head.index("build"), head.index("availability date")
            for r in t[1:]:
                if len(r) <= max(iu, ib, idate):
                    continue
                b = _split(r[ib])
                if not b:
                    continue
                e = builds.setdefault(b[0], {"latest": 0, "latest_any": 0, "date": ""})
                e["latest_any"] = max(e["latest_any"], b[1])
                if not r[iu].strip().endswith(" D"):                # previews don't count as "missing"
                    if b[1] > e["latest"]:
                        e["latest"], e["date"] = b[1], r[idate]
        elif "latest build" in head and "version" in head:        # current versions overview
            iv, ib = head.index("version"), head.index("latest build")
            iend = next((i for i, h in enumerate(head) if h.startswith("end of updates: home")), None)
            for r in t[1:]:
                if len(r) <= ib:
                    continue
                b = _split(r[ib])
                if b:
                    versions.setdefault(b[0], {"version": r[iv].split()[0] if r[iv] else "",
                                                "end_home_pro": r[iend] if iend is not None and len(r) > iend else ""})
    return {"builds": builds, "versions": versions}


def _path():
    return os.path.join(config.get().data_dir, "windows-versions.json")


def refresh():
    merged = {"builds": {}, "versions": {}, "fetched": time.time()}
    for url in URLS:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status != 200:
                raise OSError(f"{url}: HTTP {r.status}")
            data = parse(r.read(4 * 1024 * 1024).decode("utf-8", "replace"))
        for k in ("builds", "versions"):
            merged[k].update({str(m): v for m, v in data[k].items()})
    if len(merged["builds"]) < 2:
        raise ValueError("Microsoft's page changed - no builds found")
    tmp = _path() + ".tmp"
    with open(tmp, "w") as f:
        json.dump(merged, f)
    os.replace(tmp, _path())
    return merged


def _data():
    with _LOCK:
        try:
            m = os.path.getmtime(_path())
        except OSError:
            return None
        if m != _CACHE["mtime"]:
            with open(_path()) as f:
                _CACHE.update(mtime=m, data=json.load(f))
        return _CACHE["data"]


def status(os_version):
    """"10.0.19045.6456" -> {"state": "current"|"update", "latest": "19045.7850", "eou": "End of updates"} or None"""
    d = _data()
    parts = (os_version or "").split(".")
    if not d or len(parts) < 4:
        return None
    try:
        major, minor = int(parts[2]), int(parts[3])
    except ValueError:
        return None
    b = d["builds"].get(str(major))
    if not b or not b.get("latest"):
        return None
    v = d["versions"].get(str(major), {})
    out = {"state": "update" if minor < b["latest"] else "current", "latest": f"{major}.{b['latest']}",
           "version": v.get("version", ""), "eou": v.get("end_home_pro", "")}
    return out


def loop(stop):
    while True:
        try:
            refresh()
        except Exception as e:  # noqa: BLE001 - keep the old list, try again later
            print(f"Windows version feed: {e}", flush=True)
        if stop.wait(12 * 3600):
            return

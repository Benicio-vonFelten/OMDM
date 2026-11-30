"""Builds the Windows policy list from Microsoft's Policy CSP DDF v2 zip (uploaded by an admin, never shipped:
Microsoft's descriptions stay on the admin's server). Download: https://www.microsoft.com/download/details.aspx?id=108388"""
import hashlib
import io
import re
import zipfile

import defusedxml.ElementTree as ET

MAX_ZIP = 20 * 1024 * 1024
MAX_TOTAL = 80 * 1024 * 1024


class DDFError(ValueError):
    pass


PRO = {"0x30", "0x31"}          # Windows Pro / Pro N (edition IDs used in EditionAllowList)


def text(el, path):
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text else ""


def human(name):
    name = re.sub(r"_\d+$", "", name)
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name).replace("_", " ").strip()




def build_from_zip(data, label="uploaded"):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise DDFError("not a zip file")
    files = [i for i in z.infolist() if i.filename.endswith("_AreaDDF.xml") and not i.is_dir()]
    if not files:
        raise DDFError("no *_AreaDDF.xml files in this zip - is it Microsoft's DDF v2 download?")
    if sum(i.file_size for i in files) > MAX_TOTAL:
        raise DDFError("zip too large when unpacked")
    out, seen = [], set()
    M = "{http://schemas.microsoft.com/MobileDevice/DM}"
    for info in sorted(files, key=lambda i: i.filename):
        raw = z.read(info).decode("utf-8-sig", errors="replace")
        raw = re.sub(r"<!DOCTYPE.*?\]>", "", raw, flags=re.S)
        try:
            root = ET.fromstring(raw, forbid_dtd=True)
        except Exception:
            continue

        def walk(n, path):
            name = text(n, "NodeName")
            p = text(n, "Path")
            cur = f"{p}/{name}" if p else f"{path}/{name}"
            kids = n.findall("Node")
            if kids:
                for k in kids:
                    walk(k, cur)
                return
            props = n.find("DFProperties")
            if props is None or "/Policy/Config/" not in cur or not name:
                return
            acc = {a.tag for a in props.find("AccessType")} if props.find("AccessType") is not None else set()
            if not acc & {"Replace", "Add"}:
                return
            fmt_el = props.find("DFFormat")
            fmt = fmt_el[0].tag if fmt_el is not None and len(fmt_el) else "chr"
            if fmt not in ("int", "bool", "chr"):
                return                                   # b64/xml blobs: not offered in the editor
            app = props.find(f"{M}Applicability")
            builds = text(app, f"{M}OsBuildVersion") if app is not None else ""
            editions = set((text(app, f"{M}EditionAllowList") if app is not None else "").lower().replace(" ", "").split(";"))
            av = props.find(f"{M}AllowedValues")
            vt = av.get("ValueType") if av is not None else None
            parts = cur.split("/")
            scope, area = parts[1], parts[parts.index("Config") + 1]
            item = {"loc": cur, "scope": scope, "area": area, "name": name, "fmt": fmt,
                    "desc": re.sub(r"\s+", " ", text(props, "Description"))[:700],
                    "default": text(props, "DefaultValue"), "build": builds.split(",")[0].strip(),
                    "pro": bool(editions & PRO) or not editions - {""}}
            if vt == "ADMX":
                ab = av.find(f"{M}AdmxBacked")
                item["kind"] = "admx"
                parts_ = (ab.get("Area", "") if ab is not None else "").split("~")
                item["cat"] = " › ".join(parts_[parts_.index("AT") + 1:] if "AT" in parts_ else parts_)
                item["file"] = ab.get("File", "") if ab is not None else ""
            elif vt == "ENUM":
                item["kind"] = "enum"
                item["enum"] = [[text(e, f"{M}Value"), re.sub(r"\s+", " ", text(e, f"{M}ValueDescription"))[:200]]
                                for e in av.findall(f"{M}Enum")]
            elif vt == "Range":
                m = re.match(r"\[?\s*(-?\d+)\s*-\s*(-?\d+)\s*\]?", text(av, f"{M}Value"))
                item["kind"] = "range"
                if m:
                    item["min"], item["max"] = int(m.group(1)), int(m.group(2))
            elif fmt == "bool":
                item["kind"] = "bool"
            elif fmt == "int":
                item["kind"] = "int"
            else:
                item["kind"] = "string"
            if not item["desc"] and item["kind"] == "admx":
                item["desc"] = f"Group Policy \"{human(name)}\" ({item['file']})"
            item["title"] = human(name)
            item["id"] = hashlib.sha1(cur.encode()).hexdigest()[:12]
            if item["id"] not in seen:
                seen.add(item["id"])
                out.append(item)
        for n in root.findall("Node"):
            walk(n, "")
    if len(out) < 100:
        raise DDFError("found too few policies - wrong file?")
    out.sort(key=lambda i: (i["area"].lower(), i["name"].lower(), i["scope"]))
    return {"meta": {"source": f"Microsoft Policy CSP DDF v2 ({label})", "count": len(out)}, "policies": out}

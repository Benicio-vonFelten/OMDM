"""Demo mode (MDM_DEMO=1): a public, read-only showcase with made-up devices.

- Anyone can open /admin with one click (no password); every change is refused with a friendly message.
- Device endpoints (enrollment, check-in, SCEP, packages, API, setup) do not exist - no real device can join.
- The data below is invented (documentation IP ranges, fake serials) and rebuilt every 6 hours;
  "last seen" times are kept fresh so the dashboard looks alive.
Never set MDM_DEMO on a real server: it opens the admin interface to the internet."""
import base64
import hashlib
import json
import secrets
import time
import uuid

from . import config, db, profiles, secretbox, security

USER = "demo"
ALLOWED_POST = {"/admin/demo-login", "/admin/logout"}
BLOCKED = ("/setup", "/enroll", "/pkg", "/mdm", "/scep", "/internal", "/api", "/EnrollmentServer", "/ManagementServer",
           "/admin/login/passkey", "/admin/passkeys")
MAX_SESSIONS = 2000

MIN = 60
HOUR = 3600
DAY = 86400


def _id(name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "omdm-demo:" + name)).upper()


# ---------------- made-up fleet ----------------
# (key, platform, name, model code, model name, os, serial, seen ago (s), "asleep", city)
CITIES = {
    "zurich": ("Zürich", "Zurich", 47.3769, 8.5417, "203.0.113.24"),
    "bern": ("Bern", "Bern", 46.9480, 7.4474, "203.0.113.81"),
    "basel": ("Basel", "Basel-City", 47.5596, 7.5886, "198.51.100.17"),
    "lausanne": ("Lausanne", "Vaud", 46.5197, 6.6323, "198.51.100.140"),
    "luzern": ("Luzern", "Lucerne", 47.0502, 8.3093, "192.0.2.55"),
}

MAC_APPS = [("Safari", "com.apple.Safari", "27.2"), ("Microsoft Word", "com.microsoft.Word", "16.103"),
            ("Microsoft Excel", "com.microsoft.Excel", "16.103"), ("Slack", "com.tinyspeck.slackmacgap", "4.47.59"),
            ("Google Chrome", "com.google.Chrome", "142.0.7444.176"), ("zoom.us", "us.zoom.xos", "6.6.6"),
            ("1Password", "com.1password.1password", "8.11.16"), ("Visual Studio Code", "com.microsoft.VSCode", "1.106.2"),
            ("Figma", "com.figma.Desktop", "125.10.8"), ("Keynote", "com.apple.iWork.Keynote", "14.4")]
IOS_APPS = [("Microsoft Outlook", "com.microsoft.Office.Outlook", "4.2546.0"), ("Microsoft Teams", "com.microsoft.skype.teams", "7.31.1"),
            ("Slack", "com.tiny.Slack", "25.11.10"), ("1Password", "com.agilebits.onepassword-ios", "8.11.16"),
            ("Authenticator", "com.microsoft.azureauthenticator", "6.8.33")]

APPLE = [
    # key, platform, device name, label, model code, model name, os, serial, seen ago, asleep, city, FileVault/passcode, firewall
    ("mbp-anna", "macos", "Anna's MacBook Pro", "", "Mac15,6", "MacBook Pro", "latest:27", "C02DEMO0A1", 3 * MIN, False, "zurich", True, True),
    ("mbp-luca", "macos", "MacBook Pro", "luca-laptop", "Mac15,7", "MacBook Pro", "latest:26", "C02DEMO0B2", 40 * MIN, False, "bern", True, False),
    ("imac-reception", "macos", "iMac", "reception-imac", "Mac15,4", "iMac", "latest:27", "C02DEMO0C3", 6 * MIN, True, "zurich", True, True),
    ("mini-build", "macos", "Build Server", "", "Mac14,3", "Mac mini", "behind:27", "C02DEMO0D4", 2 * MIN, False, "zurich", False, True),
    ("mba-sara", "macos", "Sara's MacBook Air", "", "Mac16,12", "MacBook Air", "latest:27", "C02DEMO0E5", 3 * DAY, False, "lausanne", True, True),
    ("iphone-anna", "ios", "Anna's iPhone", "", "iPhone17,1", "iPhone 16 Pro", "latest:27", "F2LDEMO0F6", 4 * MIN, False, "zurich", True, None),
    ("iphone-marco", "ios", "iPhone", "marco-iphone", "iPhone15,4", "iPhone 15", "behind:26", "F2LDEMO0G7", 9 * MIN, False, "basel", True, None),
    ("ipad-meeting", "ios", "Meeting Room iPad", "", "iPad16,3", "iPad Pro (11-inch, M4)", "latest:27", "DMPDEMO0H8", 2 * HOUR, False, "luzern", False, None),
]

WINDOWS = [
    # key, device name, label, manufacturer, model, edition, build, serial, seen ago, city, bitlocker, firewall, ram MB, disk MB, free MB
    ("pc-accounting", "ACC-PC01", "accounting-pc", "Lenovo", "ThinkCentre M90q Gen 5", "Windows 11 Pro", "behind:26200",
     "PF4DEMO01", 2 * MIN, "bern", "1", "0", 32768, 512000, 301000),
    ("laptop-tom", "TOM-LAPTOP", "", "Dell Inc.", "Latitude 7450", "Windows 11 Enterprise", "latest:26200",
     "8XDEMO02", 5 * MIN, "zurich", "1", "0", 16384, 512000, 122000),
    ("pc-workshop", "WORKSHOP-PC", "workshop-pc", "HP", "EliteDesk 800 G6", "Windows 10 Pro", "latest:19045",
     "CZCDEMO03", 6 * HOUR, "basel", "0", "1", 8192, 256000, 41000),
]

PENDING = ("mbp-new", "macos", "MacBook Air", "", "Mac16,13", "MacBook Air", "latest:27", "C02DEMO0J9", 1 * MIN, False, "zurich", True, True)


# Used until the live feeds (Apple / Microsoft) have been fetched once; afterwards the demo follows them,
# so "up to date" devices stay up to date. Values as of November 2026.
FALLBACK = {"macOS": {"27": ["27.2.1", "27.2"], "26": ["26.7.3", "26.7.2"]},
            "iOS": {"27": ["27.2.1", "27.2"], "26": ["26.7.3", "26.7.2"]},
            "windows": {"26200": 7171, "26100": 7171, "19045": 6456}}


def _apple_version(plat, spec):
    from . import osfeed
    how, major = spec.split(":")
    name = "iOS" if plat == "ios" else "macOS"
    feed = osfeed._load() or {}
    vers = sorted({r["version"] for r in feed.get(name) or [] if r["version"].split(".")[0] == major}, key=osfeed.vt,
                  reverse=True) or FALLBACK[name][major]
    return vers[min(1, len(vers) - 1)] if how == "behind" else vers[0]


def _win_version(spec):
    from . import winfeed
    how, build = spec.split(":")
    b = ((winfeed._data() or {}).get("builds") or {}).get(build) or {}
    minor = b.get("latest") or FALLBACK["windows"][build]
    return f"10.0.{build}.{minor - 300 if how == 'behind' else minor}"


def feeds_ready():
    from . import osfeed, winfeed
    return bool(osfeed._load()) and bool(winfeed._data())


def _geo(city):
    name, region, lat, lon, ip = CITIES[city]
    return ip, {"city": name, "region": region, "country": "CH", "lat": lat, "lon": lon}


def _apple(c, now, row, status="approved", lib=None):
    key, plat, name, label, code, model, osv, serial, ago, asleep, city, enc, fw = row
    osv = _apple_version(plat, osv)
    udid = _id(key)
    ip, g = _geo(city)
    ios = plat == "ios"
    cap = 512.0 if not ios else 256.0
    info = {"DeviceName": name, "ModelName": model, "Model": code, "ProductName": code, "OSVersion": osv,
            "SerialNumber": serial, "UDID": udid, "DeviceCapacity": cap, "AvailableDeviceCapacity": round(cap * 0.41, 1),
            # Anna's iPhone is a supervised company phone (Apple Business Manager): shows Lost Mode, App Store apps ...
            "IsSupervised": key == "iphone-anna", "IsMDMLostModeEnabled": False if ios else None,
            "IsActivationLockEnabled": False, "IsDeviceLocatorServiceEnabled": True,
            "WiFiMAC": "02:00:5e:10:" + hashlib.sha256(key.encode()).hexdigest()[:2] + ":01"}
    if ios:
        if key.startswith("iphone"):                     # made-up SIM data (all-zero IMEI)
            info.update(IMEI="00 000000 000000 0", CellularTechnology=3, DataRoamingEnabled=False,
                        PersonalHotspotEnabled="anna" in key)
        info.update(BatteryLevel=0.72, IsCloudBackupEnabled=True, LastCloudBackupDate=_iso(now - 9 * HOUR),
                    IsRoaming=False, CurrentCarrierNetwork="Swisscom" if "anna" in key else "Sunrise",
                    SubscriberCarrierNetwork="Swisscom" if "anna" in key else "Sunrise",
                    PhoneNumber="" if key.startswith("ipad") else "+41 79 000 00 " + str(10 + len(key)))
        sec = {"PasscodePresent": enc, "PasscodeCompliant": enc, "HardwareEncryptionCaps": 3}
    else:
        info.update(SystemIntegrityProtectionEnabled=True, BatteryLevel=0.88 if "mb" in key else None)
        sec = {"FDE_Enabled": enc, "SystemIntegrityProtectionEnabled": True,
               "FirewallSettings": {"FirewallEnabled": fw, "BlockAllIncoming": False, "StealthMode": bool(fw)}}
    info = {k: v for k, v in info.items() if v is not None}
    apps = [{"name": n, "id": i, "version": v} for n, i, v in (IOS_APPS if ios else MAC_APPS)]
    profs = [{"id": profiles.ENROLL_ID, "name": "MDM enrollment", "managed": True, "org": "Example Corp"}]
    for pid, pname, ident, pplat in (lib or []):
        if pplat in ("all", plat):
            profs.append({"id": ident, "name": pname, "managed": True, "org": "Example Corp"})
    last = now - ago
    c.execute("""INSERT INTO devices (udid, serial, model, name, os_version, status, enrolled_at, last_seen, last_inventory,
                 info, security, apps, profiles, public_ip, ip_seen, geo, platform, last_notnow, last_ack, label)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (udid, serial, model, name, osv, status, now - _enrolled(key), last, last - 20 * MIN,
               json.dumps(info), json.dumps(sec), json.dumps(apps), json.dumps(profs), ip, last, json.dumps(g), plat,
               last if asleep else None, None if asleep else last, label or None))
    c.execute("INSERT INTO ip_history (udid, ip, first_seen, last_seen, geo) VALUES (?,?,?,?,?)",
              (udid, ip, now - _enrolled(key), last, json.dumps(g)))
    return udid


def _windows(c, now, row):
    key, name, label, man, model, edition, build, serial, ago, city, bl, fw, ram, disk, free = row
    build = _win_version(build)
    udid = _id(key)
    ip, g = _geo(city)
    old = build.startswith("10.0.19045")
    info = {"device_name": name, "dns_name": name, "manufacturer": man, "model": model, "edition": edition,
            "edition_id": edition.replace("Windows ", "").replace(" ", ""), "os_version": build, "serial": serial,
            "ram_mb": str(ram), "storage_mb": str(disk), "free_storage_mb": str(free), "arch": "9",
            "bitlocker": bl, "firewall": fw, "antivirus": "0", "av_signatures": "1", "antispyware": "0",
            "secure_boot": "2" if old else "1", "tpm_version": "2.0", "tpm_maker": "INTC" if man != "Dell Inc." else "STM",
            "uac": "1", "vbs": "4" if old else "0", "language": "de-CH", "domain": "WORKGROUP",
            "resolution": "2560x1440" if "pc" in key else "1920x1200", "bios": f"{man} BIOS 1.{len(key)}.0",
            "defender_on": "1", "defender_realtime": "1", "defender_tamper": "0" if old else "1",
            "defender_sig_old": "1" if old else "0", "defender_sig": "1.441.212.0" if old else "1.443.618.0",
            "defender_quickscan": _iso(now - (4 * DAY if old else 7 * HOUR)), "defender_reboot": "0", "is_vm": "0",
            "battery_percent": "64" if "laptop" in key else "", "local_time": _iso(now),
            "net": {"02005E10" + hashlib.sha256(key.encode()).hexdigest()[:4].upper():
                    {"IPAddressV4": "10.10.20." + str(30 + len(key)), "IPAddressV6": "", "IsConnected": "true"}}}
    sec = {"bitlocker": bl, "firewall": fw, "antivirus": "0"}
    last = now - ago
    c.execute("""INSERT INTO devices (udid, serial, model, name, os_version, status, enrolled_at, last_seen, last_inventory,
                 info, security, public_ip, ip_seen, geo, platform, label)
                 VALUES (?,?,?,?,?,'approved',?,?,?,?,?,?,?,?,'windows',?)""",
              (udid, serial, f"{man.replace(' Inc.', '')} {model}", name, build, now - _enrolled(key), last, last - 30 * MIN,
               json.dumps(info), json.dumps(sec), ip, last, json.dumps(g), label or None))
    c.execute("""INSERT INTO win_devices (udid, device_id, cred_hash, cert_thumb, created) VALUES (?,?,?,?,?)""",
              (udid, "demo-" + key, security.sha256(secrets.token_hex(16)), hashlib.sha1(key.encode()).hexdigest().upper(),
               now - _enrolled(key)))
    c.execute("INSERT INTO ip_history (udid, ip, first_seen, last_seen, geo) VALUES (?,?,?,?,?)",
              (udid, ip, now - _enrolled(key), last, json.dumps(g)))
    return udid


def _enrolled(key):
    return (int(hashlib.sha256(key.encode()).hexdigest()[:6], 16) % 150 + 3) * DAY


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _seal(data):
    return secretbox.seal(base64.b64encode(data).decode())


def _cmd(c, udid, rt, summary, when, status="Acknowledged", by="anna", error=None):
    cid = str(uuid.uuid4()).upper()
    c.execute("""INSERT INTO commands (uuid, udid, request_type, summary, created_by, created, status, error, updated)
                 VALUES (?,?,?,?,?,?,?,?,?)""", (cid, udid, rt, summary, by, when, status, error,
                                                  None if status == "queued" else when + 40))
    return cid


WIN_BASELINE = [
    {"id": "051c950834ad", "loc": "./Device/Vendor/MSFT/Policy/Config/Camera/AllowCamera", "fmt": "int", "value": "0",
     "title": "Allow Camera"},
    {"id": "85232add3c7a", "loc": "./Device/Vendor/MSFT/Policy/Config/Update/ActiveHoursStart", "fmt": "int", "value": "7",
     "title": "Active Hours Start"},
    {"id": "a7443e308a22", "loc": "./Device/Vendor/MSFT/Policy/Config/Update/ActiveHoursEnd", "fmt": "int", "value": "19",
     "title": "Active Hours End"},
    {"id": "4ccd99deda85", "loc": "./Device/Vendor/MSFT/Policy/Config/Defender/AllowRealtimeMonitoring", "fmt": "int",
     "value": "1", "title": "Allow Realtime Monitoring"},
    {"id": "b26904710141", "loc": "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength", "fmt": "int",
     "value": "8", "title": "Min Device Password Length"},
]

TABLES = ("devices", "commands", "ip_history", "packages", "wifi_networks", "config_profiles", "profile_deployments",
          "store_apps", "audit", "enroll_tokens", "win_codes", "win_devices", "win_queue", "api_tokens", "flash",
          "login_failures", "win_failures")


def seed():
    """Rebuilds the whole demo data set (keeps the demo user and its sessions)."""
    now = time.time()
    pw = security.hash_password(secrets.token_urlsafe(24))     # nobody knows the passwords
    with db.tx() as c:
        for t in TABLES:
            c.execute(f"DELETE FROM {t}")
        c.execute("DELETE FROM admins WHERE username != ?", (USER,))
        if not c.execute("SELECT 1 FROM admins WHERE username=?", (USER,)).fetchone():
            c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created, role) VALUES (?,?,?,?,'admin')",
                      (USER, pw, security.new_totp_secret(), now - 90 * DAY))
        for u, role, ago in (("anna", "admin", 2 * HOUR), ("tom", "helpdesk", 1 * DAY), ("lea", "viewer", 9 * DAY)):
            c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created, role, last_login) VALUES (?,?,?,?,?,?)",
                      (u, pw, security.new_totp_secret(), now - 120 * DAY, role, now - ago))
        c.execute("""INSERT INTO api_tokens (name, token_hash, prefix, created_by, created, last_used, last_ip)
                     VALUES ('Inventory export (Grafana)', ?, 'mdmapi_dEm0', 'anna', ?, ?, '10.10.20.5')""",
                  (security.sha256(secrets.token_hex(16)), now - 30 * DAY, now - 25 * MIN))

        # library: profiles, Wi-Fi, an app package
        lib = []
        for name, ptype, plat, desc, form in (
                ("Passcode policy", "passcode", "all", "6+ characters, locks after 5 minutes",
                 {"minLength": "6", "maxInactivity": "5", "allowSimple": "0"}),
                ("Screen lock", "screenlock", "macos", "Password right after the screen saver", {}),
                ("Automatic updates", "autoupdate", "macos", "Download and install macOS updates", {}),
                ("Company apps web clip", "webclip", "ios", "Intranet on the home screen",
                 {"label": "Intranet", "url": "https://intranet.example.org"})):
            try:
                ident, data = profiles.library_profile(ptype, name, _Form(form), plat)
            except profiles.ProfileError:
                continue
            cur = c.execute("""INSERT INTO config_profiles (name, description, platform, ptype, identifier, payload_enc, created,
                               auto_deploy) VALUES (?,?,?,?,?,?,?,?)""",
                            (name, desc, plat, ptype, ident, _seal(data), now - 60 * DAY, 1 if ptype == "passcode" else 0))
            lib.append((cur.lastrowid, name, ident, plat))
        win_payload = json.dumps(WIN_BASELINE).encode()
        wid = c.execute("""INSERT INTO config_profiles (name, description, platform, ptype, identifier, payload_enc, created)
                           VALUES (?,?,?,?,?,?,?)""", ("Windows baseline", "Camera off, active hours 7-19, Defender on",
                                                       "windows", "winpolicy",
                                                       "win:" + hashlib.sha256(win_payload).hexdigest()[:16],
                                                       _seal(win_payload), now - 40 * DAY)).lastrowid
        c.execute("""INSERT INTO wifi_networks (name, ssid, security, hidden, secret_enc, created, auto_deploy)
                     VALUES ('Office', 'ExampleCorp', 'WPA2', 0, ?, ?, 1)""", (secretbox.seal("not-a-real-password"), now - 80 * DAY))
        c.execute("""INSERT INTO wifi_networks (name, ssid, security, hidden, eap, username, secret_enc, server_names, created)
                     VALUES ('Office (802.1X)', 'ExampleCorp-Secure', 'WPA2-Enterprise', 0, 'PEAP', '', ?, 'radius.example.org', ?)""",
                  (secretbox.seal(""), now - 50 * DAY))
        c.execute("""INSERT INTO packages (name, filename, stored_as, url_token, sha256, size, bundle_id, version, created)
                     VALUES ('Company Portal', 'CompanyPortal-3.2.pkg', 'demo-none', ?, ?, 48211456, 'org.example.portal', '3.2', ?)""",
                  (secrets.token_urlsafe(24), hashlib.sha256(b"demo").hexdigest(), now - 20 * DAY))

        # devices
        ids = {}
        for row in APPLE:
            ids[row[0]] = _apple(c, now, row, lib=lib)
        ids[PENDING[0]] = _apple(c, now, PENDING, status="pending")
        for row in WINDOWS:
            ids[row[0]] = _windows(c, now, row)

        # command history
        for key, udid in ids.items():
            plat = next((r[1] for r in APPLE + [PENDING] if r[0] == key), "windows")
            base = now - _enrolled(key)
            if plat == "windows":
                _cmd(c, udid, "Inventory", "Inventory", base + 60, by="system")
                cid = _cmd(c, udid, "WinPolicy", "Windows policies: Windows baseline", base + 3 * HOUR)
                c.execute("INSERT INTO profile_deployments VALUES (?,?,?,?,?)", (wid, udid, cid, "install", base + 3 * HOUR))
                _cmd(c, udid, "Inventory", "Inventory", now - 50 * MIN, by="system")
                continue
            for rt in ("DeviceInformation", "SecurityInfo", "InstalledApplicationList", "ProfileList"):
                _cmd(c, udid, rt, rt, base + 30, by="system")
            if key == PENDING[0]:
                continue
            for pid, pname, ident, pplat in lib:
                if pplat in ("all", plat):
                    cid = _cmd(c, udid, "InstallProfile", f"Profile: {pname}", base + 2 * HOUR)
                    c.execute("INSERT INTO profile_deployments VALUES (?,?,?,?,?)", (pid, udid, cid, "install", base + 2 * HOUR))
            _cmd(c, udid, "DeviceInformation", "DeviceInformation", now - 3 * HOUR, by="system")
        _cmd(c, ids["mbp-luca"], "InstallApplication", "App: Company Portal 3.2", now - 2 * DAY)
        _cmd(c, ids["imac-reception"], "RestartDevice", "Restart", now - 4 * HOUR, by="tom")
        _cmd(c, ids["mba-sara"], "InstallProfile", "Wi-Fi: Office", now - 3 * DAY - HOUR, status="NotNow")
        _cmd(c, ids["iphone-marco"], "DeviceLock", "Lock", now - 6 * DAY, by="tom")

        # enrollment links / Windows codes (hashes of random values - they can't be used)
        for label, ago, used in (("MacBook for new colleague", 2 * HOUR, False), ("Anna's iPhone", 40 * DAY, True)):
            c.execute("""INSERT INTO enroll_tokens (token_hash, challenge_hash, label, created_by, created, expires,
                         downloaded, scep_used) VALUES (?,?,?,?,?,?,?,?)""",
                      (security.sha256(secrets.token_hex(16)), security.sha256(secrets.token_hex(16)), label, "anna",
                       now - ago, now - ago + 7 * DAY, now - ago + 600 if used else None, now - ago + 620 if used else None))
        c.execute("INSERT INTO win_codes (code_hash, created, expires, created_by) VALUES (?,?,?,?)",
                  (security.sha256(secrets.token_hex(16)), now - HOUR, now + 23 * HOUR, "anna"))

        # audit log
        for ago, who, action, target, detail in (
                (95 * DAY, "anna", "login", "anna", ""), (60 * DAY, "anna", "profile-create", "Passcode policy", "passcode all"),
                (40 * DAY, "anna", "profile-create", "Windows baseline", "winpolicy windows"),
                (40 * DAY - HOUR, "anna", "windows-settings", "windows", "enabled, check-in every 5 min"),
                (20 * DAY, "anna", "package-upload", "Company Portal", "3.2"),
                (6 * DAY, "tom", "lock", ids["iphone-marco"], "lock screen"),
                (2 * DAY, "anna", "install", ids["mbp-luca"], "Company Portal 3.2"),
                (4 * HOUR, "tom", "restart", ids["imac-reception"], ""),
                (2 * HOUR, "anna", "enroll-link", "MacBook for new colleague", "valid 7 days"),
                (HOUR, "anna", "win-code", "windows", "valid 24 h")):
            c.execute("INSERT INTO audit (ts, admin, ip, action, target, detail) VALUES (?,?,?,?,?,?)",
                      (now - ago, who, "10.10.20.5", action, target, detail))
    db.set_setting("org_name", "Example Corp")
    db.set_setting("windows", {"enabled": True, "poll_minutes": 5})
    db.set_setting("compliance", None)
    db.set_setting("apns", {"topic": "com.apple.mgmt.External.00000000-0000-4000-8000-0000000d3e30",
                            "not_after": _iso(now + 290 * DAY)})
    db.set_setting("demo_seeded", {"at": now})


class _Form(dict):
    """Minimal stand-in for a submitted form (library_profile reads get/getlist)."""
    def getlist(self, k):
        v = self.get(k)
        return [] if v is None else v if isinstance(v, list) else [v]


def keep_fresh():
    """Online devices keep answering: move their "last seen" forward (each keeps its own offset)."""
    now = time.time()
    with db.conn() as c:
        for row in APPLE + [PENDING]:
            if row[8] < HOUR:
                c.execute("UPDATE devices SET last_seen=?, ip_seen=? WHERE udid=?", (now - row[8], now - row[8], _id(row[0])))
                c.execute("UPDATE devices SET last_notnow=? WHERE udid=? AND last_notnow IS NOT NULL", (now - row[8], _id(row[0])))
                c.execute("UPDATE devices SET last_ack=? WHERE udid=? AND last_ack IS NOT NULL", (now - row[8], _id(row[0])))
        for row in WINDOWS:
            if row[8] < HOUR:
                c.execute("UPDATE devices SET last_seen=?, ip_seen=? WHERE udid=?", (now - row[8], now - row[8], _id(row[0])))


def loop(stop):
    last_seed, with_feeds = time.time(), feeds_ready()      # web.py seeded at startup
    while True:
        try:
            if time.time() - last_seed > 6 * HOUR or (not with_feeds and feeds_ready()):
                with_feeds = feeds_ready()
                seed()
                last_seed = time.time()
            keep_fresh()
        except Exception as e:  # noqa: BLE001 - the demo keeps running with the old data
            print("demo data:", str(e)[:300], flush=True)
        if stop.wait(5 * MIN):
            return


def login():
    """-> session token for the shared demo user (no password)."""
    with db.conn() as c:
        aid = c.execute("SELECT id FROM admins WHERE username=?", (USER,)).fetchone()[0]
        n = c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        if n > MAX_SESSIONS:
            c.execute("DELETE FROM sessions WHERE token_hash IN (SELECT token_hash FROM sessions ORDER BY last_seen LIMIT ?)",
                      (n - MAX_SESSIONS + 100,))
    return aid


def tiles():
    """The only map tiles the demo serves: those its own device pages show (no open tile proxy)."""
    from . import ui
    out = set()
    for _, _, lat, lon, _ in CITIES.values():
        m = ui.mapview(lat, lon)
        out |= {(t["z"], t["x"], t["y"]) for t in (m or {}).get("tiles", [])}
    return out


def enabled():
    return config.get().demo

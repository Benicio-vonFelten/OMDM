"""Simulated Mac against the real NanoMDM + SCEP + app (no Apple push, no Docker)."""
import base64, os, plistlib, re, subprocess, sys, time, uuid
import httpx, pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/home/claude/mdm/app")
from mdmapp import db, security  # noqa: E402

APP, SCEP, NANO = "http://127.0.0.1:18100", "http://127.0.0.1:18102/scep", "http://127.0.0.1:19000"
LAN = {"X-Real-IP": "10.20.30.20"}
UDID = "AAAA1111-2222-3333-4444-555566667777"
TOPIC = "com.apple.mgmt.External.00000000-test"
ok = lambda cond, what: print(("  OK    " if cond else "  FAIL  ") + what) or (cond or sys.exit(1))

# ---------- admin session (directly in the DB, like a logged-in browser) ----------
secret = pyotp.random_base32()
with db.conn() as c:
    c.execute("INSERT OR IGNORE INTO admins (username, pw_hash, totp_secret, created) VALUES ('ben', ?, ?, ?)",
              (security.hash_password("correct horse battery"), secret, time.time()))
    aid = c.execute("SELECT id FROM admins WHERE username='ben'").fetchone()[0]
    c.execute("UPDATE admins SET totp_secret=?, totp_last_step=0 WHERE id=?", (secret, aid))
tok = security.create_session(aid, "10.20.30.20")
with db.conn() as c:
    csrf = c.execute("SELECT csrf FROM sessions WHERE token_hash=?", (security.sha256(tok),)).fetchone()[0]
adm = httpx.Client(base_url=APP, headers=LAN, cookies={"mdm_session": tok}, timeout=30, follow_redirects=True)

print("1. enrollment link + profile")
r = adm.post("/admin/enroll", data={"label": "Test Mac", "csrf": csrf})
url = re.search(r"https://mdm\.example\.test(/enroll/[A-Za-z0-9_-]+)", r.text).group(1)
prof = plistlib.loads(httpx.get(APP + url + "/profile.mobileconfig").content)
scep_p = [p for p in prof["PayloadContent"] if p["PayloadType"] == "com.apple.security.scep"][0]["PayloadContent"]
challenge = scep_p["Challenge"]
CN = dict(x[0] for x in scep_p["Subject"])["CN"]
ok(scep_p["URL"] == "https://mdm.example.test/scep", "profile points SCEP at /scep")

print("2. SCEP certificate (real scepserver + our one-time check)")
for f in ("csr.pem", "self.pem", "dev.pem", "dev2.pem", "dev3.pem", "dev.key"):
    if os.path.exists(f): os.unlink(f)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
open("/tmp/e2e/dev.key", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
def scep(ch, out):
    return subprocess.run(["/tmp/bin/scepclient", "-server-url", SCEP, "-challenge", ch, "-private-key", "/tmp/e2e/dev.key",
                           "-certificate", out, "-cn", CN, "-organization", "Example"], capture_output=True, text=True, timeout=60)
res = scep(challenge, "/tmp/e2e/dev.pem")
print(res.stdout[-600:], res.stderr[-600:]) if res.returncode else None
ok(res.returncode == 0 and os.path.exists("/tmp/e2e/dev.pem"), "certificate issued with the one-time challenge")
os.unlink("/tmp/e2e/dev.key"); open("/tmp/e2e/dev.key", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
res2 = scep(challenge, "/tmp/e2e/dev2.pem")
ok(res2.returncode != 0 and not os.path.exists("/tmp/e2e/dev2.pem"), "same challenge refused the second time")
res3 = scep("made-up-challenge", "/tmp/e2e/dev3.pem")
ok(res3.returncode != 0, "invented challenge refused")
cert = x509.load_pem_x509_certificate(open("/tmp/e2e/dev.pem", "rb").read())

def mdm(body, c=cert, k=key):
    data = plistlib.dumps(body)
    sig = pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(c, k, hashes.SHA256()).sign(
        serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
    h = {"Mdm-Signature": base64.b64encode(sig).decode()}
    if "MessageType" in body:
        h["Content-Type"] = "application/x-apple-aspen-mdm-checkin"     # what macOS sends for check-ins
    h["X-Real-IP"] = "203.0.113.10"          # what nginx would set; /mdm goes through the app like in production
    return httpx.put(APP + "/mdm", content=data, headers=h, timeout=30)

print("3. check-in with a forged certificate (not from our CA)")
fk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "MDM device")])
fc = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(fk.public_key()).serial_number(1).not_valid_before(
    datetime.now(timezone.utc) - timedelta(days=1)).not_valid_after(datetime.now(timezone.utc) + timedelta(days=9)).sign(fk, hashes.SHA256())
r = mdm({"MessageType": "Authenticate", "UDID": "FAKE0000-0000-0000-0000-000000000000", "Topic": TOPIC}, fc, fk)
ok(r.status_code >= 400, f"forged device refused by NanoMDM ({r.status_code})")

print("4. enrolment check-ins")
r = mdm({"MessageType": "Authenticate", "UDID": UDID, "Topic": TOPIC, "SerialNumber": "C02TEST1234", "Model": "Mac15,3",
         "ModelName": "MacBook Pro", "DeviceName": "Test Mac", "OSVersion": "26.1", "BuildVersion": "25B78"})
ok(r.status_code == 200, f"Authenticate accepted ({r.status_code})")
r = mdm({"MessageType": "TokenUpdate", "UDID": UDID, "Topic": TOPIC, "Token": os.urandom(32), "PushMagic": str(uuid.uuid4())})
ok(r.status_code == 200, f"TokenUpdate accepted ({r.status_code})")
time.sleep(2)
with db.conn() as c:
    d = c.execute("SELECT * FROM devices WHERE udid=?", (UDID,)).fetchone()
    n = c.execute("SELECT COUNT(*) FROM commands WHERE udid=?", (UDID,)).fetchone()[0]
ok(d is not None and d["status"] == "pending" and d["serial"] == "C02TEST1234", "device appears as pending in the app")
ok(n == 4, f"4 inventory commands queued ({n})")

ANSWERS = {
    "DeviceInformation": {"QueryResponses": {"DeviceName": "Test Mac", "OSVersion": "26.1", "SerialNumber": "C02TEST1234",
                                             "ModelName": "MacBook Pro", "IsSupervised": False, "DeviceCapacity": 994.6,
                                             "AvailableDeviceCapacity": 512.3}},
    "SecurityInfo": {"SecurityInfo": {"FDE_Enabled": True, "FirewallSettings": {"FirewallEnabled": True}}},
    "InstalledApplicationList": {"InstalledApplicationList": [{"Name": "Safari", "Identifier": "com.apple.Safari", "ShortVersion": "26.1"}]},
    "ProfileList": {"ProfileList": [{"PayloadIdentifier": "test.example.mdm.enroll", "PayloadDisplayName": "OMDM", "IsManaged": True}]},
}

def drain():
    """Like a Mac after a push: fetch commands until the queue is empty, answer each."""
    got = []
    r = mdm({"UDID": UDID, "Status": "Idle"})
    while r.status_code == 200 and r.content:
        cmd = plistlib.loads(r.content)
        rt = cmd["Command"]["RequestType"]
        got.append(cmd)
        r = mdm({"UDID": UDID, "Status": "Acknowledged", "CommandUUID": cmd["CommandUUID"], **ANSWERS.get(rt, {})})
    return got

print("5. the Mac fetches and answers the inventory commands")
got = drain(); time.sleep(2)
ok(sorted(c["Command"]["RequestType"] for c in got) == sorted(ANSWERS), "received all 4 inventory commands")
with db.conn() as c:
    d = c.execute("SELECT * FROM devices WHERE udid=?", (UDID,)).fetchone()
    st = [r[0] for r in c.execute("SELECT status FROM commands WHERE udid=?", (UDID,))]
ok(d["info"] and "512.3" in d["info"] and d["security"] and "Safari" in d["apps"], "inventory stored")
ok(set(st) == {"Acknowledged"}, f"all commands marked Acknowledged ({set(st)})")

print("6. pending Mac: Wi-Fi refused, then approve")
adm.post("/admin/wifi", data={"csrf": csrf, "name": "Office", "ssid": "Office", "security": "Enterprise", "username": "ben",
                               "password": "Radius-Pass-9", "eap": "PEAP", "server_names": "radius.example.org"})
with db.conn() as c:
    nid = c.execute("SELECT id FROM wifi_networks ORDER BY id DESC LIMIT 1").fetchone()[0]
r = adm.post(f"/admin/devices/{UDID}/wifi", data={"csrf": csrf, "network": str(nid)})
ok(r.status_code == 403, "Wi-Fi to a pending Mac refused")
adm.post(f"/admin/devices/{UDID}/approve", data={"csrf": csrf})

print("7. WPA2-Enterprise profile reaches the Mac")
r = adm.post(f"/admin/devices/{UDID}/wifi", data={"csrf": csrf, "network": str(nid)})
ok(r.status_code in (200, 303), f"queued ({r.status_code})")
got = drain()
p = plistlib.loads(got[0]["Command"]["Payload"])
eap = p["PayloadContent"][0]["EAPClientConfiguration"]
ok(got[0]["Command"]["RequestType"] == "InstallProfile" and eap["UserName"] == "ben" and eap["AcceptEAPTypes"] == [25], "InstallProfile with 802.1X settings")

print("8. lock: needs the tick box")
adm.post(f"/admin/devices/{UDID}/lock", data={"csrf": csrf})
ok(drain() == [], "without tick box: nothing sent")
adm.post(f"/admin/devices/{UDID}/lock", data={"csrf": csrf, "ack": "1", "message": "Lost - call 044 000 00 00"})
got = drain()
ok(len(got) == 1 and got[0]["Command"]["RequestType"] == "DeviceLock" and len(got[0]["Command"]["PIN"]) == 6, "DeviceLock with 6-digit PIN delivered")
page = adm.get(f"/admin/devices/{UDID}").text
ok(got[0]["Command"]["PIN"] in page, "PIN visible to the admin")

with db.conn() as c:
    pip = c.execute("SELECT public_ip FROM devices WHERE udid=?", (UDID,)).fetchone()[0]
ok(pip == "203.0.113.10", f"public IP recorded through the /mdm proxy ({pip})")
print("9. other device cannot answer our commands")
with db.conn() as c:
    c.execute("INSERT INTO commands (uuid, udid, request_type, summary, created_by, created) VALUES ('X-1', 'BBBB1111-2222-3333-4444-555566667777', 'SecurityInfo', 'x', 't', ?)", (time.time(),))
mdm({"UDID": UDID, "Status": "Acknowledged", "CommandUUID": "X-1", **ANSWERS["SecurityInfo"]}); time.sleep(1)
with db.conn() as c:
    ok(c.execute("SELECT status FROM commands WHERE uuid='X-1'").fetchone()[0] == "queued", "foreign command result ignored")

print("10. admin area from outside the LAN")
r = httpx.get(APP + "/admin", headers={"X-Real-IP": "203.0.113.9", "Cookie": f"mdm_session={tok}"})
ok(r.status_code == 404, "404 from the internet, even with a valid session cookie")

print("11. unenroll = CheckOut")
mdm({"MessageType": "CheckOut", "UDID": UDID, "Topic": TOPIC}); time.sleep(1)
with db.conn() as c:
    ok(c.execute("SELECT status FROM devices WHERE udid=?", (UDID,)).fetchone()[0] == "removed", "device marked removed")
print("\nALL END-TO-END CHECKS PASSED")

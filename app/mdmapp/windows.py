"""Windows MDM (off by default): enrollment ([MS-MDE2]: discovery, [MS-XCEP] policy, [MS-WSTEP] enrollment)
and management ([MS-MDM] OMA-DM / SyncML 1.2 over HTTPS, MD5 digest auth like the OMA-DM spec).

Protocol shapes follow Microsoft's open specifications; Fleet's MIT-licensed Windows MDM
(github.com/fleetdm/fleet, server/service/microsoft_mdm.go) was used as a reference for what real Windows accepts.
"""
import base64
import json
import datetime as dt
import hashlib
import hmac
import secrets
import time
import uuid
from xml.sax.saxutils import escape

import defusedxml.ElementTree as ET
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import config, db, secretbox, security

NS = {"s": "http://www.w3.org/2003/05/soap-envelope", "a": "http://www.w3.org/2005/08/addressing",
      "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
      "wst": "http://docs.oasis-open.org/ws-sx/ws-trust/200512", "ac": "http://schemas.xmlsoap.org/ws/2006/12/authorization",
      "disc": "http://schemas.microsoft.com/windows/management/2012/01/enrollment", "sml": "SYNCML:SYNCML1.2"}
PROVIDER = "SelfHostedMDM"
MAX_BODY = 256 * 1024
CODE_TTL = 24 * 3600
NONCE_TTL = 3600
LOCK_SID = "*S-1-5-11"          # Authenticated Users: nobody can sign in at the PC while locked
DEFAULT = {"enabled": False, "poll_minutes": 5}

INVENTORY = {   # LocURI -> key in devices.info
    "./DevDetail/SwV": "os_version", "./DevInfo/Man": "manufacturer", "./DevInfo/Mod": "model",
    "./DevDetail/Ext/Microsoft/DeviceName": "device_name", "./DevDetail/Ext/Microsoft/OSPlatform": "edition",
    "./DevDetail/Ext/Microsoft/SMBIOSSerialNumber": "serial", "./DevDetail/Ext/Microsoft/TotalStorage": "storage_mb",
    "./DevDetail/Ext/Microsoft/TotalRAM": "ram_mb", "./DevDetail/Ext/Microsoft/ProcessorArchitecture": "arch",
    "./Vendor/MSFT/DeviceStatus/Compliance/EncryptionCompliance": "bitlocker",
    "./Vendor/MSFT/DeviceStatus/Firewall/Status": "firewall", "./Vendor/MSFT/DeviceStatus/Antivirus/Status": "antivirus",
    "./Vendor/MSFT/DeviceStatus/OS/Edition": "edition_id",
    # more details - every node checked against Microsoft's DDF v2 files (DevDetail, DeviceStatus, Defender)
    "./DevDetail/OEM": "oem", "./DevDetail/FwV": "firmware", "./DevDetail/HwV": "hardware_version",
    "./DevDetail/Ext/Microsoft/FreeStorage": "free_storage_mb", "./DevDetail/Ext/Microsoft/Resolution": "resolution",
    "./DevDetail/Ext/Microsoft/LocalTime": "local_time", "./DevDetail/Ext/Microsoft/DNSComputerName": "dns_name",
    "./DevDetail/Ext/Microsoft/SMBIOSVersion": "bios", "./DevDetail/Ext/Microsoft/SystemSKU": "sku",
    "./DevInfo/Lang": "language", "./Vendor/MSFT/DeviceStatus/DomainName": "domain",
    "./Vendor/MSFT/DeviceStatus/SecureBootState": "secure_boot", "./Vendor/MSFT/DeviceStatus/UAC/Status": "uac",
    "./Vendor/MSFT/DeviceStatus/TPM/SpecificationVersion": "tpm_version",
    "./Vendor/MSFT/DeviceStatus/TPM/ManufacturerIdTxt": "tpm_maker",
    "./Vendor/MSFT/DeviceStatus/Antivirus/SignatureStatus": "av_signatures",
    "./Vendor/MSFT/DeviceStatus/Antispyware/Status": "antispyware",
    "./Vendor/MSFT/DeviceStatus/Battery/Status": "battery_status",
    "./Vendor/MSFT/DeviceStatus/Battery/EstimatedChargeRemaining": "battery_percent",
    "./Vendor/MSFT/DeviceStatus/DeviceGuard/VirtualizationBasedSecurityStatus": "vbs",
    "./Vendor/MSFT/DeviceStatus/NetworkIdentifiers": "_net",
    "./Device/Vendor/MSFT/Defender/Health/DefenderEnabled": "defender_on",
    "./Device/Vendor/MSFT/Defender/Health/RtpEnabled": "defender_realtime",
    "./Device/Vendor/MSFT/Defender/Health/TamperProtectionEnabled": "defender_tamper",
    "./Device/Vendor/MSFT/Defender/Health/SignatureOutOfDate": "defender_sig_old",
    "./Device/Vendor/MSFT/Defender/Health/SignatureVersion": "defender_sig",
    "./Device/Vendor/MSFT/Defender/Health/QuickScanTime": "defender_quickscan",
    "./Device/Vendor/MSFT/Defender/Health/RebootRequired": "defender_reboot",
    "./Device/Vendor/MSFT/Defender/Health/IsVirtualMachine": "is_vm",
}
NET_PREFIX = "./Vendor/MSFT/DeviceStatus/NetworkIdentifiers/"
NET_KEYS = ("IPAddressV4", "IPAddressV6", "Type", "IsConnected")


def _app_name():
    n = config.get().org_name
    return n if "mdm" in n.lower() else n + " MDM"


def bitlocker_on(v):
    return None if v in (None, "") else str(v).strip().lower() in ("1", "true")


STATUS_TEXT = {"0": "on", "1": "off", "2": "on, but not for all networks", "3": "snoozed", "4": "not applicable"}
ARCH = {"0": "x86", "5": "ARM", "9": "x64", "12": "ARM64"}


def settings():
    s = db.get_setting("windows", None) or {}
    return {**DEFAULT, **s}


def enabled():
    return bool(settings()["enabled"])


def domain():
    """Users type name@<domain>; Windows then looks up enterpriseenrollment.<domain>."""
    host = config.get().public_host
    return config.get().windows_domain or (host.split(".", 1)[1] if host.count(".") >= 2 else host)


def win_host():
    return f"enterpriseenrollment.{domain()}"


def win_base():
    return f"https://{win_host()}"


# ---------------- CA that signs the PC certificates ----------------
def _ca():
    path = f"{config.get().data_dir}/windows-ca.json"
    try:
        with open(path) as f:
            d = db.jload(f.read(), {})
        key = serialization.load_pem_private_key(secretbox.open_(d["key"]).encode(), None)
        return x509.load_pem_x509_certificate(d["cert"].encode()), key
    except (OSError, KeyError, ValueError):
        pass
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{config.get().org_name} Windows MDM CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    import json
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps({"cert": cert.public_bytes(serialization.Encoding.PEM).decode(), "key": secretbox.seal(pem_key)}))
    return cert, key


def thumb(cert):
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()   # Windows cert store ID


def sign_csr(csr_der, device_id):
    csr = x509.load_der_x509_csr(csr_der)
    if not csr.is_signature_valid:
        raise ValueError("CSR signature invalid")
    pub = csr.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
        raise ValueError("RSA key of at least 2048 bits required")
    ca, key = _ca()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)]))
            .issuer_name(ca.subject).public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return ca, cert


# ---------------- one-time enrollment codes ----------------
def new_code(admin):
    code = "-".join(secrets.token_hex(3).upper() for _ in range(3))        # e.g. 4F1A2C-9B0D11-E3A7F0
    with db.conn() as c:
        c.execute("INSERT INTO win_codes (code_hash, created, expires, created_by) VALUES (?,?,?,?)",
                  (hashlib.sha256(code.encode()).hexdigest(), time.time(), time.time() + CODE_TTL, admin))
    return code


def _code_ok(code, consume=False):
    h = hashlib.sha256((code or "").strip().upper().encode()).hexdigest()
    with db.conn() as c:
        row = c.execute("SELECT * FROM win_codes WHERE code_hash=? AND used IS NULL AND expires > ?", (h, time.time())).fetchone()
        if row and consume:
            if not c.execute("UPDATE win_codes SET used=? WHERE id=? AND used IS NULL", (time.time(), row["id"])).rowcount:
                return None
    return row


def _throttled(ip):
    with db.conn() as c:
        c.execute("DELETE FROM win_failures WHERE ts < ?", (time.time() - 900,))
        return c.execute("SELECT COUNT(*) FROM win_failures WHERE ip=?", (ip,)).fetchone()[0] >= 10


def _fail(ip):
    with db.conn() as c:
        c.execute("INSERT INTO win_failures (ip, ts) VALUES (?,?)", (ip, time.time()))


# ---------------- SOAP helpers ----------------
async def _body(request):
    if not enabled():
        raise HTTPException(404)
    data = await request.body()
    if len(data) > MAX_BODY:
        raise HTTPException(413)
    return data


def _soap(action, relates, body, header_extra="", body_attrs=""):
    xml = (f'<s:Envelope xmlns:s="{NS["s"]}" xmlns:a="{NS["a"]}" '
           f'xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
           f'<s:Header><a:Action s:mustUnderstand="1">{action}</a:Action>'
           f'<a:RelatesTo>{escape(relates)}</a:RelatesTo>{header_extra}</s:Header>'
           f'<s:Body{body_attrs}>{body}</s:Body></s:Envelope>')
    return Response(xml.encode(), media_type="application/soap+xml; charset=utf-8")


def _fault(action, relates, code, text):
    body = (f'<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>{code}</s:Value></s:Subcode></s:Code>'
            f'<s:Reason><s:Text xml:lang="en-US">{escape(text)}</s:Text></s:Reason></s:Fault>')
    r = _soap(action, relates, body)
    r.status_code = 500
    return r


def _msgid(root):
    el = root.find("s:Header/a:MessageID", NS)
    return (el.text or "").strip()[:200] if el is not None else ""


def _username_token(root):
    tok = root.find("s:Header/wsse:Security/wsse:UsernameToken", NS)
    if tok is None:
        return None, None
    u, p = tok.find("wsse:Username", NS), tok.find("wsse:Password", NS)
    return (u.text or "").strip() if u is not None else "", (p.text or "").strip() if p is not None else ""


def _parse(data):
    try:
        return ET.fromstring(data, forbid_dtd=True)
    except Exception:
        raise HTTPException(400)


# ---------------- enrollment endpoints (public, on enterpriseenrollment.<domain>) ----------------
DISCOVER_ACTION = "http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse"
POLICY_ACTION = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse"
ENROLL_ACTION = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep"


def register(app):
    @app.get("/EnrollmentServer/Discovery.svc")
    def discovery_get():
        if not enabled():
            raise HTTPException(404)
        return Response(b"", status_code=200, media_type="text/html")

    @app.post("/EnrollmentServer/Discovery.svc")
    async def discovery(request: Request):
        root = _parse(await _body(request))
        aid = str(uuid.uuid4())
        body = (f'<DiscoverResponse xmlns="{NS["disc"]}"><DiscoverResult>'
                f'<AuthPolicy>OnPremise</AuthPolicy><EnrollmentVersion>4.0</EnrollmentVersion>'
                f'<EnrollmentPolicyServiceUrl>{win_base()}/EnrollmentServer/Policy.svc</EnrollmentPolicyServiceUrl>'
                f'<EnrollmentServiceUrl>{win_base()}/EnrollmentServer/Enrollment.svc</EnrollmentServiceUrl>'
                f'</DiscoverResult></DiscoverResponse>')
        extra = (f'<ActivityId CorrelationId="{aid}" xmlns="http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics">'
                 f'{aid}</ActivityId>')
        return _soap(DISCOVER_ACTION, _msgid(root), body, extra,
                     ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"')

    @app.post("/EnrollmentServer/Policy.svc")
    async def policy(request: Request):
        ip = security.client_ip(request)
        root = _parse(await _body(request))
        rel = _msgid(root)
        if _throttled(ip):
            return _fault(POLICY_ACTION, rel, "s:Authentication", "Too many attempts - wait 15 minutes")
        user, code = _username_token(root)
        if not _code_ok(code):
            _fail(ip)
            db.audit("windows", ip, "windows-enroll REFUSED", user or "-", "policy: wrong or used enrollment code")
            return _fault(POLICY_ACTION, rel, "s:Authentication", "Wrong or expired enrollment code")
        nil = 'xsi:nil="true"'
        body = (f'<GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">'
                f'<response><policyID /><policyFriendlyName {nil} xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />'
                f'<nextUpdateHours {nil} xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />'
                f'<policiesNotChanged {nil} xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />'
                f'<policies><policy><policyOIDReference>0</policyOIDReference><cAs {nil} /><attributes>'
                f'<commonName>MDMDevice</commonName><policySchema>3</policySchema>'
                f'<certificateValidity><validityPeriodSeconds>31536000</validityPeriodSeconds>'
                f'<renewalPeriodSeconds>15552000</renewalPeriodSeconds></certificateValidity>'
                f'<permission><enroll>true</enroll><autoEnroll>false</autoEnroll></permission>'
                f'<privateKeyAttributes><minimalKeyLength>2048</minimalKeyLength><keySpec {nil} />'
                f'<keyUsageProperty {nil} /><permissions {nil} /><algorithmOIDReference {nil} />'
                f'<provider>Microsoft Platform Crypto Provider</provider><provider>Microsoft Software Key Storage Provider</provider>'
                f'</privateKeyAttributes><revision><majorRevision>101</majorRevision><minorRevision>0</minorRevision></revision>'
                f'<supersededPolicies {nil} /><privateKeyFlags {nil} /><subjectNameFlags {nil} /><enrollmentFlags {nil} />'
                f'<generalFlags {nil} /><hashAlgorithmOIDReference>0</hashAlgorithmOIDReference><rARequirements {nil} />'
                f'<keyArchivalAttributes {nil} /><extensions {nil} /></attributes></policy></policies></response>'
                f'<cAs {nil} /><oIDs>'
                f'<oID><value>2.16.840.1.101.3.4.2.1</value><group>4</group><oIDReferenceID>0</oIDReferenceID><defaultName>szOID_NIST_sha256</defaultName></oID>'
                f'<oID><value>1.2.840.113549.1.1.1</value><group>3</group><oIDReferenceID>1</oIDReferenceID><defaultName>szOID_RSA_RSA</defaultName></oID>'
                f'</oIDs></GetPoliciesResponse>')
        return _soap(POLICY_ACTION, rel, body, "",
                     ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"')

    @app.post("/EnrollmentServer/Enrollment.svc")
    async def enrollment(request: Request):
        ip = security.client_ip(request)
        root = _parse(await _body(request))
        rel = _msgid(root)
        if _throttled(ip):
            return _fault(ENROLL_ACTION, rel, "s:Authentication", "Too many attempts - wait 15 minutes")
        user, code = _username_token(root)
        rst = root.find("s:Body/wst:RequestSecurityToken", NS)
        bst = rst.find("wsse:BinarySecurityToken", NS) if rst is not None else None
        ctx = {}
        if rst is not None:
            for item in rst.findall("ac:AdditionalContext/ac:ContextItem", NS):
                v = item.find("ac:Value", NS)
                ctx.setdefault(item.get("Name", ""), (v.text or "").strip()[:200] if v is not None else "")
        device_id = ctx.get("DeviceID", "")
        if bst is None or not device_id or not all(ch.isalnum() or ch in "-{}" for ch in device_id):
            return _fault(ENROLL_ACTION, rel, "s:MessageFormat", "Invalid enrollment request")
        row = _code_ok(code, consume=True)
        if not row:
            _fail(ip)
            db.audit("windows", ip, "windows-enroll REFUSED", user or "-", "enroll: wrong or used enrollment code")
            return _fault(ENROLL_ACTION, rel, "s:Authentication", "Wrong or expired enrollment code")
        try:
            ca, cert = sign_csr(base64.b64decode(bst.text or ""), device_id)
        except (ValueError, TypeError):
            return _fault(ENROLL_ACTION, rel, "s:MessageFormat", "Invalid certificate request")
        dm_user, dm_pass = device_id, secrets.token_urlsafe(24)
        cred_hash = hashlib.md5(f"{dm_user}:{dm_pass}".encode()).digest()       # OMA-DM syncml:auth-md5 needs MD5
        udid = "WIN-" + device_id.strip("{}").upper()
        now = time.time()
        with db.conn() as c:
            c.execute("""INSERT INTO devices (udid, name, os_version, status, enrolled_at, last_seen, platform, info)
                         VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(udid) DO UPDATE SET status='pending', enrolled_at=excluded.enrolled_at,
                         last_seen=excluded.last_seen, name=excluded.name""",
                      (udid, ctx.get("DeviceName") or device_id, ctx.get("OSVersion"), "pending", now, now, "windows",
                       json.dumps({"os_version": ctx.get("OSVersion"), "device_name": ctx.get("DeviceName"),
                                      "enrollment_type": ctx.get("EnrollmentType"), "hw_id": ctx.get("HWDevID")})))
            c.execute("""INSERT INTO win_devices (udid, device_id, cred_hash, cert_thumb, nonce, created) VALUES (?,?,?,?,NULL,?)
                         ON CONFLICT(udid) DO UPDATE SET device_id=excluded.device_id, cred_hash=excluded.cred_hash,
                         cert_thumb=excluded.cert_thumb, nonce=NULL""",
                      (udid, device_id, base64.b64encode(cred_hash).decode(), thumb(cert), now))
        db.audit("windows", ip, "windows-enroll", udid, f"{ctx.get('DeviceName')} {ctx.get('OSVersion')} (code by {row['created_by']})")
        store = "System" if ctx.get("EnrollmentType") == "Device" else "User"
        poll = str(max(1, int(settings()["poll_minutes"])))

        def parm(n, v, t=""):
            return f'<parm name="{n}" value="{escape(v, {chr(34): "&quot;"})}"' + (f' datatype="{t}"' if t else "") + " />"
        doc = (f'<wap-provisioningdoc version="1.1"><characteristic type="CertificateStore">'
               f'<characteristic type="Root"><characteristic type="System"><characteristic type="{thumb(ca)}">'
               f'{parm("EncodedCertificate", base64.b64encode(ca.public_bytes(serialization.Encoding.DER)).decode())}'
               f'</characteristic></characteristic></characteristic>'
               f'<characteristic type="My"><characteristic type="{store}"><characteristic type="{thumb(cert)}">'
               f'{parm("EncodedCertificate", base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode())}'
               f'</characteristic><characteristic type="PrivateKeyContainer" /></characteristic>'
               f'<characteristic type="WSTEP"><characteristic type="Renew">{parm("ROBOSupport", "true", "boolean")}'
               f'{parm("RenewPeriod", "60", "integer")}{parm("RetryInterval", "4", "integer")}</characteristic></characteristic>'
               f'</characteristic></characteristic>'
               f'<characteristic type="APPLICATION">{parm("PROVIDER-ID", PROVIDER)}{parm("APPID", "w7")}'
               f'{parm("NAME", _app_name())}{parm("ADDR", win_base() + "/ManagementServer/MDM.svc")}'
               f'{parm("CONNRETRYFREQ", "6")}{parm("INITIALBACKOFFTIME", "30000")}{parm("MAXBACKOFFTIME", "120000")}'
               f'{parm("DEFAULTENCODING", "application/vnd.syncml.dm+xml")}<parm name="BACKCOMPATRETRYDISABLED" />'
               f'<characteristic type="APPAUTH">{parm("AAUTHLEVEL", "CLIENT")}{parm("AAUTHTYPE", "DIGEST")}'
               f'{parm("AAUTHSECRET", "dummy")}{parm("AAUTHDATA", "nonce")}</characteristic>'
               f'<characteristic type="APPAUTH">{parm("AAUTHLEVEL", "APPSRV")}{parm("AAUTHTYPE", "DIGEST")}'
               f'{parm("AAUTHNAME", dm_user)}{parm("AAUTHSECRET", dm_pass)}{parm("AAUTHDATA", "nonce")}</characteristic>'
               f'</characteristic>'
               f'<characteristic type="DMClient"><characteristic type="Provider"><characteristic type="{PROVIDER}">'
               f'<characteristic type="Poll">{parm("AllUsersPollOnFirstLogin", "true", "boolean")}'
               f'{parm("PollOnLogin", "true", "boolean")}{parm("NumberOfFirstRetries", "0", "integer")}'
               f'{parm("IntervalForFirstSetOfRetries", poll, "integer")}{parm("NumberOfSecondRetries", "0", "integer")}'
               f'{parm("IntervalForSecondSetOfRetries", "0", "integer")}{parm("NumberOfRemainingScheduledRetries", "0", "integer")}'
               f'{parm("IntervalForRemainingScheduledRetries", "0", "integer")}</characteristic>'
               f'</characteristic></characteristic></characteristic></wap-provisioningdoc>')
        token = base64.b64encode(doc.encode()).decode()
        created = dt.datetime.now(dt.timezone.utc)
        sec = (f'<o:Security s:mustUnderstand="1" xmlns:o="{NS["wsse"]}"><u:Timestamp u:Id="_0">'
               f'<u:Created>{(created - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")}</u:Created>'
               f'<u:Expires>{(created + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")}</u:Expires>'
               f'</u:Timestamp></o:Security>')
        body = (f'<RequestSecurityTokenResponseCollection xmlns="{NS["wst"]}"><RequestSecurityTokenResponse>'
                f'<TokenType>http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken</TokenType>'
                f'<DispositionMessage xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment" />'
                f'<RequestedSecurityToken><BinarySecurityToken '
                f'ValueType="http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc" '
                f'EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary" '
                f'xmlns="{NS["wsse"]}">{token}</BinarySecurityToken></RequestedSecurityToken>'
                f'<RequestID xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">0</RequestID>'
                f'</RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>')
        return _soap(ENROLL_ACTION, rel, body, sec)

    @app.post("/ManagementServer/MDM.svc")
    async def management(request: Request):
        data = await _body(request)
        return management_session(data, security.client_ip(request), request.headers.get("x-client-cert-thumb", ""))


# ---------------- OMA-DM management ----------------
def _t(el, path):
    x = el.find(path, NS)
    return (x.text or "").strip() if x is not None and x.text else ""


def queue(udid, verb, locuri, data=None, fmt=None, summary="", admin="system", kind=None):
    """Queues one OMA-DM command; returns its uuid (also shown in the device's command list)."""
    cid = str(uuid.uuid4())
    now = time.time()
    with db.conn() as c:
        c.execute("""INSERT INTO commands (uuid, udid, request_type, summary, created_by, created, status)
                     VALUES (?,?,?,?,?,?, 'queued')""", (cid, udid, kind or verb, summary or f"{verb} {locuri}", admin, now))
        c.execute("""INSERT INTO win_queue (uuid, udid, verb, locuri, data, fmt, created) VALUES (?,?,?,?,?,?,?)""",
                  (cid, udid, verb, locuri, data, fmt, now))
    return cid


def queue_inventory(udid, admin="system"):
    """One visible command ("Read device information"); the single Gets hang under it."""
    with db.conn() as c:
        if c.execute("SELECT 1 FROM win_queue WHERE udid=? AND done IS NULL AND kind='inventory'", (udid,)).fetchone():
            return None
    now = time.time()
    cid = queue(udid, "Get", "./DevDetail/SwV", summary="Read device information", admin=admin, kind="Inventory")
    with db.conn() as c:     # counts as done even if some values are not supported by this PC
        c.execute("UPDATE win_queue SET kind='inventory' WHERE uuid=?", (cid,))
        c.execute("UPDATE devices SET last_inventory=? WHERE udid=?", (now, udid))
        for loc in INVENTORY:
            if loc != "./DevDetail/SwV":
                c.execute("INSERT INTO win_queue (uuid, udid, verb, locuri, created, kind, parent) VALUES (?,?,?,?,?,?,?)",
                          (str(uuid.uuid4()), udid, "Get", loc, now, "inventory", cid))
    return cid


def _finish_groups(udid, now):
    """A command made of several steps (inventory, policy profile) is done when all its steps are answered."""
    with db.conn() as c:
        groups = c.execute("""SELECT uuid, request_type FROM commands WHERE udid=? AND status='sent'
                              AND request_type IN ('Inventory', 'Policy', 'Policy removal')""", (udid,)).fetchall()
        for g in groups:
            steps = c.execute("SELECT locuri, done, code FROM win_queue WHERE udid=? AND (uuid=? OR parent=?)",
                              (udid, g["uuid"], g["uuid"])).fetchall()
            if any(st["done"] is None for st in steps):
                continue
            failed = [f'{st["locuri"].rsplit("/", 1)[-1]} ({st["code"]})' for st in steps
                      if st["code"] and not st["code"].startswith("2")]
            if g["request_type"] == "Inventory" or not failed:
                c.execute("UPDATE commands SET status='Acknowledged', error=NULL, updated=? WHERE uuid=?", (now, g["uuid"]))
            else:
                c.execute("UPDATE commands SET status='Error', error=?, updated=? WHERE uuid=?",
                          ("not applied: " + ", ".join(failed)[:400], now, g["uuid"]))


def queue_policy(udid, name, items, admin, remove=False):
    """One visible command per profile; one Replace (or Delete) per setting under it."""
    if not items:
        return None
    first, rest = items[0], items[1:]
    if remove:
        cid = queue(udid, "Delete", first["loc"], summary=f"Remove Windows policies: {name}", admin=admin, kind="Policy removal")
    else:
        cid = queue(udid, "Replace", first["loc"], first["value"], first["fmt"], summary=f"Windows policies: {name}",
                    admin=admin, kind="Policy")
    now = time.time()
    with db.conn() as c:
        c.execute("UPDATE win_queue SET kind='policy' WHERE uuid=?", (cid,))
        for it in rest:
            c.execute("""INSERT INTO win_queue (uuid, udid, verb, locuri, data, fmt, created, kind, parent)
                         VALUES (?,?,?,?,?,?,?,?,?)""",
                      (str(uuid.uuid4()), udid, "Delete" if remove else "Replace", it["loc"],
                       None if remove else it["value"], None if remove else it["fmt"], now, "policy", cid))
    return cid


def _cmd_xml(cmdid, verb, locuri, data, fmt):
    """SyncML Item order is Target, Source, Meta, Data. Exec gets chr/text-plain and an empty Data like Windows expects."""
    if verb == "Exec" and not fmt:
        fmt, data = "chr", data or ""
    meta = (f'<Meta><Format xmlns="syncml:metinf">{fmt}</Format>'
            + ('<Type xmlns="syncml:metinf">text/plain</Type>' if fmt == "chr" else "") + "</Meta>") if fmt else ""
    d = f"<Data>{escape(data)}</Data>" if data is not None else ""
    return f"<{verb}><CmdID>{cmdid}</CmdID><Item><Target><LocURI>{escape(locuri)}</LocURI></Target>{meta}{d}</Item></{verb}>"


def _status(cmdid, msgref, cmdref, cmd, code, chal=""):
    return (f"<Status><CmdID>{cmdid}</CmdID><MsgRef>{escape(msgref)}</MsgRef><CmdRef>{escape(cmdref)}</CmdRef>"
            f"<Cmd>{cmd}</Cmd><Data>{code}</Data>{chal}</Status>")


def _syncml(session, msgid, device, items):
    return ('<SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr><VerDTD>1.2</VerDTD><VerProto>DM/1.2</VerProto>'
            f'<SessionID>{escape(session)}</SessionID><MsgID>{escape(msgid)}</MsgID>'
            f'<Target><LocURI>{escape(device)}</LocURI></Target><Source><LocURI>{win_base()}/ManagementServer/MDM.svc</LocURI></Source>'
            f'</SyncHdr><SyncBody>{"".join(items)}<Final /></SyncBody></SyncML>')


def _reply(xml):
    return Response(xml.encode(), media_type="application/vnd.syncml.dm+xml")


def management_session(data, ip, cert_thumb=""):
    root = _parse(data)
    hdr = root.find("sml:SyncHdr", NS)
    if hdr is None:
        raise HTTPException(400)
    session, msgid, device = _t(hdr, "sml:SessionID"), _t(hdr, "sml:MsgID"), _t(hdr, "sml:Source/sml:LocURI")
    with db.conn() as c:
        w = c.execute("SELECT * FROM win_devices WHERE device_id=?", (device,)).fetchone()
    if not w or not session or not msgid:
        raise HTTPException(401)
    with db.conn() as c:
        d = c.execute("SELECT * FROM devices WHERE udid=?", (w["udid"],)).fetchone()
    if not d or d["status"] == "removed":
        raise HTTPException(401)
    # --- auth: syncml:auth-md5 digest = md5(b64(md5(user:pass)) + ":" + nonce), nonce rotated per session
    # every message must carry the digest (Windows sends it on each message); the nonce lives 1 hour, then a new one
    cred = hdr.find("sml:Cred", NS)
    ok = False
    fresh = w["nonce"] and time.time() - (w["nonce_time"] or 0) < NONCE_TTL
    if cred is not None and fresh:
        fmt = _t(cred, "sml:Meta/{syncml:metinf}Format") or _t(cred, "sml:Meta/sml:Format")
        expected = base64.b64encode(hashlib.md5(f'{w["cred_hash"]}:{w["nonce"]}'.encode()).digest()).decode()
        ok = fmt in ("b64", "") and hmac.compare_digest(_t(cred, "sml:Data"), expected)
    if not ok:
        nonce = secrets.token_hex(16)
        with db.conn() as c:
            c.execute("UPDATE win_devices SET nonce=?, nonce_time=?, session=NULL WHERE udid=?", (nonce, time.time(), w["udid"]))
        chal = ('<Chal><Meta><Format xmlns="syncml:metinf">b64</Format><Type xmlns="syncml:metinf">syncml:auth-md5</Type>'
                f'<NextNonce xmlns="syncml:metinf">{base64.b64encode(nonce.encode()).decode()}</NextNonce></Meta></Chal>')
        code = "407" if cred is None or not fresh else "401"
        if code == "401":
            db.audit("windows", ip, "windows-auth FAILED", w["udid"], "wrong MDM credentials")
        return _reply(_syncml(session, msgid, device, [_status(1, msgid, "0", "SyncHdr", code, chal)]))
    now = time.time()
    with db.conn() as c:
        c.execute("UPDATE win_devices SET session=?, last_thumb=COALESCE(NULLIF(?, ''), last_thumb) WHERE udid=?",
                  (session, cert_thumb.upper(), w["udid"]))
        c.execute("UPDATE devices SET last_seen=?, public_ip=COALESCE(?, public_ip) WHERE udid=?", (now, ip or None, w["udid"]))
    items, n = [_status(1, msgid, "0", "SyncHdr", "200")], 2
    info = db.jload(d["info"], {}) or {}
    info_changed = False
    last_inv = d["last_inventory"] or 0
    body = root.find("sml:SyncBody", NS)
    for el in list(body if body is not None else []):
        tag = el.tag.split("}")[-1]
        if tag in ("Final",):
            continue
        cmdref = _t(el, "sml:CmdID")
        if tag == "Status":
            ref_msg, ref_cmd, code = _t(el, "sml:MsgRef"), _t(el, "sml:CmdRef"), _t(el, "sml:Data")
            if ref_cmd == "0":
                continue
            with db.conn() as c:
                q = c.execute("SELECT uuid, locuri, kind, parent FROM win_queue WHERE udid=? AND session=? AND msgid=? AND cmdid=?",
                              (w["udid"], session, ref_msg, ref_cmd)).fetchone()
                if q and q["kind"] == "inventory" and not code.startswith("2"):
                    info.setdefault("_unsupported", {})[q["locuri"]] = code
                    info_changed = True
                if q:
                    c.execute("UPDATE win_queue SET code=? WHERE uuid=?", (code, q["uuid"]))
                    good = code.startswith("2")
                    if q["kind"] not in ("inventory", "policy"):      # groups are finished in _finish_groups
                        c.execute("UPDATE commands SET status=?, error=?, updated=? WHERE uuid=?",
                                  ("Acknowledged" if good else "Error", None if good else f"Windows status {code}", now, q["uuid"]))
                    c.execute("UPDATE win_queue SET done=? WHERE uuid=?", (now, q["uuid"]))
            continue
        if tag in ("Results", "Replace", "Alert"):
            for it in el.findall("sml:Item", NS):
                loc = _t(it, "sml:Source/sml:LocURI")
                val = _t(it, "sml:Data")
                key = INVENTORY.get(loc) or {"./DevInfo/DevId": "dev_id", "./DevInfo/Man": "manufacturer",
                                             "./DevInfo/Mod": "model", "./DevInfo/Lang": "language",
                                             "./DevInfo/DmV": "dm_version"}.get(loc)
                if key == "_net":           # list of adapters (MAC addresses) -> ask each one
                    macs = [m for m in val.split("/") if m and all(ch.isalnum() for ch in m)][:8]
                    info["net"] = {m: info.get("net", {}).get(m, {}) for m in macs}
                    info_changed = True
                    with db.conn() as c:
                        for m in macs:
                            for k in NET_KEYS:
                                c.execute("INSERT INTO win_queue (uuid, udid, verb, locuri, created, kind) VALUES (?,?,?,?,?,?)",
                                          (str(uuid.uuid4()), w["udid"], "Get", f"{NET_PREFIX}{m}/{k}", now, "inventory"))
                    continue
                if loc.startswith(NET_PREFIX) and loc.count("/") == 6:
                    m, k = loc[len(NET_PREFIX):].split("/")
                    if k in NET_KEYS:
                        info.setdefault("net", {}).setdefault(m, {})[k] = val[:300]
                        info_changed = True
                    continue
                if key:
                    info[key] = val[:500]
                    info_changed = True
        items.append(_status(n, msgid, cmdref, tag, "200"))
        n += 1
    if info_changed:
        upd = {"info": json.dumps(info), "os_version": info.get("os_version") or d["os_version"],
               "model": " ".join(x for x in (info.get("manufacturer"), info.get("model"))
                                 if x and x.lower() not in ("unknown", "system manufacturer", "system product name",
                                                            "to be filled by o.e.m.")) or d["model"] or "PC",
               "serial": info.get("serial") or d["serial"], "name": info.get("device_name") or d["name"]}
        if any(k in info for k in ("bitlocker", "firewall", "antivirus")):
            upd["security"] = json.dumps({k: info.get(k) for k in ("bitlocker", "firewall", "antivirus")})
            upd["last_inventory"] = last_inv = now
        with db.conn() as c:
            c.execute("UPDATE devices SET info=:info, os_version=:os_version, model=:model, serial=:serial, name=:name"
                      + (", security=:security, last_inventory=:last_inventory" if "security" in upd else "")
                      + " WHERE udid=:udid", {**upd, "udid": w["udid"]})
    # inventory once an hour, only for approved PCs; pending PCs get nothing else
    if d["status"] == "approved" and now - last_inv > 3600:
        queue_inventory(w["udid"])
    if d["status"] == "approved":
        with db.conn() as c:
            pend = c.execute("""SELECT * FROM win_queue WHERE udid=? AND done IS NULL AND (session IS NULL OR session!=?)
                                ORDER BY created LIMIT 25""", (w["udid"], session)).fetchall()
        for q in pend:
            items.append(_cmd_xml(n, q["verb"], q["locuri"], q["data"], q["fmt"]))
            with db.conn() as c:
                c.execute("UPDATE win_queue SET session=?, msgid=?, cmdid=? WHERE uuid=?", (session, msgid, str(n), q["uuid"]))
                c.execute("UPDATE commands SET status='sent', updated=? WHERE uuid=? AND status='queued'", (now, q["uuid"]))
            n += 1
        _finish_groups(w["udid"], now)
    return _reply(_syncml(session, msgid, device, items))


# ---------------- admin actions ----------------
def actions_for(udid, action, form, admin):
    """-> summary; raises ValueError for unknown/unsupported actions."""
    if action == "refresh":
        queue_inventory(udid, admin)
        return "inventory requested (next check-in)"
    if action == "cancel":
        cid = str(form.get("cmd", ""))[:64]
        with db.conn() as c:
            row = c.execute("SELECT status FROM commands WHERE uuid=? AND udid=?", (cid, udid)).fetchone()
            if not row or row["status"] != "queued":
                raise ValueError("already sent to the PC - can't be cancelled any more")
            c.execute("DELETE FROM win_queue WHERE (uuid=? OR parent=?) AND session IS NULL", (cid, cid))
            c.execute("UPDATE commands SET status='Cancelled', updated=? WHERE uuid=?", (time.time(), cid))
            if row and c.execute("SELECT request_type FROM commands WHERE uuid=?", (cid,)).fetchone()[0] == "Lock":
                c.execute("UPDATE win_devices SET locked=0 WHERE udid=?", (udid,))
        return "cancel"
    if action == "restart":
        queue(udid, "Exec", "./Device/Vendor/MSFT/Reboot/RebootNow", summary="Restart", admin=admin, kind="Restart")
        return "restart"
    if action == "erase":
        queue(udid, "Exec", "./Device/Vendor/MSFT/RemoteWipe/doWipe", summary="Wipe (reset Windows)", admin=admin, kind="Wipe")
        return "wipe"
    if action == "lock":
        queue(udid, "Replace", "./Device/Vendor/MSFT/Policy/Config/UserRights/DenyLocalLogOn", LOCK_SID, "chr",
              summary="Lock: block sign-in", admin=admin, kind="Lock")
        queue(udid, "Exec", "./Device/Vendor/MSFT/Reboot/RebootNow", summary="Lock: restart to sign everyone out",
              admin=admin, kind="Restart")
        with db.conn() as c:
            c.execute("UPDATE win_devices SET locked=1 WHERE udid=?", (udid,))
        return "lock"
    if action == "unlock":
        queue(udid, "Replace", "./Device/Vendor/MSFT/Policy/Config/UserRights/DenyLocalLogOn", "*S-1-5-32-546", "chr",
              summary="Unlock: allow sign-in again", admin=admin, kind="Unlock")    # Guests = Windows default
        with db.conn() as c:
            c.execute("UPDATE win_devices SET locked=0 WHERE udid=?", (udid,))
        return "unlock"
    if action == "unenroll":
        queue(udid, "Exec", f"./Device/Vendor/MSFT/DMClient/Provider/{PROVIDER}/Unenroll", PROVIDER, "chr",
              summary="Remove from MDM", admin=admin, kind="Unenroll")
        return "unenroll"
    raise ValueError("not available for Windows")


def router_admin(app, admin_ctx, admin_post, page, back, MESSAGES):
    from .web import templates
    templates.env.globals.update(win_bitlocker=bitlocker_on, win_status=STATUS_TEXT, win_arch=ARCH)
    MESSAGES.update({"winsaved": "Windows settings saved.", "winoff": "Windows clients are switched off (Admins page).",
                     "ddfok": "Windows policy list loaded.", "ddfbad": "That is not Microsoft's DDF v2 zip (or it is too large)."})

    @app.post("/admin/windows/settings")
    async def win_settings(request: Request):
        ip, sess, form = await admin_post(request)
        try:
            poll = max(1, min(1440, int(form.get("poll_minutes", "5"))))
        except ValueError:
            poll = 5
        db.set_setting("windows", {"enabled": form.get("enabled") == "1", "poll_minutes": poll})
        db.audit(sess["username"], ip, "windows-settings", "-", f"enabled={form.get('enabled') == '1'} poll={poll}")
        return back("/admin/admins", "winsaved")

    @app.post("/admin/windows/ddf")
    async def win_ddf(request: Request):
        from . import ddf, winpolicy
        from starlette.datastructures import UploadFile
        ip, sess, form = await admin_post(request)
        up = form.get("file")
        data = await up.read(ddf.MAX_ZIP + 1) if isinstance(up, UploadFile) else b""
        if not data or len(data) > ddf.MAX_ZIP:
            return back("/admin/admins", "ddfbad")
        try:
            built = ddf.build_from_zip(data, (getattr(up, "filename", "") or "upload")[:80])
        except ddf.DDFError:
            return back("/admin/admins", "ddfbad")
        winpolicy.save(built)
        db.audit(sess["username"], ip, "windows-policy-list", "-", f"{built['meta']['count']} policies")
        return back("/admin/admins", "ddfok")

    @app.post("/admin/windows/code", response_class=HTMLResponse)
    async def win_code(request: Request):
        ip, sess, form = await admin_post(request)
        if not enabled():
            return back("/admin/enroll", "winoff")
        code = new_code(sess["username"])
        db.audit(sess["username"], ip, "windows-code", "-", "valid 24 h, once")
        user = f"pc@{domain()}"
        link = (f"ms-device-enrollment:?mode=mdm&username={user}"
                f"&servername={win_base()}/EnrollmentServer/Discovery.svc")
        resp = page(request, "win_code.html", sess, code=code, user=user, link=link, host=win_host())
        resp.headers["Cache-Control"] = "no-store"
        return resp

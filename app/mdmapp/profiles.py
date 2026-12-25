"""Configuration profiles (keys checked against apple/device-management, mdm/profiles/*.yaml)."""
import hashlib
import os
import json
import pathlib
import plistlib
import re
import uuid

from cryptography import x509

from . import config

# reverse of the server name (mdm.example.org -> org.example.mdm); stays the same as long as the server name does
ID_PREFIX = (os.environ.get("MDM_ID_PREFIX") or
             ".".join(reversed((os.environ.get("MDM_PUBLIC_HOST") or "mdm.example.org").lower().split(".")))).strip(".")
ENROLL_ID = f"{ID_PREFIX}.enroll"
MAX_CUSTOM_PROFILE = 512 * 1024


class ProfileError(ValueError):
    pass


def _uuid():
    return str(uuid.uuid4()).upper()


def _wrap(identifier, name, description, content, scope="System", removal_allowed=True):
    return {
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
        "PayloadUUID": _uuid(), "PayloadDisplayName": name, "PayloadDescription": description,
        "PayloadOrganization": config.get().org_name, "PayloadScope": scope,
        "PayloadRemovalDisallowed": not removal_allowed, "PayloadContent": content,
    }


def enrollment_profile(challenge, label, mobile=False):
    s = config.get()
    scep_uuid = _uuid()
    scep = {
        "PayloadType": "com.apple.security.scep", "PayloadVersion": 1,
        "PayloadIdentifier": f"{ENROLL_ID}.scep", "PayloadUUID": scep_uuid,
        "PayloadDisplayName": "MDM device identity",
        "PayloadContent": {
            "URL": f"{s.base_url}/scep", "Name": f"{s.org_name} MDM",
            # unique name per enrolment: the SCEP CA refuses a second certificate with the same name
            "Subject": [[["O", s.org_name]], [["CN", f"MDM device {_uuid()}"]]],
            "Challenge": challenge, "Keysize": 2048, "Key Type": "RSA", "Key Usage": 5,
            "KeyIsExtractable": False,
        },
    }
    mdm = {
        "PayloadType": "com.apple.mdm", "PayloadVersion": 1,
        "PayloadIdentifier": f"{ENROLL_ID}.mdm", "PayloadUUID": _uuid(),
        "PayloadDisplayName": f"{s.org_name} device management",
        "IdentityCertificateUUID": scep_uuid, "Topic": s.topic,
        "ServerURL": f"{s.base_url}/mdm", "SignMessage": True,
        "AccessRights": 8191, "CheckOutWhenRemoved": True,
        # macOS refuses MDM profiles without per-user-connections (Apple: "must be present when managing
        # macOS devices"). bootstraptoken lets NanoMDM escrow the Mac's bootstrap token (it supports that).
        "ServerCapabilities": ["com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken"],
    }
    if mobile:      # iOS 16 rejects the Mac-only capabilities / System scope as "Invalid Profile"
        del mdm["ServerCapabilities"]
    p = _wrap(ENROLL_ID, f"{s.org_name} MDM", f"Device management for {label}"[:200], [scep, mdm])
    if mobile:
        del p["PayloadScope"]
    return plistlib.dumps(p, fmt=plistlib.FMT_XML)


def _clean(text, field, maxlen):
    text = (text or "").strip()
    if not text or len(text) > maxlen or any(ord(ch) < 32 for ch in text):
        raise ProfileError(f"{field}: 1-{maxlen} characters, no control characters")
    return text


def wifi_profile(ssid, security, password="", hidden=False, eap_type="PEAP", username="",
                 server_names="", ca_pem=""):
    """security: WPA2 | WPA3 | Any (personal, with password) | Enterprise | None (open)."""
    ssid = _clean(ssid, "SSID", 32)
    payload = {
        "PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1,
        "PayloadUUID": _uuid(), "PayloadDisplayName": f"Wi-Fi {ssid}",
        "SSID_STR": ssid, "HIDDEN_NETWORK": bool(hidden), "AutoJoin": True,
    }
    content = [payload]
    if security in ("WPA2", "WPA3", "Any"):
        if not 8 <= len(password) <= 63:
            raise ProfileError("Wi-Fi password: 8-63 characters")
        payload.update(EncryptionType=security, Password=password)
    elif security == "Enterprise":
        # username/password are optional: without them macOS asks the user when joining the network
        username = (username or "").strip()
        if username:
            username = _clean(username, "Username", 128)
        if len(password) > 256 or (password and not username):
            raise ProfileError("Password max 256 characters, and only together with a username")
        eap = {"PEAP": 25, "TTLS": 21}.get(eap_type)
        if not eap:
            raise ProfileError("EAP type must be PEAP or TTLS")
        names = [n.strip() for n in (server_names or "").split(",") if n.strip()]
        if not names or any(not re.fullmatch(r"[A-Za-z0-9*.-]{1,253}", n) for n in names):
            raise ProfileError("RADIUS server name(s) required, e.g. radius.example.org")
        cfg = {"AcceptEAPTypes": [eap], "TLSTrustedServerNames": names, "OuterIdentity": "anonymous",
               "TLSMinimumVersion": "1.2"}
        if username:
            cfg["UserName"] = username
        if password:
            cfg["UserPassword"] = password
        if eap == 21:
            cfg["TTLSInnerAuthentication"] = "MSCHAPv2"
        if ca_pem.strip():
            try:
                ca = x509.load_pem_x509_certificate(ca_pem.strip().encode())
            except ValueError:
                raise ProfileError("CA certificate is not valid PEM")
            ca_uuid = _uuid()
            content.append({
                "PayloadType": "com.apple.security.root", "PayloadVersion": 1, "PayloadUUID": ca_uuid,
                "PayloadIdentifier": f"{ID_PREFIX}.wifi.ca.{ca_uuid}", "PayloadDisplayName": "RADIUS CA",
                "PayloadContent": ca.public_bytes(serialization_der()),
            })
            cfg["PayloadCertificateAnchorUUID"] = [ca_uuid]
            cfg["TLSAllowTrustExceptions"] = False    # only this CA + these names, no "trust anyway" prompt
        payload.update(EncryptionType="WPA2", EAPClientConfiguration=cfg)
    elif security == "None":
        payload.update(EncryptionType="None")
    else:
        raise ProfileError("unknown security type")
    ident = f"{ID_PREFIX}.wifi.{hashlib.sha256(ssid.encode()).hexdigest()[:16]}"
    payload["PayloadIdentifier"] = f"{ident}.payload"
    p = _wrap(ident, f"Wi-Fi: {ssid}", f"Wi-Fi network {ssid}", content)
    return ident, plistlib.dumps(p, fmt=plistlib.FMT_XML)


def serialization_der():
    from cryptography.hazmat.primitives.serialization import Encoding
    return Encoding.DER


def auto_update_profile():
    """Turns on automatic macOS/app/security updates (works without supervision)."""
    ident = f"{ID_PREFIX}.softwareupdate"
    payload = {
        "PayloadType": "com.apple.SoftwareUpdate", "PayloadVersion": 1, "PayloadUUID": _uuid(),
        "PayloadIdentifier": f"{ident}.payload", "PayloadDisplayName": "Automatic updates",
        "AutomaticCheckEnabled": True, "AutomaticDownload": True,
        "AutomaticallyInstallMacOSUpdates": True, "AutomaticallyInstallAppUpdates": True,
        "CriticalUpdateInstall": True, "ConfigDataInstall": True,
    }
    p = _wrap(ident, "Automatic updates", "Keeps macOS and apps up to date", [payload])
    return ident, plistlib.dumps(p, fmt=plistlib.FMT_XML)


def check_custom_profile(data):
    """Accepts an unsigned .mobileconfig. Refuses anything that would add a second MDM or replace
    the enrollment."""
    if len(data) > MAX_CUSTOM_PROFILE:
        raise ProfileError("profile larger than 512 KB")
    if data[:1] == b"\x30":
        raise ProfileError("signed profiles are not supported - export it unsigned")
    try:
        p = plistlib.loads(data)
    except Exception:
        raise ProfileError("not a valid .mobileconfig (plist)")
    if not isinstance(p, dict) or p.get("PayloadType") != "Configuration":
        raise ProfileError("top level PayloadType must be Configuration")
    ident = p.get("PayloadIdentifier")
    if not isinstance(ident, str) or not ident or len(ident) > 255:
        raise ProfileError("PayloadIdentifier missing")
    if ident == ENROLL_ID or ident.startswith(ENROLL_ID + "."):
        raise ProfileError("this identifier is reserved for the MDM enrollment")
    content = p.get("PayloadContent") or []
    if not isinstance(content, list):
        raise ProfileError("PayloadContent must be a list")
    for item in content:
        if isinstance(item, dict) and item.get("PayloadType") in ("com.apple.mdm", "com.apple.security.scep"):
            raise ProfileError("profiles with MDM/SCEP payloads are not allowed")
    name = str(p.get("PayloadDisplayName") or ident)[:120]
    return ident, name


# ---------------- profile library templates (keys checked against apple/device-management) ----------------
# (key, label, macOS, iOS) - iOS "sup" = only on supervised iPhones/iPads
_RJ = json.loads((pathlib.Path(__file__).with_name("restrictions.json")).read_text())
RESTRICTIONS_SOURCE = _RJ["source"]
RESTRICTIONS = _RJ["keys"]          # [{key, value, label, desc, mac, ios, mac_from, ios_from}]
_RVALUE = {r["key"]: r["value"] for r in RESTRICTIONS}
TYPES = {"passcode": "Passcode", "restrictions": "Restrictions", "certificate": "Certificate (trust a CA)",
         "vpn": "VPN (IKEv2 or WireGuard)", "mail": "Mail account (IMAP)", "exchange": "Exchange account",
         "notifications": "Notifications", "webclip": "Web clip (home screen link)", "firewall": "Firewall (Mac)",
         "screenlock": "Screen lock (Mac)", "autoupdate": "Automatic updates (Mac)", "printer": "Printer (AirPrint)", "printermac": "Printer, installed on Macs", "custom": "Custom (.mobileconfig)",
         "winpolicy": "Windows policies (Group Policy)"}
NEEDS_ONE_PLATFORM = {"exchange"}           # different payload on Mac (EWS) and iPhone (EAS)
TYPE_PLATFORM = {"firewall": "macos", "screenlock": "macos", "autoupdate": "macos", "printermac": "macos", "winpolicy": "windows"}


def _int(form, key, lo, hi):
    v = str(form.get(key, "")).strip()
    if not v:
        return None
    if not v.isdigit() or not lo <= int(v) <= hi:
        raise ProfileError(f"{key}: a number from {lo} to {hi}")
    return int(v)


def _txt(form, key, maxlen=255, required=None):
    v = str(form.get(key, "") or "").strip()
    if len(v) > maxlen or any(ord(ch) < 32 for ch in v):
        raise ProfileError(f"{required or key}: too long or invalid characters")
    if required and not v:
        raise ProfileError(f"{required} is required")
    return v


HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")


def _host(form, key, label):
    v = _txt(form, key, 253, label)
    if not HOST_RE.match(v):
        raise ProfileError(f"{label}: not a valid host name / IP")
    return v


def _certificate_payload(upload):
    """One certificate (DER or PEM, no private keys). Self-signed -> root (trusted CA), else pkcs1."""
    if not upload:
        raise ProfileError("choose a certificate file (.cer, .crt, .pem)")
    if len(upload) > 64 * 1024:
        raise ProfileError("certificate file too large")
    if b"PRIVATE KEY" in upload:
        raise ProfileError("this file contains a private key - upload only the certificate")
    try:
        cert = x509.load_pem_x509_certificate(upload) if b"-----BEGIN" in upload else x509.load_der_x509_certificate(upload)
    except ValueError:
        raise ProfileError("not a valid certificate")
    from cryptography.hazmat.primitives.serialization import Encoding
    der = cert.public_bytes(Encoding.DER)
    try:
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except IndexError:
        cn = cert.subject.rfc4514_string()[:60]
    root = cert.subject == cert.issuer
    return {"PayloadType": "com.apple.security.root" if root else "com.apple.security.pkcs1",
            "PayloadDisplayName": f"Certificate: {cn}", "PayloadCertificateFileName": f"{cn}.cer",
            "PayloadContent": der}, cert


WG_KEYS = {"interface": {"privatekey", "address", "dns", "mtu", "listenport"},
           "peer": {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}}


def _wireguard(conf):
    """Checks a wg-quick config (only the keys the WireGuard app supports) -> endpoint host."""
    section, endpoint, have = None, None, set()
    for raw in conf.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line.strip("[]").strip().lower()
            if section not in WG_KEYS:
                raise ProfileError(f"WireGuard: unknown section [{section}]")
            have.add(section)
            continue
        if "=" not in line or not section:
            raise ProfileError("WireGuard: every line must be 'Key = value' inside [Interface] or [Peer]")
        k, v = (x.strip() for x in line.split("=", 1))
        if k.lower() not in WG_KEYS[section]:
            raise ProfileError(f"WireGuard: '{k}' is not supported by the WireGuard app (PostUp, Table... are not)")
        if k.lower() == "endpoint":
            endpoint = v
    if have != {"interface", "peer"} or not endpoint:
        raise ProfileError("WireGuard: needs [Interface] and [Peer] with an Endpoint")
    return endpoint.rsplit(":", 1)[0].strip("[]")


def library_profile(ptype, name, form, platform="all", upload=None, ident=None):
    """-> (identifier, plist bytes) for a library profile built from a form. Editing passes the existing identifier,
    so devices replace the installed profile instead of getting a second one."""
    ident = ident or f"{ID_PREFIX}.lib.{ptype}.{uuid.uuid4().hex[:12]}"
    p = {"PayloadVersion": 1, "PayloadUUID": _uuid(), "PayloadIdentifier": f"{ident}.payload"}
    if ptype == "passcode":
        p.update(PayloadType="com.apple.mobiledevice.passwordpolicy", PayloadDisplayName="Passcode",
                 forcePIN=True, allowSimple=form.get("allowSimple") == "1",
                 requireAlphanumeric=form.get("requireAlphanumeric") == "1")
        for key, lo, hi in (("minLength", 0, 16), ("maxInactivity", 1, 15), ("maxFailedAttempts", 2, 11),
                            ("maxPINAgeInDays", 1, 730), ("pinHistory", 1, 50), ("minComplexChars", 0, 4)):
            v = _int(form, key, lo, hi)
            if v is not None:
                p[key] = v
    elif ptype == "restrictions":
        # every row of the form sends rkeys=<key>; a ticked box means "on/allowed".
        # Only rows whose state differs from Apple's default end up in the profile.
        shown = {k for k in form.getlist("rkeys") if k in _RVALUE}
        chosen = {}
        for k in shown:
            on = form.get(f"set_{k}") == "1"
            if on == _RVALUE[k]:          # _RVALUE = the non-default value
                chosen[k] = on
        if not chosen:
            raise ProfileError("nothing changed - untick or tick at least one setting")
        p.update(PayloadType="com.apple.applicationaccess", PayloadDisplayName="Restrictions",
                 **chosen)
    elif ptype == "certificate":
        cp, _ = _certificate_payload(upload)
        p.update(cp)
    elif ptype == "vpn":
        kind = form.get("vpnkind")
        vname = _txt(form, "vpnname", 60) or name
        if kind == "wireguard":
            if platform not in ("macos", "ios"):
                raise ProfileError("WireGuard: choose macOS or iOS - the app has a different ID on each (make two profiles)")
            conf = str(form.get("wgconf", "")).replace("\r\n", "\n").strip()
            if not conf or len(conf) > 8000:
                raise ProfileError("WireGuard: paste the tunnel configuration")
            host = _wireguard(conf)
            # format from https://github.com/WireGuard/wireguard-apple/blob/master/MOBILECONFIG.md
            p.update(PayloadType="com.apple.vpn.managed", PayloadDisplayName=f"VPN: {vname}", UserDefinedName=vname,
                     VPNType="VPN", VPNSubType="com.wireguard.macos" if platform == "macos" else "com.wireguard.ios",
                     VendorConfig={"WgQuickConfig": conf + "\n"},
                     VPN={"RemoteAddress": host, "AuthenticationMethod": "Password"})
        elif kind == "ikev2":
            ike = {"RemoteAddress": _host(form, "server", "Server"),
                   "RemoteIdentifier": _txt(form, "remoteid", 255) or _txt(form, "server", 253),
                   "LocalIdentifier": _txt(form, "localid", 255), "DeadPeerDetectionRate": "Medium"}
            if not ike["LocalIdentifier"]:
                raise ProfileError("IKEv2: Local identifier is required (often the username or an email)")
            auth = form.get("ikeauth")
            if auth == "psk":
                secret = _txt(form, "psk", 255, "Shared secret")
                ike.update(AuthenticationMethod="SharedSecret", SharedSecret=secret, ExtendedAuthEnabled=0)
            elif auth == "eap":
                ike.update(AuthenticationMethod="None", ExtendedAuthEnabled=1, AuthName=_txt(form, "eapuser", 255, "Username"))
                pw = _txt(form, "eappass", 255)
                if pw:
                    ike["AuthPassword"] = pw
            else:
                raise ProfileError("IKEv2: choose how to sign in")
            if form.get("ondemand") == "1":
                ike.update(OnDemandEnabled=1, OnDemandRules=[{"Action": "Connect"}])
            p.update(PayloadType="com.apple.vpn.managed", PayloadDisplayName=f"VPN: {vname}", UserDefinedName=vname,
                     VPNType="IKEv2", IKEv2=ike)
        else:
            raise ProfileError("choose IKEv2 or WireGuard")
    elif ptype == "mail":
        inc_ssl, out_ssl = form.get("inssl") == "1", form.get("outssl") == "1"
        p.update(PayloadType="com.apple.mail.managed", PayloadDisplayName="Mail account",
                 EmailAccountDescription=_txt(form, "accountdesc", 80) or name,
                 EmailAccountName=_txt(form, "fullname", 120), EmailAddress=_txt(form, "email", 255),
                 EmailAccountType="EmailTypeIMAP",
                 IncomingMailServerHostName=_host(form, "inhost", "Incoming server"),
                 IncomingMailServerPortNumber=_int(form, "inport", 1, 65535) or (993 if inc_ssl else 143),
                 IncomingMailServerUseSSL=inc_ssl, IncomingMailServerAuthentication="EmailAuthPassword",
                 IncomingMailServerUsername=_txt(form, "username", 255),
                 OutgoingMailServerHostName=_host(form, "outhost", "Outgoing server"),
                 OutgoingMailServerPortNumber=_int(form, "outport", 1, 65535) or (587 if out_ssl else 25),
                 OutgoingMailServerUseSSL=out_ssl, OutgoingMailServerAuthentication="EmailAuthPassword",
                 OutgoingMailServerUsername=_txt(form, "username", 255),
                 OutgoingPasswordSameAsIncomingPassword=True)
        pw = _txt(form, "password", 255)
        if pw:
            p["IncomingPassword"] = pw
        p = {k: v for k, v in p.items() if v not in ("", None)}
    elif ptype == "exchange":
        if platform not in ("macos", "ios"):
            raise ProfileError("Exchange: choose macOS or iOS (Apple uses a different payload on each)")
        common = {"EmailAddress": _txt(form, "email", 255), "Host": _host(form, "host", "Server"),
                  "UserName": _txt(form, "username", 255), "SSL": True}
        pw = _txt(form, "password", 255)
        if pw:
            common["Password"] = pw
        if platform == "macos":
            p.update(PayloadType="com.apple.ews.account", PayloadDisplayName="Exchange", **common)
        else:
            p.update(PayloadType="com.apple.eas.account", PayloadDisplayName="Exchange", **common)
        p = {k: v for k, v in p.items() if v not in ("", None)}
    elif ptype == "notifications":
        items = []
        for i in range(8):
            bid = _txt(form, f"n{i}_bundle", 200)
            if not bid:
                continue
            if not re.fullmatch(r"[A-Za-z0-9.\-]{3,200}", bid):
                raise ProfileError(f"'{bid}' is not a bundle ID (e.g. com.apple.mobilemail)")
            on = form.get(f"n{i}_enabled") == "1"
            item = {"BundleIdentifier": bid, "NotificationsEnabled": on}
            if on:
                alert = _int(form, f"n{i}_alert", 0, 2)
                item.update(AlertType=1 if alert is None else alert, ShowInLockScreen=form.get(f"n{i}_lock") == "1",
                            ShowInNotificationCenter=True, BadgesEnabled=form.get(f"n{i}_badge") == "1",
                            SoundsEnabled=form.get(f"n{i}_sound") == "1")
            items.append(item)
        if not items:
            raise ProfileError("add at least one app")
        p.update(PayloadType="com.apple.notificationsettings", PayloadDisplayName="Notifications", NotificationSettings=items)
    elif ptype == "webclip":
        url = _txt(form, "url", 2000, "URL")
        if not re.match(r"^https?://", url):
            raise ProfileError("URL must start with https:// or http://")
        p.update(PayloadType="com.apple.webClip.managed", PayloadDisplayName=f"Web clip: {_txt(form, 'label', 40, 'Label')}",
                 Label=_txt(form, "label", 40, "Label"), URL=url, IsRemovable=form.get("removable") == "1",
                 FullScreen=form.get("fullscreen") == "1")
    elif ptype == "printer":
        # AirPrint printer (com.apple.airprint): works on iPhone, iPad and Mac, so one profile covers every device.
        ip_addr = _host(form, "ip", "Printer IP or hostname")
        rpath = (_txt(form, "resourcepath", 255) or "ipp/print").lstrip("/")
        if not re.fullmatch(r"[A-Za-z0-9._~%!$&'()*+,;=:@/-]{1,255}", rpath):
            raise ProfileError("Resource path: e.g. ipp/print - letters, digits and / . _ - only")
        printer = {"IPAddress": ip_addr, "ResourcePath": rpath}
        port = _int(form, "port", 1, 65535)
        if port:
            printer["Port"] = port
        if form.get("forcetls") == "1":
            printer["ForceTLS"] = True
        p.update(PayloadType="com.apple.airprint", PayloadDisplayName=f"AirPrint: {ip_addr}",
                 AirPrint=[printer])
    elif ptype == "printermac":
        # Installed printer QUEUE on Macs (com.apple.mcxprinting). iPhone/iPad cannot install drivers - use the
        # AirPrint type for those. UserPrinterList is a DICT keyed by a printer id (an array silently does nothing).
        # Empty PPD -> macOS uses a Generic PostScript driver, which prints to most network printers without a vendor one.
        proto = form.get("proto") if form.get("proto") in ("ipp", "ipps") else "ipp"
        ip_addr = _host(form, "ip", "Printer IP or hostname")
        rpath = (_txt(form, "resourcepath", 255) or "ipp/print").lstrip("/")
        if not re.fullmatch(r"[A-Za-z0-9._~%!$&'()*+,;=:@/-]{1,255}", rpath):
            raise ProfileError("Resource path / queue: e.g. ipp/print - letters, digits and / . _ - only")
        disp = _txt(form, "displayname", 120, "Printer name")
        uri = f"{proto}://{ip_addr}/{rpath}"
        pid_key = re.sub(r"[^A-Za-z0-9_]", "_", disp) or "printer"
        ppd = _txt(form, "ppdurl", 500)
        if ppd and not re.match(r"^(https?|file)://", ppd):
            raise ProfileError("PPD URL must start with https:// or file://")
        entry = {"DeviceURI": uri, "DisplayName": disp,
                 "PPDURL": ppd or "file://localhost/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/PrintCore.framework/Resources/Generic.ppd"}
        loc = _txt(form, "location", 120)
        if loc:
            entry["Location"] = loc
        p.update(PayloadType="com.apple.mcxprinting", PayloadDisplayName=f"Printer: {disp}",
                 UserPrinterList={pid_key: entry})
        if form.get("setdefault") == "1":
            p["DefaultPrinter"] = {"DeviceURI": uri, "DisplayName": disp}
    elif ptype == "firewall":
        p.update(PayloadType="com.apple.security.firewall", PayloadDisplayName="Firewall", EnableFirewall=True,
                 BlockAllIncoming=form.get("BlockAllIncoming") == "1",
                 EnableStealthMode=form.get("EnableStealthMode") == "1")
    elif ptype == "screenlock":
        idle = _int(form, "idleMinutes", 1, 120) or 10
        delay = _int(form, "askDelay", 0, 3600) or 0
        p.update(PayloadType="com.apple.screensaver", PayloadDisplayName="Screen lock", idleTime=idle * 60,
                 askForPassword=True, askForPasswordDelay=delay)
    elif ptype == "autoupdate":
        _, data = auto_update_profile()
        q = plistlib.loads(data)
        q["PayloadIdentifier"] = ident
        q["PayloadContent"][0]["PayloadIdentifier"] = f"{ident}.payload"
        return ident, plistlib.dumps(q, fmt=plistlib.FMT_XML)
    else:
        raise ProfileError("unknown profile type")
    prof = _wrap(ident, name, TYPES[ptype], [p])
    return ident, plistlib.dumps(prof, fmt=plistlib.FMT_XML)

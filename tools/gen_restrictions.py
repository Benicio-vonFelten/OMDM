"""Builds app/mdmapp/restrictions.json from Apple's device-management schema
(https://github.com/apple/device-management, MIT licence, Copyright Apple Inc.).
Usage: python tools/gen_restrictions.py /path/to/device-management"""
import json, re, subprocess, sys, yaml

WORDS = {"air drop": "AirDrop", "air play": "AirPlay", "air print": "AirPrint", "i cloud": "iCloud", "i message": "iMessage",
         "face time": "FaceTime", "i tunes": "iTunes", "i book store": "Apple Books Store", "touch id": "Touch ID",
         "face id": "Face ID", "vpn": "VPN", "usb": "USB", "nfc": "NFC", "esim": "eSIM", "rcs": "RCS", "ui": "UI",
         "app store": "App Store", "apple tv": "Apple TV", "home pod": "HomePod", "game center": "Game Center",
         "car play": "CarPlay", "mail privacy": "Mail Privacy", "i pad": "iPad", "i phone": "iPhone", "mac": "Mac",
         "imessage": "iMessage", "esim": "eSIM", "chat gpt": "ChatGPT", "genmoji": "Genmoji", "siri": "Siri", "safari": "Safari",
         "bluetooth": "Bluetooth", "wi fi": "Wi-Fi", "wifi": "Wi-Fi", "ota": "OTA", "pki": "PKI", "id": "ID", "url": "URL", "tls": "TLS", "e sim": "eSIM", "auto fill": "AutoFill",
         "app clips": "App Clips", "nfc": "NFC", "rcs": "RCS", "esim": "eSIM", "i phone": "iPhone"}


NICE = {"allowAirPrintiBeaconDiscovery": "AirPrint iBeacon discovery", "allowARDRemoteManagementModification": "Changing Remote Management (ARD) settings",
        "allowiPhoneMirroring": "iPhone Mirroring", "allowiPhoneWidgetsOnMac": "iPhone widgets on the Mac", "allowiTunes": "iTunes Store",
        "allowiTunesFileSharing": "Finder/iTunes file sharing", "allowOTAPKIUpdates": "Over-the-air certificate trust updates",
        "allowUntrustedTLSPrompt": "Accepting untrusted TLS certificates", "allowScreenShot": "Screenshots and screen recording",
        "allowESIMModification": "Changing eSIM settings", "allowESIMOutgoingTransfers": "Transferring the eSIM to another device",
        "safariAllowJavaScript": "Safari: JavaScript", "safariAllowPopups": "Safari: pop-ups", "safariAllowAutoFill": "Safari: AutoFill",
        "safariForceFraudWarning": "Safari: fraudulent website warning", "forceAirPrintTrustedTLSRequirement": "AirPrint: trusted TLS certificates only",
        "allowFingerprintForUnlock": "Touch ID / Face ID to unlock", "allowFingerprintModification": "Adding or removing Touch ID / Face ID",
        "allowCloudDocumentSync": "iCloud Drive", "allowCloudKeychainSync": "iCloud Keychain", "allowCloudPhotoLibrary": "iCloud Photos",
        "allowCloudBackup": "iCloud backup", "allowCloudPrivateRelay": "iCloud Private Relay", "allowCloudAddressBook": "iCloud Contacts",
        "allowCloudBookmarks": "iCloud Safari bookmarks", "allowCloudCalendar": "iCloud Calendar", "allowCloudDesktopAndDocuments": "iCloud Desktop & Documents",
        "allowCloudFreeform": "iCloud Freeform", "allowCloudMail": "iCloud Mail", "allowCloudNotes": "iCloud Notes", "allowCloudReminders": "iCloud Reminders",
        "allowAssistant": "Siri", "allowAssistantWhileLocked": "Siri on the lock screen", "allowPassbookWhileLocked": "Wallet on the lock screen",
        "allowUIConfigurationProfileInstallation": "Installing profiles by hand", "allowUIAppInstallation": "App Store app",
        "allowEnterpriseAppTrust": "Trusting enterprise (in-house) apps", "allowUSBRestrictedMode": "USB restricted mode",
        "allowBookstoreErotica": "Adult books in Apple Books", "allowBookstore": "Apple Books store", "allowChat": "iMessage",
        "allowFindMyDevice": "Find My (device)", "allowFindMyFriends": "Find My (friends)", "allowFindMyFriendsModification": "Changing Find My friends settings",
        "allowHostPairing": "Pairing with computers (trust this computer)", "allowRemoteScreenObservation": "Screen observation (Classroom / Screen Sharing)",
        "allowContentCaching": "Content caching", "allowUniversalControl": "Universal Control", "allowAutoUnlock": "Unlock with Apple Watch",
        "allowPasswordProximityRequests": "Requesting passwords from nearby devices", "allowTimeMachineBackup": "Time Machine backups",
        "allowRosettaUsageAwareness": "Rosetta usage notifications", "allowMusicService": "Apple Music", "allowRadioService": "Apple Music Radio",
        "allowVideoConferencing": "FaceTime", "allowVideoConferencingRemoteControl": "Remote control in FaceTime",
        "requireManagedPasteboard": "Copy & paste follows managed-app rules", "forceBypassScreenCaptureAlert": "Skip the screen-capture warning",
        "forceAirPlayOutgoingRequestsPairingPassword": "AirPlay: ask for the pairing password", "forceLimitAdTracking": "Limit ad tracking",
        "forceWiFiToAllowedNetworksOnly": "Wi-Fi only to networks from profiles", "forcePreserveESIMOnErase": "Keep the eSIM when erasing",
        "allowUnpairedExternalBootToRecovery": "Unpaired devices may boot this one to recovery"}


def label(key, value):
    if key in NICE:
        return NICE[key]
    base = re.sub(r"^(allow|force|require|safari)", "", key)
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", base).lower().strip()
    words = " " + words + " "
    for k, v in sorted(WORDS.items(), key=lambda x: -len(x[0])):
        words = words.replace(f" {k} ", f" {v} ")
    words = words.strip()
    words = words[0].upper() + words[1:] if words and not words[0].isupper() else words
    return words


def support(entry, base):
    entry = {**(base or {}), **(entry or {})}
    intro = str(entry.get("introduced", "n/a"))
    if intro == "n/a" or entry.get("deprecated") or entry.get("removed"):
        return None, None
    if entry.get("sharedipad", {}).get("mode") == "required":
        return None, None
    return ("sup" if entry.get("supervised") else "yes"), intro


def main(repo):
    path = f"{repo}/mdm/profiles/com.apple.applicationaccess.yaml"
    d = yaml.safe_load(open(path))
    base = d["payload"]["supportedOS"]
    out = []
    for k in d["payloadkeys"]:
        if k.get("type") != "<boolean>" or "default" not in k:
            continue
        mac, mac_v = support(k.get("supportedOS", {}).get("macOS"), {kk: vv for kk, vv in base["macOS"].items() if kk != "introduced"} | {"introduced": k.get("supportedOS", {}).get("macOS", {}).get("introduced", base["macOS"]["introduced"])})
        ios, ios_v = support(k.get("supportedOS", {}).get("iOS"), {kk: vv for kk, vv in base["iOS"].items() if kk != "introduced"} | {"introduced": k.get("supportedOS", {}).get("iOS", {}).get("introduced", base["iOS"]["introduced"])})
        if not mac and not ios:
            continue
        value = not k["default"]
        desc = re.sub(r"`", "", k["content"]).split("\n\n")[0].replace("\n", " ")
        out.append({"key": k["key"], "value": value, "label": label(k["key"], value), "desc": desc[:400],
                    "mac": mac, "mac_from": mac_v, "ios": ios, "ios_from": ios_v})
    out.sort(key=lambda r: (r["value"], r["label"].lower()))
    rev = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%h %cs"], capture_output=True, text=True).stdout.strip()
    json.dump({"source": f"apple/device-management {rev} (MIT, Copyright Apple Inc.)", "keys": out},
              open("app/mdmapp/restrictions.json", "w"), indent=0, ensure_ascii=False)
    print(len(out), "restrictions,", sum(1 for r in out if r["mac"]), "Mac,", sum(1 for r in out if r["ios"]), "iOS,",
          sum(1 for r in out if r["ios"] == "yes"), "iOS without supervision")


main(sys.argv[1])

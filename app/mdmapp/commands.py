"""Builds Apple MDM commands (keys checked against apple/device-management, mdm/commands/*.yaml).
Every function returns (request_type, command_dict, human_summary)."""
import plistlib
import secrets
import uuid

# DeviceInformation queries that macOS answers (subset, read-only)
DEVICE_QUERIES = [
    "DeviceName", "OSVersion", "BuildVersion", "ModelName", "Model", "ProductName", "SerialNumber",
    "DeviceCapacity", "AvailableDeviceCapacity", "BatteryLevel", "WiFiMAC", "BluetoothMAC",
    "IsSupervised", "IsActivationLockEnabled",
    "LocalHostName", "HostName", "UDID", "SystemIntegrityProtectionEnabled",
    "IsAppleSilicon", "SupportsLOMDevice", "OSUpdateSettings", "SoftwareUpdateDeviceID",
]


# iPhone/iPad (checked against apple/device-management information.device.yaml: no supervision needed)
IOS_QUERIES = [
    "UDID", "DeviceName", "OSVersion", "BuildVersion", "ModelName", "Model", "ProductName", "SerialNumber",
    "DeviceCapacity", "AvailableDeviceCapacity", "BatteryLevel", "IMEI", "MEID", "ModemFirmwareVersion",
    "CellularTechnology", "PhoneNumber", "ICCID", "IsSupervised", "IsActivationLockEnabled",
    "IsDeviceLocatorServiceEnabled", "IsCloudBackupEnabled", "LastCloudBackupDate", "WiFiMAC", "BluetoothMAC",
    "SubscriberCarrierNetwork", "CurrentCarrierNetwork", "IsRoaming", "DataRoamingEnabled",
    "PersonalHotspotEnabled", "TimeZone", "SoftwareUpdateDeviceID", "ServiceSubscriptions", "IsMDMLostModeEnabled",
]
IOS_PREFIXES = ("iPhone", "iPad", "iPod")


def platform_of(*names):
    """'ios' for iPhone/iPad/iPod model names (e.g. iPhone15,2), else 'macos'."""
    return "ios" if any(isinstance(n, str) and n.startswith(IOS_PREFIXES) for n in names) else "macos"


def new_pin():
    """Six random digits (macOS needs a PIN for lock and for erase on Intel Macs without T2)."""
    return "".join(secrets.choice("0123456789") for _ in range(6))


def device_information(platform="macos"):
    q = IOS_QUERIES if platform == "ios" else DEVICE_QUERIES
    return "DeviceInformation", {"RequestType": "DeviceInformation", "Queries": q}, "Read device information"


def security_info():
    return "SecurityInfo", {"RequestType": "SecurityInfo"}, "Read security status"


def installed_apps():
    return "InstalledApplicationList", {"RequestType": "InstalledApplicationList"}, "Read installed apps"


def profile_list():
    return "ProfileList", {"RequestType": "ProfileList"}, "Read installed profiles"


def inventory(platform="macos"):
    return [device_information(platform), security_info(), installed_apps(), profile_list()]


def lock(message="", phone="", platform="macos"):
    # Macs need a 6-digit PIN to unlock; iPhones/iPads just lock to their own passcode
    cmd = {"RequestType": "DeviceLock"}
    if platform == "macos":
        cmd["PIN"] = new_pin()
    if message:
        cmd["Message"] = message[:200]
    if phone:
        cmd["PhoneNumber"] = phone[:40]
    return "DeviceLock", cmd, "Lock"


def enable_lost_mode(message="", phone="", footnote=""):
    # supervised iPhone/iPad only; the device needs a Message or a PhoneNumber
    cmd = {"RequestType": "EnableLostMode"}
    if message:
        cmd["Message"] = message[:200]
    if phone:
        cmd["PhoneNumber"] = phone[:40]
    if footnote:
        cmd["Footnote"] = footnote[:200]
    return "EnableLostMode", cmd, "Lost Mode on"


def disable_lost_mode():
    return "DisableLostMode", {"RequestType": "DisableLostMode"}, "Lost Mode off"


def play_lost_mode_sound():
    return "PlayLostModeSound", {"RequestType": "PlayLostModeSound"}, "Play Lost Mode sound"


def device_location():
    # supervised iOS, and the device must be in Lost Mode; the answer carries Latitude/Longitude
    return "DeviceLocation", {"RequestType": "DeviceLocation"}, "Find device (location)"


def erase(platform="macos"):
    if platform == "ios":
        # keep the mobile data plan (eSIM) so the phone can still come online after the wipe
        return "EraseDevice", {"RequestType": "EraseDevice", "PreserveDataPlan": True}, "Erase (wipe)"
    # ObliterationBehavior "Default": try Erase All Content and Settings, fall back to obliteration
    cmd = {"RequestType": "EraseDevice", "PIN": new_pin(), "ObliterationBehavior": "Default"}
    return "EraseDevice", cmd, "Erase (wipe)"


def restart(notify_user=True):
    return "RestartDevice", {"RequestType": "RestartDevice", "NotifyUser": bool(notify_user)}, "Restart"


def shutdown():
    return "ShutDownDevice", {"RequestType": "ShutDownDevice"}, "Shut down"


SETTING_NAMES = {"DataRoaming": "Data roaming", "PersonalHotspot": "Personal Hotspot", "Bluetooth": "Bluetooth"}


def setting(item, enabled):
    """Settings command (apple/device-management settings.yaml): DataRoaming / PersonalHotspot (iPhone/iPad),
    Bluetooth (Mac; iPhone/iPad only when supervised)."""
    return ("Settings", {"RequestType": "Settings", "Settings": [{"Item": item, "Enabled": bool(enabled)}]},
            f"{SETTING_NAMES[item]} {'on' if enabled else 'off'}")


def install_profile(profile_bytes, summary):
    return "InstallProfile", {"RequestType": "InstallProfile", "Payload": profile_bytes}, summary


def remove_profile(identifier):
    return "RemoveProfile", {"RequestType": "RemoveProfile", "Identifier": identifier}, f"Remove profile {identifier}"


def install_package(pkg, url):
    manifest = {"items": [{
        "assets": [{"kind": "software-package", "sha256": pkg["sha256"], "url": url}],
        "metadata": {"bundle-identifier": pkg["bundle_id"], "bundle-version": pkg["version"],
                     "kind": "software", "title": pkg["name"]},
    }]}
    # InstallAsManaged only works for packages that install a real .app bundle; a utility/config pkg
    # (scripts, a printer PPD, a settings change) is Acknowledged but then silently never installed by
    # appstored. A plain InstallEnterpriseApplication runs the installer (payload + scripts) for ANY pkg.
    cmd = {"RequestType": "InstallEnterpriseApplication", "Manifest": manifest}
    return "InstallEnterpriseApplication", cmd, f"Install {pkg['name']} {pkg['version']}"


def install_store_app(app, config=None):
    """App Store app by its ID. Unsupervised: the user is asked on the device and the app comes from their
    Apple Account. ManagementFlags 1 = remove the app when the MDM is removed."""
    cmd = {"RequestType": "InstallApplication", "iTunesStoreID": int(app["itunes_id"]),
           "Options": {"PurchaseMethod": 0},         # 0 = free app via the user's Apple Account (no VPP)
           "ChangeManagementState": "Managed",        # if the user installed it already: take it over
           "ManagementFlags": 1}
    if config:                                        # managed app configuration, applied together with the install
        cmd["Configuration"] = config
    return "InstallApplication", cmd, f"Install {app['name']} (App Store)"


def app_settings(app, config):
    """Managed app configuration for an app that is already installed (Settings > ApplicationConfiguration)."""
    cmd = {"RequestType": "Settings", "Settings": [
        {"Item": "ApplicationConfiguration", "Identifier": app["bundle_id"], "Configuration": config}]}
    return "Settings", cmd, f"Settings for {app['name']}"


def manage_app(bundle_id, name, vpn_uuid):
    """Takes over an app that is on the device already and gives it a Per-App VPN. By bundle ID: with an iTunesStoreID
    an unsupervised iPhone/iPad refuses (9610 "NotSupported"). The user has to accept; ManagementFlags 0 keeps the app
    when the MDM is removed, because it was the user's own."""
    return "InstallApplication", {"RequestType": "InstallApplication", "Identifier": bundle_id,
                                  "ChangeManagementState": "Managed", "ManagementFlags": 0,
                                  "Attributes": {"VPNUUID": vpn_uuid}}, f"Connect {name} to a Per-App VPN"


def app_vpn(bundle_id, name, vpn_uuid):
    """Other Per-App VPN for an app that is managed already; "" = none, back to the normal network."""
    cmd = {"RequestType": "Settings", "Settings": [
        {"Item": "ApplicationAttributes", "Identifier": bundle_id, "Attributes": {"VPNUUID": vpn_uuid}}]}
    return "Settings", cmd, f"Connect {name} to a Per-App VPN" if vpn_uuid else f"Disconnect {name} from its Per-App VPN"


def managed_apps():
    return "ManagedApplicationList", {"RequestType": "ManagedApplicationList"}, "Read managed apps"


def managed_app_attributes(bundle_ids):
    return "ManagedApplicationAttributes", {"RequestType": "ManagedApplicationAttributes",
                                            "Identifiers": list(bundle_ids)}, "Read the VPN of managed apps"


def custom(plist_bytes):
    """Admin-typed command. Accepts the full plist ({CommandUUID, Command}) or just the Command dict.
    The CommandUUID is always replaced by a fresh one. -> (request_type, command_dict, summary)"""
    try:
        obj = plistlib.loads(plist_bytes)
    except Exception as e:
        raise ValueError(f"not a valid property list: {str(e)[:150]}")
    if not isinstance(obj, dict):
        raise ValueError("the top level must be a <dict>")
    cmd = obj.get("Command", obj) if "Command" in obj else obj
    if not isinstance(cmd, dict) or not isinstance(cmd.get("RequestType"), str) or not cmd["RequestType"]:
        raise ValueError("the Command dict needs a RequestType string")
    return cmd["RequestType"], cmd, f"Custom command: {cmd['RequestType']}"


def remove_app(bundle_id):
    return "RemoveApplication", {"RequestType": "RemoveApplication", "Identifier": bundle_id}, f"Remove app {bundle_id}"


def declarative_management(tokens_json, summary="Sync declarations"):
    """Turns on declarative management on the device (first time) / makes it sync its declarations now."""
    return "DeclarativeManagement", {"RequestType": "DeclarativeManagement", "Data": tokens_json}, summary


def to_plist(cmd):
    """Full MDM command plist with a fresh CommandUUID."""
    cid = str(uuid.uuid4()).upper()
    return cid, plistlib.dumps({"CommandUUID": cid, "Command": cmd}, fmt=plistlib.FMT_XML)

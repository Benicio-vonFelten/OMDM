"""Admin roles. Every state-changing admin request goes through allowed() (called from admin_post),
so a new route is admin-only unless it is listed here."""
import re

ROLES = {"viewer": "Viewer - sees everything, changes nothing",
         "helpdesk": "Helpdesk - inventory, lock, restart, approve, deploy existing items, enrollment links",
         "admin": "Admin - everything, incl. erase, library, users and API tokens"}
LEVEL = {"viewer": 0, "helpdesk": 1, "admin": 2}

# actions on a device (also used for /admin/bulk) that helpdesk may do
HELPDESK_DEVICE_ACTIONS = {"refresh", "lock", "unlock", "cancel", "restart", "shutdown", "approve", "install", "libprofile",
                           "wifi", "autoupdate", "libprofile-repush", "roaming-on", "roaming-off", "hotspot-on", "hotspot-off",
                           "bluetooth-on", "bluetooth-off", "lostmode", "lostmode-off", "lostmode-sound", "locate",
                           "storeinstall", "storesettings", "storerestore"}

_SELF = [r"/admin/logout", r"/admin/passkeys/options", r"/admin/passkeys/register",
         r"/admin/passkeys/\d+/delete", r"/admin/passkeys/only"]          # own account: every role
_HELPDESK = [r"/admin/label/[^/]+", r"/admin/enroll", r"/admin/enroll/\d+/revoke",
             r"/admin/profiles/choose", r"/admin/profiles/deploy", r"/admin/store/deploy"]


def _match(path, pats):
    return any(re.fullmatch(p, path) for p in pats)


def needed(path, form):
    """Minimum role for a POST to path."""
    if _match(path, _SELF):
        return "viewer"
    if _match(path, _HELPDESK):
        return "helpdesk"
    m = re.fullmatch(r"/admin/devices/[^/]+/([\w-]+)", path)
    if m and m.group(1) in HELPDESK_DEVICE_ACTIONS:
        return "helpdesk"
    if path == "/admin/bulk" and str(form.get("action", "")) in HELPDESK_DEVICE_ACTIONS:
        return "helpdesk"
    return "admin"


def allowed(role, path, form):
    return LEVEL.get(role or "", -1) >= LEVEL[needed(path, form)]

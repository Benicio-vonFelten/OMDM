"""Settings from the environment (.env written by install.sh), or - for the Docker-only setup - from
secrets.env that the app generates on first start in the shared folder. Nothing secret has a default."""
import ipaddress
import os
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

SHARED_SECRETS = os.environ.get("OMDM_SHARED_SECRETS", "")      # e.g. /shared/secrets.env (compose.yml)
SECRET_KEYS = ("NANOMDM_API_KEY", "WEBHOOK_HMAC_KEY", "SCEP_VERIFY_TOKEN", "MDM_SECRET_KEY")
PRIVATE_NETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,127.0.0.0/8,::1/128"


def _file_secrets():
    out = {}
    if SHARED_SECRETS and os.path.exists(SHARED_SECRETS):
        with open(SHARED_SECRETS) as f:
            for line in f:
                k, sep, v = line.strip().partition("=")
                if sep and k in SECRET_KEYS:
                    out[k] = v.strip().strip("'")
    return out


def _req(name, extra=None):
    v = os.environ.get(name, "") or (extra or {}).get(name, "")
    if not v:
        raise RuntimeError(f"missing setting {name}")
    return v


VERSION = "1.4.1-beta.1"
PROJECT_AUTHOR = "Benicio von Felten"
PROJECT_URL = "https://github.com/Benicio-vonFelten/omdm"


class Settings:
    def __init__(self):
        fs = _file_secrets()
        self.public_host = _req("MDM_PUBLIC_HOST").strip().lower()  # e.g. mdm.example.org
        self.windows_domain = (os.environ.get("MDM_WINDOWS_DOMAIN") or "").strip().lower()
        self._org_env = os.environ.get("MDM_ORG_NAME", "")
        try:
            self.tz = ZoneInfo(os.environ.get("MDM_TZ") or "Europe/Zurich")
        except (ZoneInfoNotFoundError, ValueError):
            self.tz = ZoneInfo("UTC")
        self._topic_env = os.environ.get("MDM_APNS_TOPIC", "")      # install.sh; or uploaded in the browser
        self._apns_not_after_env = os.environ.get("MDM_APNS_NOT_AFTER", "")
        self.nanomdm_url = os.environ.get("NANOMDM_URL", "http://nanomdm:9000").rstrip("/")
        if not self.nanomdm_url.startswith(("http://", "https://")):
            raise RuntimeError("NANOMDM_URL must be http(s)")
        self.nanomdm_api_key = _req("NANOMDM_API_KEY", fs)
        self.webhook_hmac_key = _req("WEBHOOK_HMAC_KEY", fs).encode()
        self.scep_verify_token = _req("SCEP_VERIFY_TOKEN", fs)
        self.secret_key = _req("MDM_SECRET_KEY", fs)                # encrypts saved Wi-Fi passwords
        self.scep_ca_fingerprint = os.environ.get("SCEP_CA_SHA1", "")   # hex, pins the SCEP CA in profiles
        self.data_dir = os.environ.get("MDM_DATA", "/data")
        # demo mode: public, read-only showcase with made-up devices (see demo.py) - never for real devices
        self.demo = os.environ.get("MDM_DEMO") == "1"
        nets = os.environ.get("MDM_ADMIN_NETS") or PRIVATE_NETS        # demo: security.is_admin_net allows everyone
        self.admin_nets = [ipaddress.ip_network(n.strip(), strict=False) for n in nets.split(",") if n.strip()]
        self.max_pkg_mb = int(os.environ.get("MDM_MAX_PKG_MB", "4096"))
        self.inventory_hours = int(os.environ.get("MDM_INVENTORY_HOURS", "24"))
        self.insecure_cookies = os.environ.get("MDM_INSECURE_COOKIES") == "1"   # tests only

    def _apns(self):
        try:
            from . import db
            return db.get_setting("apns", None) or {}
        except Exception:      # noqa: BLE001 - database not ready yet
            return {}

    @property
    def org_name(self):
        try:
            from . import db
            v = db.get_setting("org_name", None)
        except Exception:      # noqa: BLE001
            v = None
        return v or self._org_env or "OMDM"

    @property
    def topic(self):
        """com.apple.mgmt.External.<uuid>; "" until a push certificate is uploaded."""
        return self._apns().get("topic") or self._topic_env

    @property
    def apns_not_after(self):
        return self._apns().get("not_after") or self._apns_not_after_env

    @property
    def base_url(self):
        return f"https://{self.public_host}"

    @property
    def db_path(self):
        return os.path.join(self.data_dir, "mdm.sqlite")

    @property
    def pkg_dir(self):
        return os.path.join(self.data_dir, "packages")


settings = None


def ensure_shared_secrets():
    """Docker-only setup: create random secrets once; NanoMDM and SCEP read the same file (read-only)."""
    if not SHARED_SECRETS or os.path.exists(SHARED_SECRETS):
        return
    import secrets as _s
    os.makedirs(os.path.dirname(SHARED_SECRETS), exist_ok=True)
    tmp = SHARED_SECRETS + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        for k in SECRET_KEYS:
            f.write(f"{k}={_s.token_urlsafe(36)}\n")
    os.replace(tmp, SHARED_SECRETS)


def get():
    global settings
    if settings is None:
        ensure_shared_secrets()
        settings = Settings()
    return settings

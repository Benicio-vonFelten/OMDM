"""Settings from the environment (.env written by install.sh). Nothing secret has a default."""
import ipaddress
import os
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _req(name):
    v = os.environ.get(name, "")
    if not v:
        raise RuntimeError(f"missing setting {name}")
    return v


VERSION = "1.0.0"
PROJECT_AUTHOR = "Benicio von Felten"
PROJECT_URL = "https://github.com/Benicio-vonFelten/omdm"


class Settings:
    def __init__(self):
        self.public_host = _req("MDM_PUBLIC_HOST")                  # e.g. mdm.example.org
        self.windows_domain = (os.environ.get("MDM_WINDOWS_DOMAIN") or "").strip().lower()
        self.org_name = os.environ.get("MDM_ORG_NAME", "OMDM")
        try:
            self.tz = ZoneInfo(os.environ.get("MDM_TZ") or "Europe/Zurich")
        except (ZoneInfoNotFoundError, ValueError):
            self.tz = ZoneInfo("UTC")
        self.topic = _req("MDM_APNS_TOPIC")                         # com.apple.mgmt.External.<uuid>
        self.apns_not_after = os.environ.get("MDM_APNS_NOT_AFTER", "")   # ISO date, written by install.sh
        self.nanomdm_url = os.environ.get("NANOMDM_URL", "http://nanomdm:9000").rstrip("/")
        if not self.nanomdm_url.startswith(("http://", "https://")):
            raise RuntimeError("NANOMDM_URL must be http(s)")
        self.nanomdm_api_key = _req("NANOMDM_API_KEY")
        self.webhook_hmac_key = _req("WEBHOOK_HMAC_KEY").encode()
        self.scep_verify_token = _req("SCEP_VERIFY_TOKEN")
        self.secret_key = _req("MDM_SECRET_KEY")                    # encrypts saved Wi-Fi passwords
        self.scep_ca_fingerprint = os.environ.get("SCEP_CA_SHA1", "")   # hex, pins the SCEP CA in profiles
        self.data_dir = os.environ.get("MDM_DATA", "/data")
        self.admin_nets = [ipaddress.ip_network(n.strip(), strict=False)
                           for n in _req("MDM_ADMIN_NETS").split(",") if n.strip()]
        self.max_pkg_mb = int(os.environ.get("MDM_MAX_PKG_MB", "4096"))
        self.inventory_hours = int(os.environ.get("MDM_INVENTORY_HOURS", "24"))
        self.insecure_cookies = os.environ.get("MDM_INSECURE_COOKIES") == "1"   # tests only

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


def get():
    global settings
    if settings is None:
        settings = Settings()
    return settings

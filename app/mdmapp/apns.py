"""Apple MDM push certificate: uploaded in the browser (Docker-only setup) instead of by install.sh.
The key is passed straight to NanoMDM (which keeps it); the app stores only topic and expiry."""
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Request
from starlette.datastructures import UploadFile

from . import config, db, nanomdm

TOPIC_RE = re.compile(r"com\.apple\.mgmt\.External\.[0-9a-fA-F-]{36}")


class PushCertError(ValueError):
    pass


def check(cert_pem, key_pem):
    """-> (topic, not_after ISO, combined PEM); refuses mismatching or non-MDM certificates."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except ValueError:
        raise PushCertError("push.pem is not a PEM certificate")
    try:
        key = serialization.load_pem_private_key(key_pem, None)
    except (ValueError, TypeError):
        raise PushCertError("push.key is not an unencrypted PEM private key")
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise PushCertError("push.pem and push.key do not belong together")
    m = TOPIC_RE.search(cert.subject.rfc4514_string())
    if not m:
        raise PushCertError("this is not an Apple MDM push certificate (no com.apple.mgmt.External topic)")
    na = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    key_out = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    return m.group(0), na, cert.public_bytes(serialization.Encoding.PEM) + key_out


def upload(cert_pem, key_pem):
    topic, na, combined = check(cert_pem, key_pem)
    res = nanomdm._call("PUT", "/v1/pushcert", combined, "application/x-pem-file")
    if topic not in str(res):
        raise PushCertError(f"NanoMDM did not accept the certificate: {str(res)[:200]}")
    old = config.get().topic
    db.set_setting("apns", {"topic": topic, "not_after": na})
    return topic, na, old


def register(app, admin_ctx, admin_post, back, MESSAGES):
    MESSAGES.update({"apnsok": "Push certificate saved.", "apnserr": "Push certificate not saved - reason below.",
                     "apnstopic": "Push certificate saved - but it has a NEW topic: enrolled Apple devices must enroll again. "
                                  "Renew with the same Apple ID to keep the topic."})

    @app.post("/admin/apns")
    async def apns_upload(request: Request):
        ip, sess, form = await admin_post(request)
        files = {}
        for k in ("cert", "key"):
            up = form.get(k)
            files[k] = await up.read(64 * 1024) if isinstance(up, UploadFile) else b""
        try:
            topic, na, old = upload(files["cert"], files["key"])
        except (PushCertError, nanomdm.NanoError) as e:
            db.audit(sess["username"], ip, "apns-upload FAILED", "-", str(e)[:200])
            db.set_setting("apns_error", str(e)[:300])
            return back("/admin/admins", "apnserr")
        db.set_setting("apns_error", "")
        db.audit(sess["username"], ip, "apns-upload", "-", f"{topic} until {na}")
        return back("/admin/admins", "apnstopic" if old and old != topic else "apnsok")

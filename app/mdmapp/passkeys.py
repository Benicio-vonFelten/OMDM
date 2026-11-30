"""Passkey (WebAuthn) login for admins, using py_webauthn (Duo Labs, BSD).
- Passkeys are discoverable ("resident"), so login needs no username.
- User verification (Face ID / Touch ID / device PIN) is required: that is the second factor.
- Bound to the MDM host name (relying party ID), so a look-alike site cannot use them (phishing-proof)."""
import base64
import json
import secrets
import time

from webauthn import (generate_authentication_options, generate_registration_options, options_to_json,
                      verify_authentication_response, verify_registration_response)
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from . import config, db, security

CHALLENGE_TTL = 300
COOKIE = "mdm_wa"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _user_id(con, admin_id):
    row = con.execute("SELECT webauthn_user_id FROM admins WHERE id=?", (admin_id,)).fetchone()
    if row and row[0]:
        return unb64u(row[0])
    uid = secrets.token_bytes(32)                      # random handle, reveals nothing about the admin
    con.execute("UPDATE admins SET webauthn_user_id=? WHERE id=?", (b64u(uid), admin_id))
    return uid


def _store_challenge(purpose, admin_id, challenge):
    token = secrets.token_urlsafe(32)
    with db.conn() as c:
        c.execute("DELETE FROM webauthn_challenges WHERE created < ?", (time.time() - CHALLENGE_TTL,))
        c.execute("INSERT INTO webauthn_challenges (token_hash, purpose, admin_id, challenge, created) VALUES (?,?,?,?,?)",
                  (security.sha256(token), purpose, admin_id, challenge, time.time()))
    return token


def _take_challenge(token, purpose):
    """Single use: the challenge is deleted as it is read."""
    if not token or len(token) > 100:
        return None
    with db.conn() as c:
        row = c.execute("SELECT * FROM webauthn_challenges WHERE token_hash=? AND purpose=? AND created > ?",
                        (security.sha256(token), purpose, time.time() - CHALLENGE_TTL)).fetchone()
        c.execute("DELETE FROM webauthn_challenges WHERE token_hash=?", (security.sha256(token),))
    return row


def registration_options(admin_id, username):
    s = config.get()
    with db.conn() as c:
        uid = _user_id(c, admin_id)
        existing = [r["cred_id"] for r in c.execute("SELECT cred_id FROM passkeys WHERE admin_id=?", (admin_id,))]
    opts = generate_registration_options(
        rp_id=s.public_host, rp_name=f"{s.org_name} MDM", user_name=username, user_id=uid,
        user_display_name=username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64u(x)) for x in existing])
    token = _store_challenge("register", admin_id, opts.challenge)
    return token, json.loads(options_to_json(opts))


def register(token, admin_id, credential, name):
    row = _take_challenge(token, "register")
    if not row or row["admin_id"] != admin_id:
        raise ValueError("expired - try again")
    s = config.get()
    v = verify_registration_response(credential=credential, expected_challenge=row["challenge"],
                                     expected_rp_id=s.public_host, expected_origin=s.base_url,
                                     require_user_verification=True)
    with db.conn() as c:
        c.execute("""INSERT INTO passkeys (admin_id, cred_id, public_key, sign_count, name, created)
                     VALUES (?,?,?,?,?,?)""", (admin_id, b64u(v.credential_id), v.credential_public_key,
                                              v.sign_count, (name or "Passkey")[:60], time.time()))


def login_options():
    s = config.get()
    opts = generate_authentication_options(rp_id=s.public_host, user_verification=UserVerificationRequirement.REQUIRED)
    token = _store_challenge("login", None, opts.challenge)
    return token, json.loads(options_to_json(opts))


def login(token, credential):
    """-> admin row or raises ValueError."""
    row = _take_challenge(token, "login")
    if not row:
        raise ValueError("expired - try again")
    cred_id = credential.get("id") if isinstance(credential, dict) else None
    if not isinstance(cred_id, str):
        raise ValueError("invalid answer")
    with db.conn() as c:
        pk = c.execute("SELECT * FROM passkeys WHERE cred_id=?", (cred_id,)).fetchone()
        if not pk:
            raise ValueError("unknown passkey")
        admin = c.execute("SELECT * FROM admins WHERE id=?", (pk["admin_id"],)).fetchone()
    s = config.get()
    v = verify_authentication_response(credential=credential, expected_challenge=row["challenge"],
                                       expected_rp_id=s.public_host, expected_origin=s.base_url,
                                       credential_public_key=pk["public_key"],
                                       credential_current_sign_count=pk["sign_count"],
                                       require_user_verification=True)
    # the passkey's user handle must belong to the same admin
    handle = ((credential.get("response") or {}).get("userHandle")) if isinstance(credential, dict) else None
    if handle and admin["webauthn_user_id"] and handle != admin["webauthn_user_id"]:
        raise ValueError("passkey does not match the account")
    with db.conn() as c:
        c.execute("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", (v.new_sign_count, time.time(), pk["id"]))
    return admin

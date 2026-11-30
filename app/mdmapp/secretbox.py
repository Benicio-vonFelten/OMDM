"""Encrypts stored secrets (saved Wi-Fi passwords) with a key from .env (MDM_SECRET_KEY).
A copy of the database alone does not reveal them."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from . import config


def _f():
    key = config.get().secret_key
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest()))


def seal(text):
    return _f().encrypt(text.encode()).decode() if text else ""


def open_(token):
    if not token:
        return ""
    try:
        return _f().decrypt(token.encode()).decode()
    except InvalidToken:
        raise ValueError("stored secret cannot be decrypted (MDM_SECRET_KEY changed?)")

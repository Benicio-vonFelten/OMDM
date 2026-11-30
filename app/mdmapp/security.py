"""Admin authentication: argon2id passwords, TOTP (with replay protection), server-side sessions,
CSRF tokens, login rate limiting and the LAN-only check for the admin area."""
import hashlib
import hmac
import ipaddress
import secrets
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config, db

PH = PasswordHasher()                      # argon2id with library defaults
SESSION_IDLE = 30 * 60                     # log out after 30 min without activity
SESSION_MAX = 8 * 3600                     # ... and after 8 h in any case
FAIL_WINDOW = 15 * 60
FAIL_MAX_IP = 10                           # failed logins per IP per window
FAIL_MAX_USER = 5                          # failed logins per username per window
COOKIE = "mdm_session"
_DUMMY_HASH = PH.hash(secrets.token_hex(16))


def sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


# ---------- client address ----------
def client_ip(request):
    """nginx sets X-Real-IP from the PROXY protocol. The app port is only published on 127.0.0.1,
    so nobody else can reach the app to fake this header."""
    ip = (request.headers.get("x-real-ip") or "").strip()
    if not ip and request.client:
        ip = request.client.host
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return "0.0.0.0"


def is_admin_net(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return config.get().demo or any(a in n for n in config.get().admin_nets)   # demo: public read-only showcase


# ---------- passwords + TOTP ----------
def hash_password(pw):
    if len(pw) < 12:
        raise ValueError("password must have at least 12 characters")
    return PH.hash(pw)


def check_password(pw_hash, pw):
    try:
        return PH.verify(pw_hash, pw)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def new_totp_secret():
    return pyotp.random_base32()


def totp_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=f"{config.get().org_name} MDM")


def check_totp(admin_row, code, con):
    """Accepts the current or neighbouring 30 s step once. A code that was already used is refused
    (stops replay of a code someone saw over your shoulder)."""
    code = (code or "").strip().replace(" ", "")
    if not (len(code) == 6 and code.isdigit()):
        return False
    totp = pyotp.TOTP(admin_row["totp_secret"])
    now = int(time.time()) // 30
    for step in (now - 1, now, now + 1):
        if step <= admin_row["totp_last_step"]:
            continue
        if hmac.compare_digest(totp.at(step * 30), code):
            # only one request can claim this step (UPDATE ... WHERE last_step < step)
            cur = con.execute("UPDATE admins SET totp_last_step=? WHERE id=? AND totp_last_step<?",
                              (step, admin_row["id"], step))
            return cur.rowcount == 1
    return False


# ---------- rate limiting ----------
def login_blocked(con, ip, username):
    since = time.time() - FAIL_WINDOW
    con.execute("DELETE FROM login_failures WHERE ts < ?", (since,))
    n_ip = con.execute("SELECT COUNT(*) FROM login_failures WHERE ip=?", (ip,)).fetchone()[0]
    n_user = con.execute("SELECT COUNT(*) FROM login_failures WHERE username=?", (username.lower(),)).fetchone()[0]
    return n_ip >= FAIL_MAX_IP or n_user >= FAIL_MAX_USER


def record_failure(con, ip, username):
    con.execute("INSERT INTO login_failures (ip, username, ts) VALUES (?,?,?)", (ip, username.lower(), time.time()))


def authenticate(ip, username, password, code):
    """Returns the admin row or None. Always does the same password work, so the response time
    does not reveal whether a username exists."""
    username = (username or "").strip()
    with db.tx() as con:
        if login_blocked(con, ip, username):
            return "blocked"
        row = con.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
        ok = check_password(row["pw_hash"] if row else _DUMMY_HASH, password or "")
        if row and ok and check_totp(row, code, con):
            con.execute("DELETE FROM login_failures WHERE username=?", (username.lower(),))
            if row["passkey_only"]:
                return "passkey-only"          # correct, but this account is switched to passkeys only
            return row
        record_failure(con, ip, username)
        return None


def reauth(admin_id, code):
    """Second factor again for dangerous actions (wipe, lock, unenroll, delete)."""
    with db.tx() as con:
        row = con.execute("SELECT * FROM admins WHERE id=?", (admin_id,)).fetchone()
        return bool(row) and check_totp(row, code, con)


# ---------- sessions + CSRF ----------
def create_session(admin_id, ip):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with db.conn() as c:
        c.execute("UPDATE admins SET last_login=? WHERE id=?", (now, admin_id))
        c.execute("DELETE FROM sessions WHERE last_seen < ? OR created < ?", (now - SESSION_IDLE, now - SESSION_MAX))
        c.execute("INSERT INTO sessions (token_hash, admin_id, csrf, created, last_seen, ip) VALUES (?,?,?,?,?,?)",
                  (sha256(token), admin_id, secrets.token_urlsafe(32), now, now, ip))
    return token


def load_session(token):
    if not token or len(token) > 200:
        return None
    now = time.time()
    with db.conn() as c:
        row = c.execute("""SELECT s.token_hash, s.csrf, s.created, s.last_seen, a.id AS admin_id, a.username, a.role
                           FROM sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash=?""",
                        (sha256(token),)).fetchone()
        if not row:
            return None
        if row["last_seen"] < now - SESSION_IDLE or row["created"] < now - SESSION_MAX:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (row["token_hash"],))
            return None
        c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, row["token_hash"]))
        return dict(row)


def end_session(token):
    if token:
        with db.conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (sha256(token),))


def csrf_ok(session, sent):
    return bool(sent) and hmac.compare_digest(session["csrf"], sent)

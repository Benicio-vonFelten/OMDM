"""SQLite storage. One connection per call site; WAL mode so the web app and webhook can write together."""
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL, totp_last_step INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, csrf TEXT NOT NULL,
  created REAL NOT NULL, last_seen REAL NOT NULL, ip TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_failures (ip TEXT NOT NULL, username TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS login_failures_ts ON login_failures(ts);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, challenge_hash TEXT UNIQUE NOT NULL,
  label TEXT NOT NULL, created_by TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  downloaded REAL, scep_used REAL);
CREATE TABLE IF NOT EXISTS devices (
  udid TEXT PRIMARY KEY, serial TEXT, model TEXT, name TEXT, os_version TEXT,
  status TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | removed
  enrolled_at REAL, last_seen REAL, last_inventory REAL,
  info TEXT, security TEXT, apps TEXT, profiles TEXT);
CREATE TABLE IF NOT EXISTS commands (
  uuid TEXT PRIMARY KEY, udid TEXT NOT NULL, request_type TEXT NOT NULL, summary TEXT NOT NULL,
  secret TEXT,                               -- e.g. the lock/erase PIN the admin needs later
  created_by TEXT NOT NULL, created REAL NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
  error TEXT, updated REAL);
CREATE INDEX IF NOT EXISTS commands_udid ON commands(udid, created);
CREATE TABLE IF NOT EXISTS packages (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, filename TEXT NOT NULL, stored_as TEXT NOT NULL,
  url_token TEXT UNIQUE NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  bundle_id TEXT NOT NULL, version TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS wifi_networks (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, ssid TEXT NOT NULL, security TEXT NOT NULL,
  hidden INTEGER NOT NULL DEFAULT 0, eap TEXT, username TEXT, secret_enc TEXT,   -- password, encrypted
  server_names TEXT, ca_pem TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS config_profiles (       -- profile library (payload encrypted: may contain secrets)
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL,
  ptype TEXT NOT NULL, identifier TEXT NOT NULL, payload_enc TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS profile_deployments (
  profile_id INTEGER NOT NULL, udid TEXT NOT NULL, command_uuid TEXT NOT NULL, action TEXT NOT NULL, created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS profile_deployments_p ON profile_deployments(profile_id, udid, created);
CREATE TABLE IF NOT EXISTS store_apps (            -- App Store apps for iPhone/iPad
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, itunes_id INTEGER UNIQUE NOT NULL, bundle_id TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS store_overrides (       -- per-device values of an app's "per device" settings (encrypted JSON)
  udid TEXT NOT NULL, app_id INTEGER NOT NULL, data_enc TEXT NOT NULL, PRIMARY KEY (udid, app_id));
CREATE TABLE IF NOT EXISTS managed_apps (          -- managed apps of an iPhone/iPad as last reported (managedapps.py)
  udid TEXT NOT NULL, bundle_id TEXT NOT NULL, state TEXT NOT NULL,
  vpnuuid TEXT,                                    -- reported: NULL = not read yet, '' = no VPN
  want TEXT, command_uuid TEXT,                    -- what the admin asked for last ('' = no VPN), and the command that asks
  updated REAL NOT NULL, PRIMARY KEY (udid, bundle_id));
CREATE TABLE IF NOT EXISTS ip_history (
  udid TEXT NOT NULL, ip TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  geo TEXT, PRIMARY KEY (udid, ip));
CREATE TABLE IF NOT EXISTS flash (              -- one-time messages for the next page (POST-redirect-GET)
  id INTEGER PRIMARY KEY, session_hash TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys (
  id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, cred_id TEXT UNIQUE NOT NULL, public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, created REAL NOT NULL, last_used REAL);
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  token_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, admin_id INTEGER, challenge BLOB NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL,
  created_by TEXT NOT NULL, created REAL NOT NULL, last_used REAL, last_ip TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS win_codes (
  id INTEGER PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  created_by TEXT NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS win_failures (ip TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS win_devices (
  udid TEXT PRIMARY KEY, device_id TEXT UNIQUE NOT NULL, cred_hash TEXT NOT NULL, cert_thumb TEXT NOT NULL,
  last_thumb TEXT, nonce TEXT, nonce_time REAL, session TEXT, locked INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS win_queue (
  uuid TEXT PRIMARY KEY, udid TEXT NOT NULL, verb TEXT NOT NULL, locuri TEXT NOT NULL, data TEXT, fmt TEXT,
  created REAL NOT NULL, session TEXT, msgid TEXT, cmdid TEXT, done REAL, kind TEXT, parent TEXT, code TEXT);
CREATE INDEX IF NOT EXISTS win_queue_udid ON win_queue(udid, done);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS os_updates (         -- enforced OS update per device (sent as a DDM declaration)
  udid TEXT PRIMARY KEY, version TEXT NOT NULL, build TEXT, deadline TEXT NOT NULL, created REAL NOT NULL, created_by TEXT);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, admin TEXT NOT NULL, ip TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
"""

_init_lock = threading.Lock()
_initialised = set()


def _connect():
    path = config.get().db_path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path, timeout=15, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    with _init_lock:
        if path not in _initialised:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(SCHEMA)
            _migrate(con)
            os.chmod(path, 0o600)
            _initialised.add(path)
    return con


def _migrate(con):
    """Columns added after the first release (CREATE TABLE IF NOT EXISTS does not add them)."""
    adm = {r[1] for r in con.execute("PRAGMA table_info(admins)")}
    if "webauthn_user_id" not in adm:
        con.execute("ALTER TABLE admins ADD COLUMN webauthn_user_id TEXT")
    if "role" not in adm:
        con.execute("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
    if "last_login" not in adm:
        con.execute("ALTER TABLE admins ADD COLUMN last_login REAL")
    if "passkey_only" not in adm:
        con.execute("ALTER TABLE admins ADD COLUMN passkey_only INTEGER NOT NULL DEFAULT 0")
    if "code" not in {r[1] for r in con.execute("PRAGMA table_info(win_queue)")}:
        con.execute("ALTER TABLE win_queue ADD COLUMN code TEXT")
    for t in ("config_profiles", "wifi_networks", "packages", "store_apps"):
        if "auto_deploy" not in {r[1] for r in con.execute(f"PRAGMA table_info({t})")}:
            con.execute(f"ALTER TABLE {t} ADD COLUMN auto_deploy INTEGER NOT NULL DEFAULT 0")
    if "scope" not in {r[1] for r in con.execute("PRAGMA table_info(api_tokens)")}:
        con.execute("ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read'")
    if "config_enc" not in {r[1] for r in con.execute("PRAGMA table_info(store_apps)")}:
        con.execute("ALTER TABLE store_apps ADD COLUMN config_enc TEXT")      # managed app settings (encrypted)
    cp = {r[1] for r in con.execute("PRAGMA table_info(config_profiles)")}
    if "form_enc" not in cp:
        con.execute("ALTER TABLE config_profiles ADD COLUMN form_enc TEXT")    # what was typed (encrypted) - for editing
    if "updated" not in cp:
        con.execute("ALTER TABLE config_profiles ADD COLUMN updated REAL")
    if "payload_enc" not in {r[1] for r in con.execute("PRAGMA table_info(commands)")}:
        con.execute("ALTER TABLE commands ADD COLUMN payload_enc TEXT")       # the sent command (encrypted), custom + app commands
    have = {r[1] for r in con.execute("PRAGMA table_info(devices)")}
    for col, typ in (("public_ip", "TEXT"), ("ip_seen", "REAL"), ("geo", "TEXT"), ("platform", "TEXT DEFAULT 'macos'"),
                     ("last_notnow", "REAL"), ("last_ack", "REAL"), ("label", "TEXT"), ("location", "TEXT"),
                     ("ddm_status", "TEXT"), ("ddm_at", "REAL"), ("ddm_changed", "REAL")):
        if col not in have:
            con.execute(f"ALTER TABLE devices ADD COLUMN {col} {typ}")


@contextmanager
def conn():
    con = _connect()
    try:
        yield con
    finally:
        con.close()


@contextmanager
def tx():
    """Write transaction: everything inside commits together or not at all."""
    con = _connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        yield con
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        raise
    finally:
        con.close()


def audit(admin, ip, action, target, detail=""):
    with conn() as c:
        c.execute("INSERT INTO audit (ts, admin, ip, action, target, detail) VALUES (?,?,?,?,?,?)",
                  (time.time(), admin, ip, action, target, detail[:2000]))


def jload(s, default=None):
    try:
        return json.loads(s) if s else default
    except ValueError:
        return default


def get_setting(key, default=None):
    with conn() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return jload(row[0], default) if row else default


def set_setting(key, value):
    with conn() as c:
        c.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, json.dumps(value)))

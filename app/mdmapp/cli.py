"""Admin accounts from the command line (inside the container):
  python -m mdmapp.cli add-admin <username>      new admin, asks for a password, prints the 2FA QR code
  python -m mdmapp.cli reset-2fa <username>      new 2FA secret (old authenticator entry stops working)
  python -m mdmapp.cli set-password <username>
  python -m mdmapp.cli list-admins
  python -m mdmapp.cli make-admin <username>     give this account the admin role again
  python -m mdmapp.cli passkey-only-off <username>  password + 2FA work again (e.g. all passkeys lost)
  python -m mdmapp.cli remove-passkeys <username>   delete all passkeys of this admin"""
import getpass
import sys
import time

import qrcode

from . import db, security


def _password():
    while True:
        a = getpass.getpass("Password (min. 12 characters): ")
        if a != getpass.getpass("Repeat: "):
            print("not the same, again")
            continue
        try:
            return security.hash_password(a)
        except ValueError as e:
            print(e)


def _show_2fa(secret, user):
    uri = security.totp_uri(secret, user)
    q = qrcode.QRCode(border=1)
    q.add_data(uri)
    q.print_ascii(invert=True)
    print("Scan this with your authenticator app (or enter the key by hand):", secret)


def main(argv):
    if len(argv) < 1:
        print(__doc__)
        return 1
    cmd, user = argv[0], (argv[1] if len(argv) > 1 else "")
    if cmd == "list-admins":
        with db.conn() as c:
            for r in c.execute("SELECT username, role FROM admins ORDER BY username"):
                print(f'{r["username"]}  ({r["role"]})')
        return 0
    if not user or len(user) > 50 or not user.replace("-", "").replace("_", "").replace(".", "").isalnum():
        print("username: letters, digits, . - _")
        return 1
    with db.conn() as c:
        row = c.execute("SELECT id FROM admins WHERE username=?", (user,)).fetchone()
        if cmd == "add-admin":
            if row:
                print("exists already")
                return 1
            pw, secret = _password(), security.new_totp_secret()
            c.execute("INSERT INTO admins (username, pw_hash, totp_secret, created) VALUES (?,?,?,?)",
                      (user, pw, secret, time.time()))
            _show_2fa(secret, user)
        elif cmd == "reset-2fa" and row:
            secret = security.new_totp_secret()
            c.execute("UPDATE admins SET totp_secret=?, totp_last_step=0 WHERE id=?", (secret, row["id"]))
            c.execute("DELETE FROM sessions WHERE admin_id=?", (row["id"],))
            _show_2fa(secret, user)
        elif cmd == "make-admin" and row:
            c.execute("UPDATE admins SET role='admin' WHERE id=?", (row["id"],))
            c.execute("DELETE FROM sessions WHERE admin_id=?", (row["id"],))
        elif cmd == "passkey-only-off" and row:
            c.execute("UPDATE admins SET passkey_only=0 WHERE id=?", (row["id"],))
        elif cmd == "remove-passkeys" and row:
            c.execute("DELETE FROM passkeys WHERE admin_id=?", (row["id"],))
            c.execute("UPDATE admins SET passkey_only=0 WHERE id=?", (row["id"],))
        elif cmd == "set-password" and row:
            c.execute("UPDATE admins SET pw_hash=? WHERE id=?", (_password(), row["id"]))
            c.execute("DELETE FROM sessions WHERE admin_id=?", (row["id"],))
        else:
            print("unknown command or user")
            return 1
    db.audit("cli", "local", cmd, user)
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

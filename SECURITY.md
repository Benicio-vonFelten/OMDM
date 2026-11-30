# Security

OMDM can lock and erase devices, so security problems matter. Thank you for reporting them responsibly.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** in this repository.
You will get an answer as soon as possible; fixes are released together with a short advisory.

## Design in short

- The admin interface (`/admin`) is only reachable from the networks in `MDM_ADMIN_NETS` (checked by nginx *and* the app).
- Admin sign-in: password (argon2id) + TOTP, or passkeys; rate limits; CSRF tokens + Origin check; strict CSP.
- Roles: viewer / helpdesk / admin, enforced on the server for every change (unknown actions default to admin-only).
- Erase / unenroll / forget need the device name and a fresh 2FA code.
- Apple devices: SCEP enrollment with one-time challenges; NanoMDM verifies device identity certificates.
- Windows PCs: one-time enrollment codes (24 h, single use, rate-limited), certificates from the server's own CA,
  OMA-DM MD5 digest (required by the protocol) on every message over TLS, nonce rotation.
- Secrets at rest (Wi-Fi passwords, profile payloads, CA keys) are encrypted with `MDM_SECRET_KEY`.
- Public XML endpoints parse with `defusedxml` (no DTDs / external entities).

## Your part

Keep `.env`, `data/` and the Apple push key private and backed up, keep the host updated, and don't expose `/admin` to the internet.

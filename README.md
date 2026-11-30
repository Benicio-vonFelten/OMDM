# OMDM – Open Mobile Device Management

**Self-hosted device management for Macs, iPhones, iPads and Windows PCs.** Free and open source (MIT) –
for companies, schools, families and anyone who wants their own MDM instead of a cloud subscription.

OMDM runs on one Linux server with Docker. Devices enroll over the internet; the admin interface stays on your own network.

## Features

**Devices**
- Enroll Macs, iPhones and iPads with a link (no Apple Business account needed) and Windows 10/11 PCs with a one-time code
- Device list with online / asleep / offline state, labels, compliance, public IP and approximate location
- Detailed inventory: OS version (flags missing updates - Apple's feed for Macs/iPhones, Microsoft's release health for Windows), storage, FileVault / BitLocker, firewall, Defender, TPM, network adapters, installed apps …
- Actions: lock, restart, shut down, erase, refresh inventory, unenroll – one device or many at once
- Windows: lock by blocking sign-in, restart, wipe, cancel queued commands

**Configuration**
- Profile library with templates: passcode, all of Apple's restrictions, Wi-Fi (incl. WPA2/3 Enterprise), certificates, VPN (IKEv2, WireGuard), mail, Exchange, notifications, web clips, firewall, screen lock, automatic updates, custom `.mobileconfig`
- **Windows policies**: the complete Policy CSP list (3600+ settings incl. Group Policy) with search and Microsoft's descriptions
- Deploy to selected devices, see per device what is installed, remove again
- Optional auto-deploy to newly approved devices (off by default)
- Mac software: upload signed `.pkg` installers and deploy them

**Overview & control**
- Dashboard with charts, compliance rules, app inventory across all devices, CSV export
- Audit log with filters, health page, read-only REST API with tokens
- Admin roles (viewer / helpdesk / admin), passkeys, TOTP

## How it fits together

```
Internet ── nginx (TLS) ──┬─ /mdm, /scep, /enroll ──► Apple devices    (NanoMDM + SCEP + app)
                          ├─ enterpriseenrollment.<domain> ──► Windows PCs (app)
                          └─ /admin (only from your LAN) ──► web interface (app)
```

| Part | What it does |
|---|---|
| `app/` | Web interface, enrollment, Windows MDM, inventory, profiles, API (Python / FastAPI) |
| [NanoMDM](https://github.com/micromdm/nanomdm) | Apple MDM protocol (Docker image) |
| [micromdm/scep](https://github.com/micromdm/scep) | Device certificates for Apple devices (`scep/`) |
| `install.sh` | Sets everything up: `.env` with secrets, containers, TLS certificate, nginx, first admin |

## Quick start

You need a Linux server (Ubuntu/Debian) with Docker, nginx and certbot, a domain name pointing to it,
ports 80 and 443 reachable, and an **Apple MDM push certificate** (free, see [INSTALL.md](INSTALL.md)).

```bash
git clone https://github.com/Benicio-vonFelten/omdm.git && cd omdm
# put push.pem + push.key into ~/mdm-apns/ (see INSTALL.md)
MDM_HOST=mdm.example.org ./install.sh
```

Then open `https://mdm.example.org/admin` from your LAN and sign in with the admin account the installer created.
Updating later: `git pull && ./install.sh`.

Full guide (push certificate, DNS, Windows, backups): **[INSTALL.md](INSTALL.md)**

## Limits – honestly

- Without Apple Business Manager, Apple devices are not *supervised*: some features (forced OS updates on Macs, App Store app installs, restarting iPhones, Lost Mode) need supervision and are not available.
- Windows needs Pro, Enterprise or Education (Home can't be managed by any MDM). Windows has no native remote lock yet; OMDM blocks sign-in and restarts instead.
- Windows PCs check in on a schedule (default every 5 minutes) instead of push.

## Contributing & security

Issues and pull requests are welcome. Run the tests with `pip install -r app/requirements.txt -r requirements-dev.txt && pytest tests/test_mdm.py`.
Found a vulnerability? Please report it privately – see [SECURITY.md](SECURITY.md).

## License

MIT © Benicio von Felten – see [LICENSE](LICENSE). Third-party parts and data: [NOTICE.md](NOTICE.md).

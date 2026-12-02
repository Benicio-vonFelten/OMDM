# Changelog

## 1.3.1 – 2026-12-02

- Demo: Anna's iPhone is a supervised company phone, so the demo shows what supervised iPhones get
  (Lost Mode, restart and shut down, Bluetooth, App Store apps); Marco's iPhone stays unsupervised for comparison

## 1.3.0 – 2026-12-02

- **`omdm` command-line tool** (`cli/omdm`, Python 3.8+, no extra packages): list and filter devices, details with
  recent commands, app inventory, refresh / lock / restart / shut down / Windows unlock and cancel
- API tokens can be **read-only** or **read + actions**; new `POST /api/v1/devices/<udid>/actions/<action>`
  (erase and unenroll stay in the web interface with 2FA); device details include the last 20 commands
- **Connectivity switches**: data roaming and Personal Hotspot on/off for iPhones/iPads with a SIM (current state
  shown), Bluetooth on/off for Macs and supervised iPhones/iPads (Apple doesn't report Bluetooth, so OMDM shows what
  it last set). On the device page, in the API and as `omdm roaming|hotspot|bluetooth DEVICE on|off`
- Fix: the API reported Windows PCs with BitLocker as not encrypted
- **Lost Mode** for supervised iPhones/iPads: lock-screen message and phone number, play a sound, and show the
  device's location on a map while it is in Lost Mode; the location is deleted when Lost Mode ends (#4, thanks @si458)
- **App Store page** for supervised iPhones/iPads: install App Store apps with managed app settings – also per
  device – sent with the install or on their own (#2, thanks @si458). Unsupervised devices are not offered:
  Apple refuses the install there (ASDServerErrorDomain 9610 "NotSupported")
- **Custom MDM commands**: admins can send any MDM command as a property list, each one with a fresh 2FA code (#2)
- Supervised-only actions (restart/shut down an iPhone, Lost Mode, Bluetooth, App Store apps) appear only on supervised devices,
  and are marked "supervised only" while a device hasn't reported it yet
- Fix: iPhones and iPads on iOS 16 refused the enrollment profile as invalid – they now get one without the
  Mac-only settings; iPads that ask for the desktop site are recognised too (#3, thanks @si458)

## 1.2.1 – 2026-11-30

- Admin interface works on phones and tablets: ☰ menu, tables scroll inside their card, tighter layout on small
  screens – desktop unchanged (#1, thanks @ci7rix)
- Dashboard: the demo no longer claims "NanoMDM running"; a missing push certificate points to Admins

## 1.2.0 – 2026-11-30

- Demo mode (`MDM_DEMO=1`): a public, read-only showcase with a made-up company (Macs, iPhones, an iPad,
  Windows PCs). One click to open, every change is refused, device endpoints don't exist, data is rebuilt every
  6 hours and follows Apple's and Microsoft's current versions. For showcases only - never on a real server.
- Project website in `site/` (static, with screenshots)
- Windows: the "no more updates" note says "upgrade to a newer Windows 11 version" on Windows 11
- Dashboard charts shorten long model names instead of cutting them off

## 1.1.2 – 2026-11-30

- `install.sh` setups use the prebuilt images from ghcr.io too (no more building on the server). Updating:
  `git pull && ./install.sh` as before; `OMDM_BUILD=1 ./install.sh` builds from the folder (development)
- The heart in the footer links to claude.ai

## 1.1.1 – 2026-11-30

- Fix: the Docker-only `compose.yml` moved to `deploy/compose.yml`. Next to `docker-compose.yml` Docker picked it
  for `install.sh` setups and the update stopped with "required variable MDM_HOST is missing".
  Docker-only users: nothing changes (the downloaded file is still called `compose.yml`).
- Health page shows the right update command for `install.sh` setups

## 1.1.0 – 2026-11-30

Docker-only setup: one `compose.yml` (in `deploy/`), no nginx, certbot or install script needed.

- Prebuilt images on ghcr.io for app, SCEP and NanoMDM (amd64 + arm64), tagged `1.1.0`, `1.1`, `1` and `latest`
- `compose.yml` with Caddy for HTTPS (Let's Encrypt, only for OMDM's own names) and hardened containers
- Setup wizard in the browser: first admin with 2FA and organisation name, protected by a one-time code from the logs
- Apple push certificate upload in the web interface (checked, then handed to NanoMDM)
- Secrets and device CA are generated automatically on the first start
- IP location database downloaded and refreshed automatically
- "Update available" note when a new release is out; health page shows the version and push certificate state
- Updating: `docker compose pull && docker compose up -d`
- Enrollment shows a clear message instead of an error while no push certificate is set up
- `install.sh` (own nginx) keeps working as before

## 1.0.0 – 2026-11-30

First public release.

- Macs, iPhones and iPads: enrollment by link (NanoMDM + SCEP), inventory, lock, restart, shut down, erase,
  unenroll, `.pkg` deployment, update status from Apple's feed
- Windows 10/11 Pro/Enterprise/Education: enrollment with one-time codes (MS-MDE2), OMA-DM management, detailed
  inventory (security, Defender, hardware, network), lock (blocks sign-in + restart), restart, wipe, cancel queued
  commands, update status from Microsoft's release health pages (previews ignored, end-of-updates shown)
- Profile library: passcode, all Apple restrictions, Wi-Fi incl. Enterprise, certificates, VPN (IKEv2, WireGuard),
  mail, Exchange, notifications, web clips, firewall, screen lock, automatic updates, custom profiles,
  Windows policies (complete Policy CSP list from Microsoft's DDF, uploaded by the admin)
- Per-device view of installed profiles / Windows policies with remove; optional auto-deploy for new devices
- Dashboard, compliance rules, app inventory, CSV export, audit log, health page, read-only API tokens
- Admin roles (viewer / helpdesk / admin), passkeys, TOTP, LAN-only admin interface

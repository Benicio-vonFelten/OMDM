# Changelog

## 1.5.2 – 2026-12-25

### Fix: Mac packages that aren't apps now install over MDM
- Mac package installs were sent with `InstallAsManaged: true`, which macOS only honours for packages that install a
  real `.app`. A utility or config package (install scripts, a printer PPD, a settings change) was *Acknowledged* by
  the Mac but then silently never installed - `appstored` accepted the command and dropped it. Package installs now
  use a plain `InstallEnterpriseApplication`, so any `.pkg` actually runs its payload and scripts. (Packages installed
  this way are no longer tracked as a managed app; a managed-app toggle can return later if wanted.)

## 1.5.1 – 2026-12-25

### Printer queue on Macs (com.apple.mcxprinting)
- New **Printer, installed on Macs** profile type. The AirPrint type (1.5.0) makes a printer *available to add* on a
  Mac; this one installs the actual **queue**, so it shows up in Printers & Scanners with no "Add" step – the way
  AirPrint already works on iPhone/iPad. Enter the printer's IP/hostname, path (default `ipp/print`) and a name; leave
  the PPD empty to use the Generic PostScript driver (prints to most network printers without a vendor driver), and
  optionally set it as the default. macOS only; iPhones/iPads keep using the AirPrint type.

## 1.5.0 – 2026-12-25

### Per-App VPN (iPhone/iPad)
- New **Apps – Per-App VPN** page: pick a device, a VPN profile from the library and the apps that should use it;
  one button installs the profile if it is missing and connects the apps. No more hand-written custom command, with a
  2FA code, per app.
- The VPN is any library profile with a `com.apple.vpn.managed.applayer` payload; its `VPNUUID` is written into each
  chosen app's attributes.
- An app that is not managed yet is taken over by bundle ID (`InstallApplication` + `ChangeManagementState: Managed`),
  which works on unsupervised devices. The user accepts once per app; `ManagementFlags` is 0, so the app stays when the
  MDM is removed. An already-managed app only gets new `ApplicationAttributes`, with no prompt. Disconnect clears it.
- iOS reports a refusal only once, so after a request the device is asked for `ManagedApplicationList` a few times over
  about five minutes and every answer is kept (new `managed_apps` table). The page shows per app: waiting for the user,
  connected, declined, or failed with Apple's reason.
- Admin only; every change is in the audit log. Contributed by @zaczh (#5).

### Printer rollout (AirPrint)
- New **Printer (AirPrint)** type under New profile: enter the printer's IP or hostname, resource path (default
  `ipp/print`), an optional port and whether to require TLS. It builds a `com.apple.airprint` profile that works on
  iPhone, iPad and Mac, so Profiles – Deploy – all devices rolls one printer out to the whole fleet.

### Upgrading
- Docker setup: `docker compose pull && docker compose up -d`
- `install.sh` setup: `git pull && docker compose pull && docker compose up -d`
- The `managed_apps` table is created automatically on start.

## 1.4.1-beta.1 – 2026-12-09

Website only – the MDM app is unchanged from 1.4.0.

### Website
- Added a Google Search Console verification tag to the project site so it can be verified and indexed in Search Console
- Maintainer note: always publish the site with `omdm-web.sh` (it fills the `{{DEMO_URL}}` placeholder); don't copy `site/index.html` by hand

## 1.4.0 – 2026-12-06

### Enforced OS updates
- Enforce an **iOS / iPadOS (17+) or macOS (14+) version by a deadline**: as soon as possible, tonight, tomorrow
  morning or a date of your choice. The device downloads the update, reminds the user and installs it by itself
  at the deadline
- Only versions Apple currently offers for the exact device model are listed
- The device page shows the progress the device reports: downloading, ready to install, installing, installed - or
  failed with Apple's reason
- Built on declarative device management (DDM) - since OS 27 the only way Apple allows (the old `ScheduleOSUpdate`
  commands were removed). NanoMDM forwards the devices' DDM check-ins to the app, signed with the webhook key

### Profiles
- **Edit profiles**: the form opens with the saved values; saved passwords are never shown (leave them empty to keep
  them). The identifier stays the same, so devices replace the profile instead of getting a second one
- **Re-push**: remove and install a profile again - for every device that has it (offered right after an edit), or
  per profile on the device page next to **Remove**
- The Deploy page and its results show device **labels**

### Devices
- The inventory is read again automatically **15 seconds after a device confirms** a profile or app change
- **Remove several apps at once**: tick them (or select all) and remove them together
- Hints about supervision explain the free way: **Apple Configurator** (no Apple Business Manager needed)
- Fix: iPhones and iPads showed "Add to this Mac" and "Profiles on this Mac"

### Command line and API
- **`omdm` CLI 1.1** can do everything the device page offers except erase, unenroll and custom commands (those keep
  their 2FA confirmation in the web interface):
  `lostmode on|off`, `sound`, `locate`, `update` (show, enforce, `--cancel`), `profile list|deploy|repush|remove`,
  `uninstall` (several apps), `apps --device`, `wifi`, `install`, `store`, `autoupdate`, `approve`, `label`, `library`.
  `omdm show` includes supervision, Lost Mode with location and the enforced update
- **API**: the same actions on `POST /api/v1/devices/<udid>/actions/<action>`, plus `GET /api/v1/library`,
  `POST /api/v1/profiles/<id>/deploy|repush|remove` and `POST /api/v1/devices/<udid>/label`.
  Lost Mode and removing apps or profiles need `{"confirm": true}`

### Upgrading
- Docker setup: `docker compose pull && docker compose up -d` (the new NanoMDM image turns on DDM by itself)
- `install.sh` setup: `git pull && docker compose pull && docker compose up -d` - `docker-compose.yml` now sets
  `NANOMDM_DM` and `NANOMDM_DM_SEND_HMAC_KEY` for NanoMDM
- Database changes are applied on start, nothing to do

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

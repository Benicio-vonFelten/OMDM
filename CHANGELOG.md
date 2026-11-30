# Changelog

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

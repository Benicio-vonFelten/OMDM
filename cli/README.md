# omdm – command-line tool

One Python file, no extra packages (Python 3.8+, macOS and Linux).

## Install

```bash
curl -fsSL -o /usr/local/bin/omdm https://raw.githubusercontent.com/Benicio-vonFelten/omdm/main/cli/omdm
chmod +x /usr/local/bin/omdm
omdm login
```

`omdm login` asks for your server URL and an API token (Admins → API tokens) and saves both in
`~/.config/omdm/config`, readable only by you. Alternatively set `OMDM_URL` and `OMDM_TOKEN`.
Like the web admin, the API only answers from your admin networks (`MDM_ADMIN_NETS`).

## Use

Devices are found by label, name, serial number or UDID - a unique part is enough. Profiles, Wi-Fi networks,
packages and App Store apps by name or ID (`omdm library` lists them).

### Look

```bash
omdm devices                       # all devices
omdm devices --noncompliant        # only those failing a compliance rule
omdm devices --outdated --platform mac
omdm devices --offline --json      # JSON for scripts
omdm show "Lea's iPad"             # details, supervision, Lost Mode, enforced update, recent commands
omdm apps --search zoom            # who has which version
omdm apps --device "Lea's iPad"    # the apps on one device (bundle IDs for uninstall)
omdm library                       # profiles, Wi-Fi networks, packages and App Store apps you can send
```

### Act

```bash
omdm refresh "Anna's MacBook"
omdm approve "Anna's MacBook"      # a pending device
omdm label "iPhone Benno2" "Lager 3"   # label shown in OMDM ("" removes it)
omdm lock "Tom's MacBook" --message "Please call IT" --phone "+41 44 000 00 00"   # prints the unlock PIN
omdm restart ACC-PC01
omdm shutdown "Anna's MacBook"
omdm unlock ACC-PC01               # Windows
omdm cancel ACC-PC01 --command 46d7778a    # cancel a queued Windows command (ID from `omdm show`)
omdm hotspot "Lea's iPhone" off   # Personal Hotspot on|off (iPhone/iPad with SIM)
omdm roaming "Lea's iPhone" off   # data roaming on|off
omdm bluetooth "Anna's MacBook" off   # Bluetooth on|off (Mac; supervised iPhone/iPad)
```

### Lost Mode (supervised iPhone/iPad)

```bash
omdm lostmode "Lea's iPhone" on --message "Please return to IT" --phone "+41 44 000 00 00"
omdm sound "Lea's iPhone"          # play a sound
omdm locate "Lea's iPhone"         # ask for the location - then `omdm show` prints it with a map link
omdm lostmode "Lea's iPhone" off
```

### OS updates (iPhone/iPad with iOS 17+, Mac with macOS 14+)

```bash
omdm update "Lea's iPhone"                     # installed, enforced and available versions
omdm update "Lea's iPhone" latest              # enforce the newest version, as soon as possible
omdm update "Lea's iPhone" 27.1 --by tonight   # asap | tonight | tomorrow | "2026-12-24 22:00" (device's local time)
omdm update "Lea's iPhone" --cancel
```

The device downloads the update, reminds the user and installs it by itself at the deadline.

### Profiles, apps, Wi-Fi, packages

```bash
omdm profile list
omdm profile deploy Passcode "Lea's iPhone" "Tom's MacBook"   # or: --all
omdm profile repush Passcode                   # remove + install again on every device that has it (after an edit)
omdm profile repush Passcode "Lea's iPhone"    # ... or on one device
omdm profile remove Passcode                   # from every device - or name devices
omdm uninstall "Lea's iPhone" com.example.app com.example.other   # only apps installed by OMDM
omdm wifi "Lea's iPhone" Office                # a saved Wi-Fi network
omdm install "Tom's MacBook" "Zoom"            # a Mac package (Packages page)
omdm store "Lea's iPhone" "Zoom"               # an App Store app (supervised iPhone/iPad)
omdm autoupdate "Tom's MacBook"                # automatic updates profile (Mac)
```

Lock, restart, shut down, Lost Mode, OS updates and removing apps or profiles ask you to type the device name;
`--yes` skips that (for scripts). Actions need a token with **read + actions**. Erase, unenroll and custom commands
are deliberately only in the web interface, behind a typed confirmation and a fresh 2FA code. Every action is in the
audit log as `api:<token name>`.

## API

The CLI uses OMDM's REST API (`Authorization: Bearer <token>`, only from the admin networks):

| Request | |
|---|---|
| `GET /api/v1/devices`, `GET /api/v1/devices/<udid>` | devices; details with apps, profiles, recent commands, Lost Mode, OS update |
| `GET /api/v1/apps` | apps across all devices |
| `GET /api/v1/library` | profiles, Wi-Fi networks, packages, App Store apps |
| `POST /api/v1/devices/<udid>/actions/<action>` | `refresh` `approve` `lock` `restart` `shutdown` `roaming-on/off` `hotspot-on/off` `bluetooth-on/off` `lostmode` `lostmode-off` `lostmode-sound` `locate` `osupdate` `osupdate-cancel` `libprofile` `libprofile-repush` `profile-remove` `app-remove` `wifi` `install` `storeinstall` `autoupdate`; Windows: `unlock` `cancel` |
| `POST /api/v1/profiles/<id>/deploy\|repush\|remove` | `{"devices": [...]}` or `{"all": true}` (deploy) |
| `POST /api/v1/devices/<udid>/label` | `{"label": "..."}` |

Action bodies (JSON): `lock` / `lostmode` `{"confirm": true, "message", "phone"[, "footnote"]}`, `osupdate`
`{"version", "when": "asap|tonight|tomorrow|custom", "at": "YYYY-MM-DDTHH:MM"}`, `libprofile(-repush)` `{"profile": id}`,
`profile-remove` `{"identifier", "confirm": true}`, `app-remove` `{"apps": [bundle IDs], "confirm": true}`, `wifi`
`{"network": id}`, `install` `{"package": id}`, `storeinstall` `{"app": id}`.

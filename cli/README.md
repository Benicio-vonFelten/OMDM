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

```bash
omdm devices                       # all devices
omdm devices --noncompliant        # only those failing a compliance rule
omdm devices --outdated --platform mac
omdm devices --offline --json      # JSON for scripts
omdm show "Lea's iPad"             # details + recent commands (name, label, serial or UDID; a unique part is enough)
omdm apps --search zoom            # who has which version

omdm refresh "Anna's MacBook"
omdm lock "Tom's MacBook" --message "Please call IT" --phone "+41 44 000 00 00"   # prints the unlock PIN
omdm restart ACC-PC01
omdm unlock ACC-PC01               # Windows
omdm cancel ACC-PC01 --command 46d7778a    # cancel a queued Windows command (ID from `omdm show`)
omdm hotspot "Lea's iPhone" off   # Personal Hotspot on|off (iPhone/iPad with SIM)
omdm roaming "Lea's iPhone" off   # data roaming on|off
omdm bluetooth "Anna's MacBook" off   # Bluetooth on|off (Mac; supervised iPhone/iPad)
```

Lock, restart and shut down ask you to type the device name; `--yes` skips that (for scripts).
Actions need a token with **read + actions**. Erase and unenroll are deliberately only in the web interface,
behind a typed confirmation and a fresh 2FA code. Every action is in the audit log as `api:<token name>`.

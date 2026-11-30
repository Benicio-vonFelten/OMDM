# Installing OMDM

## 1. Server

- Ubuntu 22.04/24.04 or Debian 12, 2 GB RAM, 20 GB disk
- A public IP (IPv4; IPv6 optional), ports **80** and **443** reachable from the internet
- [Docker](https://docs.docker.com/engine/install/) with the compose plugin – that's all for the Docker setup (option A)
- Only for option B: `nginx`, `certbot`, `dnsutils` (for `dig`), `curl`, `openssl`

## 2. DNS

Create an **A record** (and AAAA if you have IPv6) for your MDM name, e.g. `mdm.example.org` → your server's public IP.

For Windows PCs also create a **CNAME** `enterpriseenrollment.example.org` → `mdm.example.org`
(the domain part must be the domain users type after the `@` when enrolling).

## 3. Apple MDM push certificate (free)

Apple devices are woken up through Apple's push service. For that you need a push certificate from Apple
(an Apple ID is enough; renew it every year **with the same Apple ID**, otherwise all devices must enroll again).

Without an Apple Developer "MDM vendor" account the request has to be signed by a vendor; the free community
service [mdmcert.download](https://mdmcert.download) does that:

1. Register at mdmcert.download and follow its instructions to create a key + certificate request and get it signed.
2. Upload the signed request at [identity.apple.com](https://identity.apple.com) (Apple Push Certificates Portal), download the certificate.
3. **Option A (Docker):** after the setup, upload the certificate and its private key under **Admins → Apple push certificate**.
   **Option B (install.sh):** put them on the server as `~/mdm-apns/push.pem` and `~/mdm-apns/push.key`, `chmod 600`.

OMDM checks that both belong together and reads the push topic from the certificate. The private key is handed to
NanoMDM and not stored in OMDM's database. Keep a copy somewhere safe – you need it for the yearly renewal.

## 4. Install

### Option A: Docker only (recommended)

```bash
mkdir omdm && cd omdm
curl -fsSLO https://raw.githubusercontent.com/Benicio-vonFelten/omdm/main/deploy/compose.yml
echo "MDM_HOST=mdm.example.org" > .env
docker compose up -d
docker compose logs app | grep "setup code"
```

Open `https://mdm.example.org/setup` **from your LAN**, enter the setup code, choose the first admin's name and
password and scan the 2FA QR code. The setup page disappears once the first admin exists (a new code is printed
on every start until then).

What runs: Caddy (HTTPS with Let's Encrypt, renewed automatically; needs ports 80 + 443), the OMDM app, SCEP and
NanoMDM. Secrets and the device CA are generated on the first start and kept in Docker volumes.
Caddy only gets certificates for `MDM_HOST` and – once Windows is enabled – `enterpriseenrollment.<domain>`.

Optional settings in `.env`:

| Variable | Default | Meaning |
|---|---|---|
| `MDM_HOST` | – (required) | Public name of the server |
| `MDM_ORG` | `OMDM` | Organisation name in the device CA (the name shown in the UI is set in the setup) |
| `MDM_COUNTRY` | `CH` | Country code in the device CA |
| `MDM_ADMIN_NETS` | private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) | Comma separated networks that may open `/admin` |
| `MDM_WINDOWS_DOMAIN` | domain of `MDM_HOST` | Domain for Windows enrollment (`enterpriseenrollment.<this>`) |
| `OMDM_VERSION` | `1` | Image version: `1` follows all 1.x releases, `1.1.0` pins one release |
| `TZ` | `UTC` | Time zone for times in the UI |

After changing `.env`: `docker compose up -d`.

### Option B: install.sh with your own nginx

For servers that already run nginx on port 443. Uses the same prebuilt images and sets up certbot and an nginx site.
`OMDM_VERSION=1.1.2` in `.env` pins a release; `OMDM_BUILD=1 ./install.sh` builds the images from the folder instead.

```bash
git clone https://github.com/Benicio-vonFelten/omdm.git && cd omdm
MDM_HOST=mdm.example.org ./install.sh
```

Optional settings (environment variables for the first run, stored in `.env` afterwards):

| Variable | Default | Meaning |
|---|---|---|
| `MDM_HOST` | – (required) | Public name of the server |
| `MDM_ORG` | `OMDM` | Your organisation's name, shown on devices |
| `MDM_COUNTRY` | `CH` | Country code in the device CA |
| `MDM_ADMIN_NETS` | your server's local networks | Comma separated networks that may open `/admin` |
| `MDM_TLS_MODE` | `direct` | `direct`: nginx listens on 443. `router`: an SNI router in front forwards 443 to `127.0.0.1:8443` with PROXY protocol |
| `MDM_WINDOWS_DOMAIN` | domain of `MDM_HOST` | Domain for Windows enrollment (`enterpriseenrollment.<this>`) |

The installer creates `.env` with random secrets, downloads and starts the containers, gets a Let's Encrypt
certificate, writes the nginx site, downloads the IP location database (DB-IP Lite) and asks for the first admin
(password + 2FA app). Running it again is safe and is also how you update.

### Admins on other networks

Only `/admin` is limited to `MDM_ADMIN_NETS`; devices enroll and check in from anywhere. If you manage OMDM from
another subnet (another VLAN, a VPN), add it to `MDM_ADMIN_NETS` in `.env` (comma separated, e.g.
`192.168.1.0/24,10.8.0.0/24`) and run `docker compose up -d` (option A) or `./install.sh` (option B) again.

## 5. First steps

1. Open `https://<MDM_HOST>/admin` **from your LAN**, sign in, add a passkey (top right).
   Option A: upload the Apple push certificate under **Admins** first.
2. **Enroll** → create a link → open it on the Mac / iPhone → install the profile → approve the device in the list.
3. Windows: **Admins → Windows clients** → enable, upload Microsoft's
   [DDF v2 zip](https://www.microsoft.com/download/details.aspx?id=108388) for the policy list.
   Then **Enroll → New Windows enrollment code**, and on the PC: *Settings → Accounts → Access work or school →
   Enroll only in device management* with `anything@<your domain>` and the code as password.

## Demo mode

`MDM_DEMO=1` turns an OMDM instance into a public, read-only showcase with made-up devices: the admin pages
open with one click from anywhere, every change is refused, and enrollment, check-in, SCEP, packages, setup and
the API don't exist. Run it as its own container with its own data - **never set it on a server with real
devices**. Example (`docker-compose.yml` of a demo):

```yaml
services:
  app:
    image: ghcr.io/benicio-vonfelten/omdm-app:1
    environment: {MDM_DEMO: "1", MDM_PUBLIC_HOST: demo.example.org, MDM_DATA: /data, TMPDIR: /data/tmp,
                  OMDM_SHARED_SECRETS: /data/shared/secrets.env}
    volumes: ["./data:/data"]
    ports: ["127.0.0.1:18120:8080"]
    read_only: true
```

Put it behind your reverse proxy with HTTPS for `demo.example.org`. To show the Windows policy editor, copy a
`winpolicies.json` (Admins → Windows clients on a normal instance) into the demo's data folder.

## Backups

If the data is lost, all devices have to enroll again – so back it up, and keep your push certificate + key safe.

**Option A (Docker):** everything is in the four volumes (database, secrets, device CA, NanoMDM state):

```bash
docker compose stop
docker run --rm -v omdm_app_data:/b/app_data -v omdm_shared:/b/shared -v omdm_scep_depot:/b/scep_depot \
  -v omdm_nanomdm_data:/b/nanomdm_data -v "$PWD":/out alpine tar czf /out/omdm-backup-$(date +%F).tgz -C /b .
docker compose start
```

Restore on a new server: copy `compose.yml`, `.env` and the backup, then

```bash
docker compose create
docker run --rm -v omdm_app_data:/b/app_data -v omdm_shared:/b/shared -v omdm_scep_depot:/b/scep_depot \
  -v omdm_nanomdm_data:/b/nanomdm_data -v "$PWD":/in alpine tar xzpf /in/omdm-backup-DATE.tgz -C /b
docker compose up -d
```

**Option B (install.sh):** everything is in the project folder: **`.env`** (secrets – without `MDM_SECRET_KEY`
stored passwords can't be decrypted) and **`data/`**. Back both up together, e.g.

```bash
sudo tar czf omdm-backup-$(date +%F).tgz .env data/
```

Also keep `~/mdm-apns/` safe.

## Updating

OMDM shows "Update available" at the bottom of the admin pages when a new release is out
([release notes](CHANGELOG.md)). Back up first, then:

```bash
docker compose pull && docker compose up -d      # option A
git pull && ./install.sh                         # option B
```

Database changes are applied automatically on start. With option A the default image tag `1` gets every 1.x
release but never a new major version; for those, read the release notes and update `compose.yml`.

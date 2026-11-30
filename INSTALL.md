# Installing OMDM

## 1. Server

- Ubuntu 22.04/24.04 or Debian 12, 2 GB RAM, 20 GB disk
- A public IP (IPv4; IPv6 optional), ports **80** and **443** reachable from the internet
- Packages: `docker` with the compose plugin, `nginx`, `certbot`, `dnsutils` (for `dig`), `curl`, `openssl`

```bash
sudo apt install nginx certbot dnsutils curl
# Docker: https://docs.docker.com/engine/install/
```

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
3. Put the files on the server as `~/mdm-apns/push.pem` (certificate) and `~/mdm-apns/push.key` (private key), `chmod 600`.

The installer checks that both belong together and reads the push topic from the certificate.

## 4. Install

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

The installer creates `.env` with random secrets, builds and starts the containers, gets a Let's Encrypt
certificate, writes the nginx site, downloads the IP location database (DB-IP Lite) and asks for the first admin
(password + 2FA app). Running it again is safe and is also how you update.

### Admins on other networks

Only `/admin` is limited to `MDM_ADMIN_NETS`; devices enroll and check in from anywhere. If you manage OMDM from
another subnet (another VLAN, a VPN), add it to `MDM_ADMIN_NETS` in `.env` (comma separated, e.g.
`192.168.1.0/24,10.8.0.0/24`) and run `./install.sh` again.

## 5. First steps

1. Open `https://<MDM_HOST>/admin` **from your LAN**, sign in, add a passkey (top right).
2. **Enroll** → create a link → open it on the Mac / iPhone → install the profile → approve the device in the list.
3. Windows: **Admins → Windows clients** → enable, upload Microsoft's
   [DDF v2 zip](https://www.microsoft.com/download/details.aspx?id=108388) for the policy list.
   Then **Enroll → New Windows enrollment code**, and on the PC: *Settings → Accounts → Access work or school →
   Enroll only in device management* with `anything@<your domain>` and the code as password.

## Backups

Everything that matters is in the project folder: **`.env`** (secrets – without `MDM_SECRET_KEY` stored passwords
can't be decrypted) and **`data/`** (database, device CA, NanoMDM state). Back both up together, e.g.

```bash
sudo tar czf omdm-backup-$(date +%F).tgz .env data/
```

If they are lost, all devices have to enroll again. Also keep `~/mdm-apns/` safe.

## Updating

```bash
git pull && ./install.sh
```

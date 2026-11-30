#!/usr/bin/env bash
# OMDM - install / update. Run from the project folder as a normal user (uses sudo where needed):
#   MDM_HOST=mdm.example.org ./install.sh
# Needs: ~/mdm-apns/push.pem + push.key (Apple MDM push certificate), DNS for MDM_HOST -> this server,
# docker, nginx, certbot. Safe to run again (keeps secrets, data, CA and admins). See INSTALL.md.
set -eu
cd "$(dirname "$0")"
export COMPOSE_FILE=docker-compose.yml   # never the Docker-only file (deploy/compose.yml), even if copied here
if [ -z "${MDM_HOST:-}" ] && [ -s .env ]; then MDM_HOST=$(grep -E '^MDM_PUBLIC_HOST=' .env | cut -d= -f2-); fi
HOST=${MDM_HOST:-}
APNS=${APNS_DIR:-$HOME/mdm-apns}
say() { printf '\n== %s\n' "$*"; }
die() { printf '\n!! %s\n' "$*"; exit 1; }

say "checks"
[ -n "$HOST" ] || die "set the server name first, e.g.:  MDM_HOST=mdm.example.org ./install.sh"
command -v docker >/dev/null || die "docker missing"
command -v nginx >/dev/null || die "nginx missing (sudo apt install nginx)"
command -v certbot >/dev/null || die "certbot missing (sudo apt install certbot)"
[ -s "$APNS/push.pem" ] && [ -s "$APNS/push.key" ] || die "push.pem / push.key not found in $APNS"
[ "$(openssl x509 -in "$APNS/push.pem" -noout -pubkey)" = "$(openssl pkey -in "$APNS/push.key" -pubout)" ] || die "push.pem and push.key do not belong together"
TOPIC=$(openssl x509 -in "$APNS/push.pem" -noout -subject | grep -o 'com\.apple\.mgmt\.External\.[0-9a-fA-F-]*' | head -1)
[[ "$TOPIC" == com.apple.mgmt.External.* ]] || die "could not read the push topic from push.pem (got '$TOPIC')"
echo "push topic: $TOPIC (valid until $(openssl x509 -in "$APNS/push.pem" -noout -enddate | cut -d= -f2))"
# TLS mode: "direct" = nginx listens on 443 itself (default); "router" = an SNI router in front passes 443 to
# 127.0.0.1:8443 with PROXY protocol (setups that share port 443 between several machines, see INSTALL.md)
if [ -z "${MDM_TLS_MODE:-}" ]; then
  if command -v dm-nginx-sync >/dev/null || [ -x /usr/local/sbin/dm-nginx-sync ]; then MDM_TLS_MODE=router; else MDM_TLS_MODE=direct; fi
fi
echo "TLS mode: $MDM_TLS_MODE"
PUB4=$(dig +short A "$HOST" @1.1.1.1 | tail -1); PUB6=$(dig +short AAAA "$HOST" @1.1.1.1 | tail -1)
[ -n "$PUB4" ] || die "$HOST has no DNS A record yet - point it to this server's public IP and run again"
echo "DNS: $HOST -> $PUB4 ${PUB6:-(no IPv6)}"

say "settings (.env)"
umask 077
touch .env
getv() { grep -E "^$1=" .env | head -1 | cut -d= -f2- || true; }
setv() { if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
rnd() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48; }
[ -n "$(getv NANOMDM_API_KEY)" ] || setv NANOMDM_API_KEY "$(rnd)"
[ -n "$(getv WEBHOOK_HMAC_KEY)" ] || setv WEBHOOK_HMAC_KEY "$(rnd)"
[ -n "$(getv SCEP_VERIFY_TOKEN)" ] || setv SCEP_VERIFY_TOKEN "$(rnd)"
[ -n "$(getv MDM_SECRET_KEY)" ] || setv MDM_SECRET_KEY "$(rnd)"      # encrypts saved Wi-Fi passwords - keep it!
setv MDM_PUBLIC_HOST "$HOST"
setv MDM_APNS_TOPIC "$TOPIC"
setv MDM_APNS_NOT_AFTER "$(date -u -d "$(openssl x509 -in "$APNS/push.pem" -noout -enddate | cut -d= -f2)" +%Y-%m-%dT%H:%M:%SZ)"
[ -n "$(getv MDM_ORG_NAME)" ] && [ -z "${MDM_ORG:-}" ] || setv MDM_ORG_NAME "${MDM_ORG:-OMDM}"
setv MDM_TZ "$(timedatectl show -p Timezone --value 2>/dev/null || echo Europe/Zurich)"
# admin = the LAN this server is in (IPv4 + its IPv6 /64)
IF=$(ip -4 route get 1.1.1.1 | grep -o 'dev [^ ]*' | cut -d' ' -f2)
NETS=$(python3 - "$IF" <<'PY'
import ipaddress, subprocess, sys, json
out = json.loads(subprocess.check_output(["ip", "-j", "addr", "show", "dev", sys.argv[1]]))
nets = []
for a in out[0]["addr_info"]:
    if a.get("scope") != "global": continue
    n = ipaddress.ip_interface(f'{a["local"]}/{a["prefixlen"]}').network
    if str(n) not in nets: nets.append(str(n))
print(",".join(nets))
PY
)
[ -n "$(getv MDM_ADMIN_NETS)" ] || setv MDM_ADMIN_NETS "$NETS"
echo "admin allowed from: $(getv MDM_ADMIN_NETS)"
# free ports + a free Docker subnet (Docker's address pools are full on this server)
free_port() { local p=$1; while ss -ltn "sport = :$p" | grep -q LISTEN; do p=$((p+1)); done; echo $p; }
if [ -z "$(getv APP_PORT)" ]; then
  a=$(free_port 18100); setv APP_PORT $a
  n=$(free_port $((a+1))); setv NANOMDM_PORT $n
  s=$(free_port $((n+1))); setv SCEP_PORT $s
fi
if [ -z "$(getv MDM_SUBNET)" ]; then
  used=$( { docker network inspect $(docker network ls -q) -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null; ip route; } | grep -o '10\.201\.[0-9]*\.' | sort -u)
  for i in $(seq 4 250); do echo "$used" | grep -qx "10\.201\.$i\." || { setv MDM_SUBNET "10.201.$i.0/24"; break; }; done
fi
umask 022
echo "ports: app $(getv APP_PORT), nanomdm $(getv NANOMDM_PORT), scep $(getv SCEP_PORT); subnet $(getv MDM_SUBNET)"

say "data folders"
sudo mkdir -p data/app/tmp data/app/packages data/nanomdm data/scep
sudo chown -R 10001:10001 data/app
sudo chown -R 10002:10002 data/scep
sudo chown -R 0:0 data/nanomdm
sudo chmod 700 data/app data/scep data/nanomdm

say "location database (DB-IP City Lite, CC BY 4.0, refreshed monthly)"
sudo tee /usr/local/sbin/mdm-geoip-update >/dev/null <<GEO
#!/bin/sh
# Downloads DB-IP "IP to City Lite" (via the ip-location-db npm package) for the MDM's location estimate.
set -e
D=$PWD/data/app/geo
T=\$(mktemp -d)
trap 'rm -rf "\$T"' EXIT
URL=\$(curl -fsS https://registry.npmjs.org/@ip-location-db/dbip-city-mmdb/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["dist"]["tarball"])')
curl -fsSL "\$URL" | tar xzf - -C "\$T" package/dbip-city-ipv4.mmdb package/dbip-city-ipv6.mmdb
mkdir -p "\$D"
for v in 4 6; do mv "\$T/package/dbip-city-ipv\$v.mmdb" "\$D/dbip-city-ipv\$v.mmdb"; touch "\$D/dbip-city-ipv\$v.mmdb"; done   # new mtime = app reloads it
chown -R 10001:10001 "\$D"
GEO
sudo chmod 755 /usr/local/sbin/mdm-geoip-update
printf '#!/bin/sh\n/usr/local/sbin/mdm-geoip-update\n' | sudo tee /etc/cron.monthly/omdm-geoip >/dev/null
sudo chmod 755 /etc/cron.monthly/omdm-geoip
if ! sudo test -s data/app/geo/dbip-city-ipv4.mmdb; then
  echo "downloading (~130 MB) ..."
  sudo /usr/local/sbin/mdm-geoip-update || echo "  (location database download failed - locations stay empty, rest works)"
fi

say "images"
if [ "${OMDM_BUILD:-0}" = 1 ]; then
  docker compose build --pull                     # from the code in this folder (development)
else
  # prebuilt images from ghcr.io (OMDM_VERSION in .env pins one); if that fails, build from this folder
  docker compose pull || { echo "  download failed - building the images here instead"; docker compose build --pull; }
fi

if ! sudo test -s data/scep/ca.pem; then
  say "create the device CA (SCEP)"
  docker compose run --rm --no-deps --entrypoint scepserver scep ca -init -depot /depot \
    -organization "$(getv MDM_ORG_NAME)" -common_name "$(getv MDM_ORG_NAME) MDM device CA" -country "${MDM_COUNTRY:-CH}" -years 20
fi
sudo chmod 644 data/scep/ca.pem    # public CA certificate, NanoMDM checks device certificates against it

say "start"
docker compose up -d --force-recreate app
docker compose up -d
for i in $(seq 1 30); do curl -sf "http://127.0.0.1:$(getv APP_PORT)/healthz" >/dev/null && break; sleep 1; done
curl -sf "http://127.0.0.1:$(getv APP_PORT)/healthz" >/dev/null || { docker compose logs --tail 30; die "app does not start"; }

say "upload the push certificate to NanoMDM"
res=$(cat "$APNS/push.pem" "$APNS/push.key" | curl -sS -T - -u "nanomdm:$(getv NANOMDM_API_KEY)" "http://127.0.0.1:$(getv NANOMDM_PORT)/v1/pushcert")
echo "$res" | grep -q "$TOPIC" || die "NanoMDM did not accept the push certificate: $res"
echo "ok: $TOPIC"

say "TLS certificate for $HOST"
SITE=/etc/nginx/sites-available/$HOST
sudo mkdir -p /var/www/letsencrypt
if ! sudo test -s /etc/letsencrypt/live/$HOST/fullchain.pem; then
  # port 80 only first, so Let's Encrypt can check the name
  printf 'server {\n  listen 80;\n  listen [::]:80;\n  server_name %s;\n  location /.well-known/acme-challenge/ { root /var/www/letsencrypt; }\n  location / { return 404; }\n}\n' "$HOST" | sudo tee "$SITE" >/dev/null
  sudo ln -sf "$SITE" /etc/nginx/sites-enabled/$HOST
  sudo nginx -t && sudo systemctl reload nginx
  sudo certbot certonly --webroot -w /var/www/letsencrypt -d "$HOST" --non-interactive --agree-tos \
    --deploy-hook "systemctl reload nginx" || die "certbot failed - is port 80 forwarded to this server and DNS correct?"
fi

say "nginx site"
ALLOW=$(echo "$(getv MDM_ADMIN_NETS)" | tr ',' '\n' | sed 's/^/        allow /; s/$/;/')
MAXUP=$(( ${MDM_MAX_PKG_MB:-4096} + 10 ))m
sed -e "s|__HOST__|$HOST|g" -e "s|__APP_PORT__|$(getv APP_PORT)|g" -e "s|__NANOMDM_PORT__|$(getv NANOMDM_PORT)|g" \
    -e "s|__SCEP_PORT__|$(getv SCEP_PORT)|g" -e "s|__MAX_UPLOAD__|$MAXUP|g" nginx-mdm.conf.tpl \
  | awk -v allow="$ALLOW" '{ if ($0 == "__ALLOW__") print allow; else print }' | sudo tee "$SITE" >/dev/null
[ "$MDM_TLS_MODE" = router ] || sudo sed -i 's|^\(\s*\)listen 127.0.0.1:8443 ssl proxy_protocol;.*|\1listen 443 ssl;\n\1listen [::]:443 ssl;|' "$SITE"
sudo ln -sf "$SITE" /etc/nginx/sites-enabled/$HOST
sudo nginx -t || die "nginx config error"
route_check() {   # router mode only: let the SNI router pick up the new name
  [ "$MDM_TLS_MODE" = router ] || { sudo systemctl reload nginx; return 0; }
  sudo dm-nginx-sync >/tmp/dm-nginx-sync.log 2>&1 || { cat /tmp/dm-nginx-sync.log; die "dm-nginx-sync failed"; }
  grep -q "^$1 " /etc/nginx/dm-sni/local-names.map || die "$1 is not routed to this server by the SNI router"
}
route_check "$HOST"

# ---- Windows (optional): only if enterpriseenrollment.<domain> points here ----
WDOM=${MDM_WINDOWS_DOMAIN:-${HOST#*.}}
WINHOST="enterpriseenrollment.$WDOM"
if getent hosts "$WINHOST" >/dev/null 2>&1; then
  say "Windows host $WINHOST"
  WSITE=/etc/nginx/sites-available/$WINHOST
  if ! sudo test -s /etc/letsencrypt/live/$WINHOST/fullchain.pem; then
    printf 'server {\n  listen 80;\n  listen [::]:80;\n  server_name %s;\n  location /.well-known/acme-challenge/ { root /var/www/letsencrypt; }\n  location / { return 404; }\n}\n' "$WINHOST" | sudo tee "$WSITE" >/dev/null
    sudo ln -sf "$WSITE" /etc/nginx/sites-enabled/$WINHOST
    sudo nginx -t && sudo systemctl reload nginx
    sudo certbot certonly --webroot -w /var/www/letsencrypt -d "$WINHOST" --non-interactive --agree-tos \
      --deploy-hook "systemctl reload nginx" || die "certbot failed for $WINHOST - is the CNAME there yet?"
  fi
  sed -e "s|__WINHOST__|$WINHOST|g" -e "s|__APP_PORT__|$(getv APP_PORT)|g" nginx-win.conf.tpl | sudo tee "$WSITE" >/dev/null
  [ "$MDM_TLS_MODE" = router ] || sudo sed -i 's|^\(\s*\)listen 127.0.0.1:8443 ssl proxy_protocol;.*|\1listen 443 ssl;\n\1listen [::]:443 ssl;|' "$WSITE"
  sudo ln -sf "$WSITE" /etc/nginx/sites-enabled/$WINHOST
  sudo nginx -t || die "nginx config error (Windows host)"
  route_check "$WINHOST"
  echo "ok: Windows PCs enroll with any address @$WDOM (switch Windows on under Admins)"
else
  echo "Windows: $WINHOST has no DNS record - skipped (only needed for Windows PCs)"
fi

say "self-test"
LANIP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}')
t() { curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$HOST:443:$LANIP" "https://$HOST$1" || echo 000; }
chk() { local got; got=$(t "$1"); if [ "$got" = "$2" ]; then echo "  OK    $1 -> $got"; else echo "  WRONG $1 -> $got (expected $2)"; FAIL=1; fi; }
FAIL=0
chk "/scep?operation=GetCACaps" 200
chk "/admin/login" 200
chk "/internal/webhook" 404
chk "/enroll/not-a-token" 404
chk "/something-else" 404
[ "$FAIL" = 0 ] || die "self-test failed"
if docker compose exec -T app python -c "from mdmapp import osfeed; osfeed.refresh()" 2>/dev/null; then
  echo "  OK    Apple macOS version feed (gdmf.apple.com) reachable"
else
  echo "  info  Apple macOS version feed not reachable right now - retried every 6 h (macOS stays uncoloured until then)"
fi

if ! docker compose exec -T app python -m mdmapp.cli list-admins | grep -q .; then
  say "first admin account"
  read -rp "Admin username: " U </dev/tty
  docker compose exec app python -m mdmapp.cli add-admin "$U"
fi

cat <<EOF

ALL OK - open https://$HOST/admin from your LAN.
Next: Enroll > create a link, open it on the Mac, install the profile, then approve the Mac.
Push certificate: renew before $(openssl x509 -in "$APNS/push.pem" -noout -enddate | cut -d= -f2) at identity.apple.com
with the SAME Apple Account, then copy the new push.pem to $APNS and run ./install.sh again.
EOF

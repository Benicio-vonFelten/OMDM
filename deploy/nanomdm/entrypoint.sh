#!/bin/sh
set -eu
S=${OMDM_SHARED_SECRETS:-/shared/secrets.env}
while [ ! -s "$S" ] || [ ! -s /depot/ca.pem ]; do echo "waiting for $S and the SCEP CA"; sleep 2; done
get() { grep "^$1=" "$S" | cut -d= -f2-; }
NANOMDM_API=$(get NANOMDM_API_KEY)
NANOMDM_WEBHOOK_HMAC_KEY=$(get WEBHOOK_HMAC_KEY)
export NANOMDM_API NANOMDM_WEBHOOK_HMAC_KEY
exec nanomdm -storage filekv -storage-dsn /app/dbkv -ca /depot/ca.pem \
  -webhook-url "${NANOMDM_WEBHOOK_URL:-http://app:8080/internal/webhook}" "$@"

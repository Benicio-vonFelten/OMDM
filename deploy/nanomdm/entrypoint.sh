#!/bin/sh
set -eu
S=${OMDM_SHARED_SECRETS:-/shared/secrets.env}
while [ ! -s "$S" ] || [ ! -s /depot/ca.pem ]; do echo "waiting for $S and the SCEP CA"; sleep 2; done
get() { grep "^$1=" "$S" | cut -d= -f2-; }
NANOMDM_API=$(get NANOMDM_API_KEY)
NANOMDM_WEBHOOK_HMAC_KEY=$(get WEBHOOK_HMAC_KEY)
# declarative management (enforced OS updates): device DDM check-ins go to the app, signed with the webhook key
NANOMDM_DM=${NANOMDM_DM:-http://app:8080/internal/ddm/}
NANOMDM_DM_SEND_HMAC_KEY=$NANOMDM_WEBHOOK_HMAC_KEY
export NANOMDM_API NANOMDM_WEBHOOK_HMAC_KEY NANOMDM_DM NANOMDM_DM_SEND_HMAC_KEY
exec nanomdm -storage filekv -storage-dsn /app/dbkv -ca /depot/ca.pem \
  -webhook-url "${NANOMDM_WEBHOOK_URL:-http://app:8080/internal/webhook}" "$@"

#!/bin/sh
# With arguments (install.sh setups): run scepserver with them, exactly as before.
# Without arguments (compose.yml): wait for the shared secrets, create the device CA once, then serve.
set -eu
if [ "$#" -gt 0 ]; then exec scepserver "$@"; fi
S=${OMDM_SHARED_SECRETS:-/shared/secrets.env}
while [ ! -s "$S" ]; do echo "waiting for $S (the app creates it on first start)"; sleep 2; done
SCEP_VERIFY_TOKEN=$(grep '^SCEP_VERIFY_TOKEN=' "$S" | cut -d= -f2-)
export SCEP_VERIFY_TOKEN
if [ ! -s /depot/ca.pem ]; then
  scepserver ca -init -depot /depot -organization "${MDM_ORG_NAME:-OMDM}" \
    -common_name "${MDM_ORG_NAME:-OMDM} MDM device CA" -country "${MDM_COUNTRY:-CH}" -years 20
fi
exec scepserver -depot /depot -port 8080 -crtvalid 3650 -csrverifierexec /usr/bin/scep-verify

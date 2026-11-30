#!/bin/sh
# Called by scepserver with the CSR (DER) on stdin. Exit 0 = issue the certificate.
# Our app checks that the challenge in the CSR is a valid one-time enrollment challenge.
# The CSR is sent base64-encoded: BusyBox wget posts data as text and would cut binary data
# at the first zero byte. (Buffered in a private temp file because wget cannot post from a pipe.)
umask 077
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT
base64 | tr -d '\n' > "$tmp"
wget -q -O /dev/null -T 10 \
  --header "Authorization: Bearer ${SCEP_VERIFY_TOKEN}" \
  --header "Content-Type: text/plain" \
  --post-file="$tmp" "${SCEP_VERIFY_URL:-http://app:8080/internal/scep-verify}"

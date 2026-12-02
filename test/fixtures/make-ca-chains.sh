#!/bin/sh
# Regenerates the ca-* chains from test-ca and the existing keys, so their
# pins stay the same. Leaves are valid 825 days: Apple's trust evaluation
# (dart:io on macOS and iOS) rejects longer-lived server certificates.
set -e
cd "$(dirname "$0")"
EXT=$(mktemp)
printf '%s\n' 'basicConstraints=CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:localhost,DNS:pinned.localhost,DNS:*.pinned.localhost,IP:127.0.0.1' > "$EXT"
for pair in ca-localhost:localhost-rsa ca-other:other-ec ca-backup:backup-rsa; do
  name=${pair%%:*}; key=${pair#*:}
  openssl req -new -key "$key.key" -subj "/CN=localhost" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA test-ca.pem -CAkey test-ca.key \
    -set_serial "0x$(openssl rand -hex 8)" -days 825 -extfile "$EXT" -out "$name.leaf"
  cat "$name.leaf" test-ca.pem > "$name.pem"
  rm "$name.csr" "$name.leaf"
done
rm "$EXT"

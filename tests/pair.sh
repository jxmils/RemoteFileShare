#!/bin/sh
# Generate two disposable identities for the protocol tests only.
set -eu
umask 077
export MSYS_NO_PATHCONV=1
out=${1:?Usage: sh pair.sh NEW_DIRECTORY}
mkdir "$out"
cd "$out"
mkdir mac windows
for side in mac windows; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$side/key.pem" -out "$side/cert.pem" -subj "/CN=rfs-$side" \
    -days 730 -sha256 -addext basicConstraints=critical,CA:FALSE \
    -addext keyUsage=critical,digitalSignature
done
cp mac/cert.pem windows/peer.pem
cp windows/cert.pem mac/peer.pem

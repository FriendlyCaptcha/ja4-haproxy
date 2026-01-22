#!/usr/bin/env bash
set -euo pipefail

DIR="tests/integration/fixtures/certs"
CRT="$DIR/localhost.crt"
KEY="$DIR/localhost.key"
PEM="$DIR/localhost.pem"

if [ -f "$PEM" ]; then
    exit 0
fi

if [ ! -d "$DIR" ]; then
    mkdir -p "$DIR"
fi

# Create key and crt
openssl req -batch -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY" -out "$CRT" -days 3650 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" 2>/dev/null

# Combine into pem
cat "$CRT" "$KEY" > "$PEM"

# Cleanup
rm -f "$CRT" "$KEY"

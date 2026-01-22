#!/usr/bin/env bash
set -euo pipefail

mkdir -p iana
curl -fsSL -o iana/tls-extensions.csv \
    "https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values-1.csv"
curl -fsSL -o iana/tls-signaturescheme.csv \
    "https://www.iana.org/assignments/tls-parameters/tls-signaturescheme.csv"
curl -fsSL -o iana/tls-cipher-suites.csv \
    "https://www.iana.org/assignments/tls-parameters/tls-parameters-4.csv"

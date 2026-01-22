#!/usr/bin/env bash
set -euo pipefail

# Redirect stdout to stderr so that stdout only contains the output from
# headless chrome (ie, fetch.js) and isn't polluted with output from npm.
npm install >&2

exec node fetch.js "$@"

#!/usr/bin/env bash
{

set -euo pipefail
cd "$(dirname "$0")"

declare -r PEM="fixtures/certs/localhost.pem"
declare -r JA4_PATTERN='^[a-z0-9]{10}_[a-f0-9]{12}_[a-f0-9]{12}$'
declare -r HEX_PATTERN='^[0-9A-Fa-f]*$'
declare -r ALL_CIPHERS='ALL:COMPLEMENTOFALL:@SECLEVEL=0'
declare -ra TLS13_CIPHERS=(
    TLS_AES_256_GCM_SHA384
    TLS_AES_128_GCM_SHA256
    TLS_CHACHA20_POLY1305_SHA256
    TLS_AES_128_CCM_SHA256
    TLS_AES_128_CCM_8_SHA256
)
declare -r RED=$'\033[31m'
declare -r GREEN=$'\033[32m'
declare -r RESET=$'\033[0m'

if ! command -v docker &>/dev/null; then
    echo "docker not found in PATH" >&2
    exit 1
fi

trap "docker compose down --remove-orphans 2>/dev/null" EXIT

# ------- #
# Helpers #
# ------- #

function stderr() {
    echo "$@" >&2
}

function stderr_error() {
    stderr "${RED}------------------------------------------------------------${RESET}"
    stderr "${RED}ERROR: $*${RESET}"
    stderr "${RED}------------------------------------------------------------${RESET}"
}

# Makes a HTTP request and prints either "error" or the HTTP response body.
function req() {
    local pattern="$1" service="$2" body
    shift 2

    body="$(docker compose run --rm "$service" "$@" 2>/dev/null)" || {
        stderr_error "${FUNCNAME[1]} HTTP request failed"
        echo "error"
        return 0
    }

    if ! [[ "$body" =~ $pattern ]]; then
        stderr_error "${FUNCNAME[1]} invalid format: '$body'"
        echo "error"
        return 0
    fi

    echo "$body"
}

function get_ja4()                 { req "$JA4_PATTERN" "$@"; }
function get_unfiltered()          { req "$HEX_PATTERN" "$@"; }
function get_body()                { req '.+' "$@"; }

function curl_default()            { get_ja4 curl -sfkm3 "https://${hostname_base}:8443/" "$@"; }
function curl_http3()              { get_ja4 curl-http3 -sfkm3 --http3 "https://${hostname_base}:8443/"; }
function curl_no_sni()             { get_ja4 curl -sfkm3 https://127.0.0.1:8443/ --connect-to "127.0.0.1:8443:${hostname_base}:8443"; }
function curl_deny_on_error()      { get_ja4 curl -sfkm3 https://haproxy-deny-on-error:8443/; }
function custom_alpn()             { get_ja4 utls-client --alpn "$3" "$2:8443"; }
function custom_clienthello()      { get_ja4 utls-client "${hostname_base}:8443"; }
function chromium()                { get_ja4 playwright "https://${hostname_base}:8443/"; }
function chromium_raw_ciphers()    { get_unfiltered playwright "https://${hostname_base}:8443/unfiltered-ciphers"; }
function chromium_raw_extensions() { get_unfiltered playwright "https://${hostname_base}:8443/unfiltered-extensions"; }
function curl_supported_versions() { get_unfiltered curl -sfkm3 "https://${hostname_base}:8443/supported-versions" "$@"; }
function utls_get()                { get_body utls-client --path "$1" "$hostname_raw:8443"; }

function curl_max_ciphers() {
    get_ja4 curl -sfkm3 "https://${hostname_base}:8443/" --tlsv1 --ciphers $ALL_CIPHERS \
        --tlsuser t --tlspassword t --tls13-ciphers "$(join ':' "${TLS13_CIPHERS[@]}")"
}

function extract_ja4_protocol()    { [ "$1" = "error" ] && echo "error" || echo "${1:0:1}"; }   # t
function extract_ja4_version()     { [ "$1" = "error" ] && echo "error" || echo "${1:1:2}"; }   # 13
function extract_ja4_sni()         { [ "$1" = "error" ] && echo "error" || echo "${1:3:1}"; }   # d
function extract_ja4_ciphers()     { [ "$1" = "error" ] && echo "error" || echo "${1:4:2}"; }   # 15
function extract_ja4_extensions()  { [ "$1" = "error" ] && echo "error" || echo "${1:6:2}"; }   # 16
function extract_ja4_alpn()        { [ "$1" = "error" ] && echo "error" || echo "${1:8:2}"; }   # h2
function extract_ja4_b()           { [ "$1" = "error" ] && echo "error" || echo "${1:11:12}"; } # 1d37bd780c83
function extract_ja4_c()           { [ "$1" = "error" ] && echo "error" || echo "${1:24:12}"; } # 5e31afb43711

# Join elements of an array with the specified delimiter.
function join()       { local IFS="$1"; shift; echo "$*"; }

# Check for GREASE ciphers.
function has_grease() { grep -qiEm1 '[0-9a-f]a[0-9a-f]a' <<< "$1" && echo yes || echo no; }

function assert() {
    local name="$1" actual="$2" expected="$3"
    if [ "$actual" = "error" ]; then
        stderr "  ${RED}✗${RESET} $name"
        stderr "      request failed, no data returned"
        fail="$((fail+1))"
        return
    fi
    if [ "$actual" = "$expected" ]; then
        stderr "  ${GREEN}✓${RESET} $name"
        pass="$((pass+1))"
    else
        stderr "  ${RED}✗${RESET} $name"
        stderr "      expected '$expected', got '$actual'"
        fail="$((fail+1))"
    fi
}

function wait_for_service() {
    local service="$1" url="$2"
    for _ in {1..20}; do
        docker compose run --rm curl -sfkm1 "$url" &>/dev/null && return 0
        sleep 0.5
    done
    stderr_error "$service failed to start"
    exit 1
}


# --------- #
# Run tests #
# --------- #

function run_tests() {
    local mode="$1"
    local hostname_base="$2"
    local hostname_alpn="$3"

    stderr
    stderr "[HAProxy $mode mode]"

    # ---------- #
    # Curl tests #
    # ---------- #

    ja4="$(curl_default)"
    assert "curl: protocol is TCP"               "$(extract_ja4_protocol "$ja4")" "t"

    # QUIC is only supported in HTTP mode (requires HTTP multiplexing).
    # curl-http3 image is amd64-only.
    if [ "$mode" = "http" ] && [ "${SKIP_HTTP3:-0}" != "1" ]; then
        ja4="$(curl_http3)"
        assert "curl: protocol is QUIC"          "$(extract_ja4_protocol "$ja4")" "q"
    fi

    raw_versions="$(curl_supported_versions --tlsv1.3)"
    assert "curl: TLS 1.3 supported_versions"    "$(echo "$raw_versions" | grep -Fxq '0304' && echo y || echo n)" "y"

    ja4="$(curl_default --tlsv1.3)"
    assert "curl: TLS 1.3"                       "$(extract_ja4_version "$ja4")" "13"

    ja4="$(curl_default --tls-max 1.2)"
    assert "curl: TLS 1.2"                       "$(extract_ja4_version "$ja4")" "12"

    ja4="$(curl_default --tls-max 1.1)"
    assert "curl: TLS 1.1"                       "$(extract_ja4_version "$ja4")" "11"

    raw_versions="$(curl_supported_versions --tls-max 1.0)"
    assert "curl: TLS 1.0 supported_versions"    "$raw_versions" ""

    ja4="$(curl_default --tls-max 1.0)"
    assert "curl: TLS 1.0"                       "$(extract_ja4_version "$ja4")" "10"

    ja4="$(curl_default)"
    assert "curl: SNI with domain"               "$(extract_ja4_sni "$ja4")" "d"

    ja4="$(curl_no_sni)"
    assert "curl: SNI with IP address"           "$(extract_ja4_sni "$ja4")" "i"

    ja4="$(curl_default --http2)"
    assert "curl: ALPN h2"                       "$(extract_ja4_alpn "$ja4")" "h2"

    ja4="$(curl_default --http1.1)"
    assert "curl: ALPN http/1.1"                 "$(extract_ja4_alpn "$ja4")" "h1"

    ja4="$(curl_default --no-alpn)"
    assert "curl: ALPN none"                     "$(extract_ja4_alpn "$ja4")" "00"

    ja4="$(curl_default --tls-max 1.2 --ciphers 'AES256-SHA')"
    assert "curl: 1 cipher"                      "$(extract_ja4_ciphers "$ja4")" "01"

    ja4="$(curl_default --tls-max 1.2 --ciphers 'AES256-SHA:AES128-SHA')"
    assert "curl: 2 ciphers"                     "$(extract_ja4_ciphers "$ja4")" "02"

    ja4="$(curl_default --tls-max 1.2 --ciphers 'AES256-SHA:AES128-SHA:AES256-GCM-SHA384')"
    assert "curl: 3 ciphers"                     "$(extract_ja4_ciphers "$ja4")" "03"

    ja4="$(curl_default)"
    assert "curl: extension count"               "$(extract_ja4_extensions "$ja4")" "12"

    ja4="$(curl_default --no-alpn)"
    assert "curl: extension count without ALPN"  "$(extract_ja4_extensions "$ja4")" "11"

    ja4="$(curl_default)"
    assert "curl: cipher suite hash (JA4_b)"     "$(extract_ja4_b "$ja4")" "1d37bd780c83"
    assert "curl: extension+sig hash (JA4_c)"    "$(extract_ja4_c "$ja4")" "5e31afb43711"

    ja4="$(curl_max_ciphers)"
    assert "curl: cipher count capped at 99"     "$(extract_ja4_ciphers "$ja4")" "99"
    assert "curl: buffer exceeded (no exts)"     "$(extract_ja4_extensions "$ja4")" "00"
    assert "curl: buffer exceeded (empty JA4_c)" "$(extract_ja4_c "$ja4")" "000000000000"


    # -------------- #
    # Chromium tests #
    # -------------- #

    ja4="$(chromium)"
    assert "chromium: protocol is TCP"           "$(extract_ja4_protocol "$ja4")" "t"
    assert "chromium: TLS 1.3"                   "$(extract_ja4_version "$ja4")" "13"
    assert "chromium: SNI with domain"           "$(extract_ja4_sni "$ja4")" "d"
    assert "chromium: ALPN h2"                   "$(extract_ja4_alpn "$ja4")" "h2"
    assert "chromium: cipher hash (JA4_b)"       "$(extract_ja4_b "$ja4")" "8daaf6152771" # known ja4_b

    raw_c="$(chromium_raw_ciphers)"
    assert "chromium: sends GREASE ciphers"      "$(has_grease "$raw_c")" "yes"

    raw_e="$(chromium_raw_extensions)"
    assert "chromium: sends GREASE extensions"   "$(has_grease "$raw_e")" "yes"


    # ----------------- #
    # Custom ALPN tests #
    # ----------------- #

    ja4="$(custom_alpn --host "$hostname_alpn" 0xab)"
    assert "alpn: 0xAB"                          "$(extract_ja4_alpn "$ja4")" "ab"

    ja4="$(custom_alpn --host "$hostname_alpn" 0xabcd)"
    assert "alpn: 0xAB 0xCD"                     "$(extract_ja4_alpn "$ja4")" "ad"

    ja4="$(custom_alpn --host "$hostname_alpn" 0x30ab)"
    assert "alpn: 0x30 0xAB"                     "$(extract_ja4_alpn "$ja4")" "3b"

    ja4="$(custom_alpn --host "$hostname_alpn" 0x30abcd31)"
    assert "alpn: 0x30 0xAB 0xCD 0x31"           "$(extract_ja4_alpn "$ja4")" "01"

    ja4="$(custom_alpn --host "$hostname_alpn" 0x3031abcd)"
    assert "alpn: 0x30 0x31 0xAB 0xCD"           "$(extract_ja4_alpn "$ja4")" "3d"

    ja4="$(custom_alpn --host "$hostname_alpn" 0x78)"
    assert "alpn: single char 'x'"               "$(extract_ja4_alpn "$ja4")" "xx"

    # This test cannot succeed. See "Limitations" section in README.md.
    # ja4="$(custom_alpn --host "$hostname_base" http/1.1 h2)"
    # assert "alpn: use first advertised ALPN"   "$(extract_ja4_alpn "$ja4")" "h1"


    # ---------- #
    # uTLS tests #
    # ---------- #

    # uTLS lets us control ciphers, extensions and sig algos in ClientHello,
    # which means we can expect the fingerprint to be stable (including JA4_c).
    ja4="$(custom_clienthello)"
    assert "utls: protocol is TCP"               "$(extract_ja4_protocol "$ja4")" "t"
    assert "utls: TLS 1.3"                       "$(extract_ja4_version "$ja4")" "13"
    assert "utls: SNI with domain"               "$(extract_ja4_sni "$ja4")" "d"
    assert "utls: cipher count"                  "$(extract_ja4_ciphers "$ja4")" "11"
    assert "utls: extension count"               "$(extract_ja4_extensions "$ja4")" "10"
    assert "utls: ALPN http/1.1"                 "$(extract_ja4_alpn "$ja4")" "h1"
    assert "utls: cipher hash (JA4_b)"           "$(extract_ja4_b "$ja4")" "5e2a75874763"
    assert "utls: ext+sigalg hash (JA4_c)"       "$(extract_ja4_c "$ja4")" "85e171cb3e44"


    # -------------------- #
    # Error handling tests #
    # -------------------- #

    ja4="$(curl_deny_on_error)"
    assert "pcall: txn.ja4 is set"               "$(extract_ja4_protocol "$ja4")" "t"
}


# ------------- #
# Run raw tests #
# ------------- #

function run_raw_tests() {
    local mode="$1"
    local hostname_raw="$2"

    stderr
    stderr "[HAProxy $mode mode with raw fingerprints]"

    # uTLS lets us control ciphers, extensions and sig algos in ClientHello,
    # which means we can expect the fingerprint to be stable (including JA4_c).
    ja4="$(utls_get /)"
    assert "raw: ja4"                            "$ja4" "t13d1110h1_5e2a75874763_85e171cb3e44"

    local expected_ja4_r="t13d1110h1"
    expected_ja4_r+="_1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"
    expected_ja4_r+="_000a,000b,000d,0017,0023,002b,002d,0033"
    expected_ja4_r+="_0403,0503,0603,0804,0805,0806"

    ja4_r="$(utls_get /ja4_r)"
    assert "raw: ja4_r"                          "$ja4_r" "$expected_ja4_r"

    ja4_o="$(utls_get /ja4_o)"
    assert "raw: ja4_o"                          "$ja4_o" "t13d1110h1_ef63962a5e2e_a510a1383d2d"

    local expected_ja4_ro="t13d1110h1"
    expected_ja4_ro+="_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014"
    expected_ja4_ro+="_0000,000a,000b,000d,0010,0017,0023,002b,002d,0033"
    expected_ja4_ro+="_0403,0503,0603,0804,0805,0806"

    ja4_ro="$(utls_get /ja4_ro)"
    assert "raw: ja4_ro"                         "$ja4_ro" "$expected_ja4_ro"
}


# ---- #
# Main #
# ---- #

function usage() {
    stderr "Usage: $0 --http"
    stderr "   or: $0 --tcp"
    exit 1
}

[ $# -ne 1 ] && usage

case "$1" in
    --http) MODE=http;;
    --tcp)  MODE=tcp;;
    *) usage;;
esac

if [ ! -f "$PEM" ]; then
    stderr_error "$PEM does not exist"
    exit 1
fi

docker compose build utls-client &>/dev/null
docker compose up -d --no-build \
    "haproxy-$MODE" "haproxy-$MODE-alpn" "haproxy-$MODE-raw" haproxy-deny-on-error 2>/dev/null

wait_for_service "HAProxy (${MODE})"          "https://haproxy-$MODE:8443/"
wait_for_service "HAProxy (${MODE}+ALPN)"     "https://haproxy-$MODE-alpn:8443/"
wait_for_service "HAProxy (${MODE}+raw)"      "https://haproxy-$MODE-raw:8443/"
wait_for_service "HAProxy (deny-on-error)"    "https://haproxy-deny-on-error:8443/"

declare -i pass=0
declare -i fail=0

run_tests "$MODE" "haproxy-$MODE" "haproxy-$MODE-alpn"
run_raw_tests "$MODE" "haproxy-$MODE-raw"

stderr
stderr "$pass passed, $fail failed"
[ "$fail" -eq 0 ]

exit 0
}

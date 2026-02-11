#!/usr/bin/env bash
{

set -euo pipefail
cd "$(dirname "$0")"

# ------------- #
# Configuration #
# ------------- #

declare -i VERBOSE="${DEBUG:-0}"

declare -i THREADS="${THREADS:-8}"
declare -i ITERATIONS="${ITERATIONS:-50000}"
declare -r LATENCY_DURATION="${LATENCY_DURATION:-30s}"
declare -i SKIP_NOOP="${SKIP_NOOP:-0}"
declare -i SKIP_SINGLE="${SKIP_SINGLE:-0}"
declare -i SKIP_MULTI="${SKIP_MULTI:-0}"
declare -i SKIP_RAW="${SKIP_RAW:-0}"
declare -i THROUGHPUT_VUS="${THROUGHPUT_VUS:-50}"

declare -r RED=$'\033[31m'
declare -r GREEN=$'\033[32m'
declare -r RESET=$'\033[0m'

declare -r DIR_RESULTS=results

for cmd in docker jq; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "ERROR: $cmd not found in PATH" >&2
        exit 1
    fi
done

mkdir -p "$DIR_RESULTS"

trap "docker compose down --remove-orphans 2>/dev/null" EXIT


# ------- #
# Helpers #
# ------- #

function stderr() {
    echo "$@" >&2
}

function stderr_error() {
    stderr "${RED}------------------------------------------------------------${RESET}"
    stderr "${RED}ERROR: ${*}${RESET}"
    stderr "${RED}------------------------------------------------------------${RESET}"
}

function run_quiet() {
    if [ "$VERBOSE" -eq 1 ]; then
        "$@"
    else
        "$@" &>/dev/null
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

function run_k6() {
    local target_url="$1" results_file="$2"
    shift 2
    local env_vars=("$@")

    if [ "$VERBOSE" -eq 1 ]; then
        docker compose run --rm \
            -e TARGET_URL="$target_url" \
            -e OUTPUT_FILE="/$results_file" \
            -e ITERATIONS="$ITERATIONS" \
            -e LATENCY_DURATION="$LATENCY_DURATION" \
            "${env_vars[@]}" \
            k6 run /benchmark.js
    else
        docker compose run --rm \
            -e TARGET_URL="$target_url" \
            -e OUTPUT_FILE="/$results_file" \
            -e ITERATIONS="$ITERATIONS" \
            -e LATENCY_DURATION="$LATENCY_DURATION" \
            "${env_vars[@]}" \
            k6 run /benchmark.js &>/dev/null
    fi
}

function run_warmup() {
    local target_url="$1"
    docker compose run --rm \
        -e TARGET_URL="$target_url" \
        -e OUTPUT_FILE="/dev/null" \
        -e ITERATIONS="100000" \
        -e TEST_TYPE=throughput \
        k6 run /benchmark.js &>/dev/null || true
}


# ------------- #
# Run Benchmark #
# ------------- #

function result_file() { echo "$DIR_RESULTS/$1-$2-$3.json"; }

function run_benchmark() {
    local throughput_b latency_b
    local throughput_n latency_n
    local throughput_j latency_j
    local throughput_r latency_r
    local rps_b arrival_rate min_vus max_vus

    local mode="$1" suffix=""
    [ "$mode" = "multi" ] && suffix="-mt"

    throughput_b="$(result_file "$mode" throughput baseline)"
    throughput_n="$(result_file "$mode" throughput noop)"
    throughput_j="$(result_file "$mode" throughput ja4)"
    throughput_r="$(result_file "$mode" throughput raw)"
    latency_b="$(result_file "$mode" latency baseline)"
    latency_n="$(result_file "$mode" latency noop)"
    latency_j="$(result_file "$mode" latency ja4)"
    latency_r="$(result_file "$mode" latency raw)"

    # Baseline
    run_quiet docker compose up -d "haproxy-baseline$suffix"
    wait_for_service "HAProxy baseline$suffix" "https://haproxy-baseline$suffix:8443/"
    run_warmup "https://haproxy-baseline$suffix:8443/"
    run_k6 "https://haproxy-baseline$suffix:8443/" "$throughput_b" -e TEST_TYPE=throughput -e THROUGHPUT_VUS="$THROUGHPUT_VUS"
    rps_b="$(printf '%.0f' "$(jq '.metrics.http_reqs.values.rate' "$throughput_b")")"
    arrival_rate="$((rps_b / 16))"
    min_vus="$(( (arrival_rate / 100 + 1) * 2 ))"
    max_vus="$(( (arrival_rate / 100 + 1) * 3 ))"
    run_k6 "https://haproxy-baseline$suffix:8443/" "$latency_b" \
        -e TEST_TYPE=latency -e ARRIVAL_RATE="$arrival_rate" \
        -e PREALLOCATED_VUS="$min_vus" -e MAX_VUS="$max_vus"
    run_quiet docker compose stop "haproxy-baseline$suffix"

    sleep 5

    # Lua (noop)
    if [ "$SKIP_NOOP" -eq 0 ]; then
        run_quiet docker compose up -d "haproxy-lua$suffix"
        wait_for_service "HAProxy lua$suffix" "https://haproxy-lua$suffix:8443/"
        run_warmup "https://haproxy-lua$suffix:8443/"
        run_k6 "https://haproxy-lua$suffix:8443/" "$throughput_n" -e TEST_TYPE=throughput -e THROUGHPUT_VUS="$THROUGHPUT_VUS"
        run_k6 "https://haproxy-lua$suffix:8443/" "$latency_n" \
            -e TEST_TYPE=latency -e ARRIVAL_RATE="$arrival_rate" \
            -e PREALLOCATED_VUS="$min_vus" -e MAX_VUS="$max_vus"
        run_quiet docker compose stop "haproxy-lua$suffix"
        sleep 5
    fi

    # JA4
    run_quiet docker compose up -d "haproxy-ja4$suffix"
    wait_for_service "HAProxy ja4$suffix" "https://haproxy-ja4$suffix:8443/"
    run_warmup "https://haproxy-ja4$suffix:8443/"
    run_k6 "https://haproxy-ja4$suffix:8443/" "$throughput_j" -e TEST_TYPE=throughput -e THROUGHPUT_VUS="$THROUGHPUT_VUS"
    run_k6 "https://haproxy-ja4$suffix:8443/" "$latency_j" \
        -e TEST_TYPE=latency -e ARRIVAL_RATE="$arrival_rate" \
        -e PREALLOCATED_VUS="$min_vus" -e MAX_VUS="$max_vus"
    run_quiet docker compose stop "haproxy-ja4$suffix"

    # JA4 (raw)
    if [ "$SKIP_RAW" -eq 0 ]; then
        sleep 5
        run_quiet docker compose up -d "haproxy-ja4-raw$suffix"
        wait_for_service "HAProxy ja4-raw$suffix" "https://haproxy-ja4-raw$suffix:8443/"
        run_warmup "https://haproxy-ja4-raw$suffix:8443/"
        run_k6 "https://haproxy-ja4-raw$suffix:8443/" "$throughput_r" -e TEST_TYPE=throughput -e THROUGHPUT_VUS="$THROUGHPUT_VUS"
        run_k6 "https://haproxy-ja4-raw$suffix:8443/" "$latency_r" \
            -e TEST_TYPE=latency -e ARRIVAL_RATE="$arrival_rate" \
            -e PREALLOCATED_VUS="$min_vus" -e MAX_VUS="$max_vus"
        run_quiet docker compose stop "haproxy-ja4-raw$suffix"
    fi
}

[ "$SKIP_SINGLE" -eq 0 ] && run_benchmark single
[ "$SKIP_MULTI" -eq 0 ] && run_benchmark multi


# ------- #
# Summary #
# ------- #

function fmt_ms()    { printf '%.2f' "$1"; }
function print_row() { printf '%-10s %10s %13s %10s %10s %10s\n' "$@" >&2; }

function print_summary() {
    local mode="$1" title="$2"
    local throughput_b rps_b latency_b avg_b p95_b p99_b
    local throughput_j rps_j latency_j avg_j p95_j p99_j
    local throughput_n="-" rps_n="-" latency_n="-" avg_n="-" p95_n="-" p99_n="-" rps_n_pct="-"
    local throughput_r rps_r="-" latency_r avg_r="-" p95_r="-" p99_r="-" rps_r_pct="-"
    local rps_j_pct

    throughput_b="$(result_file "$mode" throughput baseline)"
    throughput_j="$(result_file "$mode" throughput ja4)"
    throughput_n="$(result_file "$mode" throughput noop)"
    throughput_r="$(result_file "$mode" throughput raw)"
    latency_b="$(result_file "$mode" latency baseline)"
    latency_j="$(result_file "$mode" latency ja4)"
    latency_n="$(result_file "$mode" latency noop)"
    latency_r="$(result_file "$mode" latency raw)"

    # Read throughput metrics.
    rps_b="$(printf '%.0f' "$(jq '.metrics.http_reqs.values.rate' "$throughput_b")")"
    rps_j="$(printf '%.0f' "$(jq '.metrics.http_reqs.values.rate' "$throughput_j")")"
    rps_j_pct="$(echo "scale=0; $rps_j * 100 / $rps_b" | bc)"

    # Read latency metrics for baseline.
    avg_b="$(fmt_ms "$(jq '.metrics.http_req_duration.values.avg' "$latency_b")")"
    p95_b="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(95)"]' "$latency_b")")"
    p99_b="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(99)"]' "$latency_b")")"

    # Read latency metrics for ja4.
    avg_j="$(fmt_ms "$(jq '.metrics.http_req_duration.values.avg' "$latency_j")")"
    p95_j="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(95)"]' "$latency_j")")"
    p99_j="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(99)"]' "$latency_j")")"

    # Read noop metrics if not skipped.
    if [ "$SKIP_NOOP" -eq 0 ]; then
        rps_n="$(printf '%.0f' "$(jq '.metrics.http_reqs.values.rate' "$throughput_n")")"
        rps_n_pct="$(echo "scale=0; $rps_n * 100 / $rps_b" | bc)"
        avg_n="$(fmt_ms "$(jq '.metrics.http_req_duration.values.avg' "$latency_n")")"
        p95_n="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(95)"]' "$latency_n")")"
        p99_n="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(99)"]' "$latency_n")")"
    fi

    # Read raw metrics if not skipped.
    if [ "$SKIP_RAW" -eq 0 ]; then
        rps_r="$(printf '%.0f' "$(jq '.metrics.http_reqs.values.rate' "$throughput_r")")"
        rps_r_pct="$(echo "scale=0; $rps_r * 100 / $rps_b" | bc)"
        avg_r="$(fmt_ms "$(jq '.metrics.http_req_duration.values.avg' "$latency_r")")"
        p95_r="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(95)"]' "$latency_r")")"
        p99_r="$(fmt_ms "$(jq '.metrics.http_req_duration.values["p(99)"]' "$latency_r")")"
    fi

    cat << EOF >&2

${GREEN}--------------------------------------------------------------------
$title
--------------------------------------------------------------------${RESET}

EOF

    print_row  "Test"        "reqs/sec"  "% baseline"  "avg (ms)"  "p95 (ms)"  "p99 (ms)"
    stderr     "--------------------------------------------------------------------"
    print_row  "Baseline"    "$rps_b"    "100"         "$avg_b"    "$p95_b"    "$p99_b"
    print_row  "Lua (noop)"  "$rps_n"    "$rps_n_pct"  "$avg_n"    "$p95_n"    "$p99_n"
    print_row  "JA4"         "$rps_j"    "$rps_j_pct"  "$avg_j"    "$p95_j"    "$p99_j"
    print_row  "JA4 (raw)"   "$rps_r"    "$rps_r_pct"  "$avg_r"    "$p95_r"    "$p99_r"
}

if [ "$SKIP_SINGLE" -eq 0 ]; then
    print_summary single "SINGLE-THREAD BENCHMARK"
fi

if [ "$SKIP_MULTI" -eq 0 ]; then
    print_summary multi "MULTI-THREAD BENCHMARK ($THREADS threads)"
fi

exit 0
}

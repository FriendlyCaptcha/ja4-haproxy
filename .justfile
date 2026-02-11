set shell := ["bash", "-c"]

skip_http3 := if arch() == "aarch64" { "1" } else { "0" }
export SKIP_HTTP3 := skip_http3

[private]
default: help

# `just help` output isn't so nice when using short/long args.
# So here we compose our own output.
[private]
help:
  #!/usr/bin/env bash
  set -euo pipefail
  cat << 'EOF'

  Available recipes
  -----------------

    lint                    Run luacheck
    format                  Run stylua
    unit-test               Run unit tests
    coverage                Run unit tests with coverage report
    integration-test-http   Run integration tests for haproxy http mode
    integration-test-tcp    Run integration tests for haproxy tcp mode
    integration-test        Run both integration tests
    test                    Run all tests
    benchmark [OPTIONS]     Run benchmark (see options below)

    gen-certs               Generate test certificate
    clean-certs             Remove test certificate
    gen-haproxy-alpn        (Re-)generate haproxy configs with non-printable ALPNs

    iana-update             Download fresh IANA CSV files
    iana-list-ext           List all assigned extension values
    iana-list-sig           List all assigned signature scheme values
    iana-list-cipher        List all assigned cipher suite values
    iana-excluded-ext       Show excluded extension lines
    iana-excluded-sig       Show excluded signature scheme lines
    iana-excluded-cipher    Show excluded cipher suite lines
    iana-blocks [THRESHOLD] Find contiguous blocks above threshold

  Benchmark options
  -----------------

    -v                Enable verbose mode
    -t threads        Number of threads for the multi-threaded benchmark [default: 8]
    -i iterations     Number of requests [default: 50000]
    -d duration       Duration of latency tests [default: 30s]
    --vus N           Number of VUs for throughput tests [default: 50]
    --skip-noop       Skip the Lua noop benchmark
    --skip-single     Skip the single-threaded benchmark
    --skip-multi      Skip the multi-threaded benchmark
    --skip-raw        Skip the JA4 raw benchmark

  EOF

@gen-certs:
  ./scripts/gen-certs.sh

@clean-certs:
  find tests/integration/fixtures/certs -mindepth 1 -maxdepth 1 -name 'localhost.*' -delete

@gen-haproxy-alpn:
  ./scripts/gen-haproxy-alpn.py

@gen-haproxy-bench threads="8":
  ./benchmarks/gen-configs.py --threads '{{threads}}'

# Run luacheck
@lint:
  luacheck ja4.lua tests/

# Run stylua
@format:
  stylua ja4.lua tests/

unit-test *args:
  busted {{args}} tests/spec

coverage:
  rm -f luacov.stats.out luacov.report.out
  busted --coverage --output=gtest tests/spec
  luacov
  cat luacov.report.out

integration-test-http: gen-certs gen-haproxy-alpn
  ./tests/integration/test.sh --http

integration-test-tcp: gen-certs gen-haproxy-alpn
  ./tests/integration/test.sh --tcp

integration-test: integration-test-http integration-test-tcp

test: unit-test integration-test

[arg("threads", short="t")]
[arg("iterations", short="i")]
[arg("duration", short="d")]
[arg("vus", long="vus")]
[arg("verbose", short="v", value="1")]
[arg("skip_noop", long="skip-noop", value="1")]
[arg("skip_single", long="skip-single", value="1")]
[arg("skip_multi", long="skip-multi", value="1")]
[arg("skip_raw", long="skip-raw", value="1")]
@benchmark \
  threads="8" iterations="50000" duration="30s" vus="50" verbose="0" skip_noop="0" skip_single="0" skip_multi="0" skip_raw="0": \
  gen-certs (gen-haproxy-bench threads)
  rm -vf benchmarks/results/*.json
  cd benchmarks && \
    DEBUG='{{verbose}}' \
    THREADS='{{threads}}' \
    ITERATIONS='{{iterations}}' \
    LATENCY_DURATION='{{duration}}' \
    THROUGHPUT_VUS='{{vus}}' \
    SKIP_NOOP='{{skip_noop}}' \
    SKIP_SINGLE='{{skip_single}}' \
    SKIP_MULTI='{{skip_multi}}' \
    SKIP_RAW='{{skip_raw}}' \
    ./run.sh

@iana-update:
  ./scripts/download-iana-csv.sh

@iana-list-ext:
  python3 scripts/check-iana-values.py list-extensions

@iana-list-sig:
  python3 scripts/check-iana-values.py list-sigschemes

@iana-list-cipher:
  python3 scripts/check-iana-values.py list-ciphers

@iana-excluded-ext:
  python3 scripts/check-iana-values.py excluded-extensions

@iana-excluded-sig:
  python3 scripts/check-iana-values.py excluded-sigschemes

@iana-excluded-cipher:
  python3 scripts/check-iana-values.py excluded-ciphers

@iana-blocks threshold="2560":
  python3 scripts/check-iana-values.py blocks --threshold '{{threshold}}'

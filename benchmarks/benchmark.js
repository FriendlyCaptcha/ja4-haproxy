/**
 * k6 script for benchmarking HAProxy JA4 fingerprinting overhead.
 *
 * Usage: k6 run benchmark.js
 *
 * k6 automatically:
 *
 * - reads `export const options` for config
 * - calls `export default function()` repeatedly for each virtual user (VU)
 * - calls `export function handleSummary()` at the end to generate output
 *
 * Env vars:
 *
 *   TEST_TYPE        - "throughput" (default) or "latency"
 *   TARGET_URL       - haproxy endpoint to test
 *   ITERATIONS       - number of requests for throughput test (default: 50000)
 *   THROUGHPUT_VUS   - number of VUs for throughput test (default: 50)
 *   LATENCY_DURATION - duration for latency test (default: "30s")
 *   ARRIVAL_RATE     - requests/sec for latency test (default: 1000)
 *   OUTPUT_FILE      - path to write results (default: /results/summary.json)
 *
 */

import http from "k6/http";
import { check } from "k6";

const TEST_TYPE = __ENV.TEST_TYPE || "throughput";
const ARRIVAL_RATE = parseInt(__ENV.ARRIVAL_RATE) || 1000;
const ITERATIONS = parseInt(__ENV.ITERATIONS) || 50000;
const LATENCY_DURATION = __ENV.LATENCY_DURATION || "30s";
const OUTPUT_FILE = __ENV.OUTPUT_FILE || "/results/summary.json";
const PREALLOCATED_VUS = parseInt(__ENV.PREALLOCATED_VUS) || 50;
const MAX_VUS = parseInt(__ENV.MAX_VUS) || 100;
const THROUGHPUT_VUS = parseInt(__ENV.THROUGHPUT_VUS) || 50;

/**
 * Helper to select scenario based on TEST_TYPE:
 *
 * - "throughput"
 *   - run ITERATIONS requests as fast as possible
 *   - measures throughput (req/s)
 * - "latency"
 *   - send requests at fixed ARRIVAL_RATE
 *   - measures latency (ms)
 *
 */
function getScenarios() {
  if (TEST_TYPE === "latency") {
    return {
      latency: {
        executor: "constant-arrival-rate",
        rate: ARRIVAL_RATE,
        timeUnit: "1s",
        duration: LATENCY_DURATION,
        preAllocatedVUs: PREALLOCATED_VUS,
        maxVUs: MAX_VUS,
        gracefulStop: "5s",
      },
    };
  } else {
    return {
      throughput: {
        executor: "shared-iterations",
        vus: THROUGHPUT_VUS,
        iterations: ITERATIONS,
        maxDuration: "10m",
        gracefulStop: "5s",
      },
    };
  }
}

export const options = {
  discardResponseBodies: true,
  insecureSkipTLSVerify: true,
  scenarios: getScenarios(),
  summaryTrendStats: ["avg", "max", "p(95)", "p(99)"],

  // There should be zero failures.
  thresholds: {
    checks: ["rate==1.0"],
    http_req_failed: ["rate==0"],
  },
};

export default function () {
  const url = __ENV.TARGET_URL || "https://haproxy-baseline:8443/";
  const res = http.get(url);
  check(res, { "status is 200": (r) => r.status === 200 });
}

export function handleSummary(data) {
  return {
    [OUTPUT_FILE]: JSON.stringify(data, null, 2),
  };
}

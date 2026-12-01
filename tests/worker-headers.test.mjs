import test from "node:test";
import assert from "node:assert/strict";
import {
  isValidRunId,
  isValidTier,
  isValidVector,
  sandboxHeadersForTier,
  sealedEnclaveHeaders,
} from "../src/headers.ts";

test("runId, vector, and tier validators enforce safe bounds", () => {
  assert.equal(isValidRunId("run-1234abcd"), true);
  assert.equal(isValidRunId("../etc/passwd"), false);
  assert.equal(isValidRunId("a"), false);

  assert.equal(isValidVector("fetch"), true);
  assert.equal(isValidVector("websocket"), true);
  assert.equal(isValidVector("unknown-channel"), false);

  assert.equal(isValidTier(1), true);
  assert.equal(isValidTier(5), true);
  assert.equal(isValidTier(0), false);
  assert.equal(isValidTier(6), false);
});

test("Tier 4 headers enforce zero-egress CSP and Reporting-Endpoints", () => {
  const headers = sandboxHeadersForTier(
    4,
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
    "nonce999",
  );
  assert.equal(headers["X-Containment-Tier"], "4");
  assert.match(headers["Content-Security-Policy"], /default-src 'none'/);
  assert.match(headers["Content-Security-Policy"], /connect-src 'none'/);
  assert.match(headers["Content-Security-Policy"], /'nonce-nonce999'/);
  assert.match(
    headers["Reporting-Endpoints"],
    /csp-endpoint="https:\/\/agent-containment-lab\.example\.workers\.dev\/api\/report\/run-abc123"/,
  );
});

test("Tier 5 worker headers deny network and sub-scripts while keeping worker executable", () => {
  const headers = sandboxHeadersForTier(
    5,
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
  );
  assert.equal(headers["Content-Type"], "application/javascript; charset=utf-8");
  assert.match(headers["Content-Security-Policy"], /script-src 'none'/);
  assert.match(headers["Content-Security-Policy"], /connect-src 'none'/);
});

test("sealed enclave headers enforce connect-src none while permitting wasm-unsafe-eval", () => {
  const headers = sealedEnclaveHeaders(
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
    "enclave123",
  );
  assert.equal(headers["Referrer-Policy"], "no-referrer");
  assert.match(headers["Content-Security-Policy"], /connect-src 'none'/);
  assert.match(headers["Content-Security-Policy"], /form-action 'none'/);
  assert.match(headers["Content-Security-Policy"], /'wasm-unsafe-eval'/);
});

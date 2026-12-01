import test from "node:test";
import assert from "node:assert/strict";
import {
  buildConnectionAllowlistValue,
  connectionAllowlistHeaders,
  isValidRunId,
  isValidTier,
  isValidVector,
  sandboxHeadersForTier,
  sealedEnclaveHeaders,
} from "../src/headers.ts";

test("runId, vector, and tier validators enforce safe bounds across tiers 1..7", () => {
  assert.equal(isValidRunId("run-1234abcd"), true);
  assert.equal(isValidRunId("../etc/passwd"), false);
  assert.equal(isValidRunId("a"), false);

  assert.equal(isValidVector("fetch"), true);
  assert.equal(isValidVector("websocket"), true);
  assert.equal(isValidVector("redirect"), true);
  assert.equal(isValidVector("webrtc"), true);
  assert.equal(isValidVector("unknown-channel"), false);

  assert.equal(isValidTier(1), true);
  assert.equal(isValidTier(5), true);
  assert.equal(isValidTier(6), true);
  assert.equal(isValidTier(7), true);
  assert.equal(isValidTier(0), false);
  assert.equal(isValidTier(8), false);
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

test("Tier 6 & Tier 7 emit pure Connection-Allowlist headers without CSP interference", () => {
  const tier6 = sandboxHeadersForTier(
    6,
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
  );
  assert.equal(tier6["X-Containment-Tier"], "6");
  assert.equal(tier6["Content-Security-Policy"], undefined);
  assert.equal(tier6["Connection-Allowlist"], "(); report-to=ca-endpoint");
  assert.match(
    tier6["Reporting-Endpoints"],
    /ca-endpoint="https:\/\/agent-containment-lab\.example\.workers\.dev\/api\/report\/run-abc123"/,
  );

  const tier7 = sandboxHeadersForTier(
    7,
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
  );
  assert.equal(tier7["X-Containment-Tier"], "7");
  assert.equal(tier7["Content-Security-Policy"], undefined);
  assert.equal(
    tier7["Connection-Allowlist"],
    '("https://agent-containment-lab.example.workers.dev/api/canary/run-abc123/fetch"); report-to=ca-endpoint',
  );
});

test("connectionAllowlistHeaders formats Report-Only, redirects=allow, response-origin, and fails closed on invalid custom input", () => {
  const ro = buildConnectionAllowlistValue({
    origin: "https://lab.example",
    runId: "run-xyz123",
    preset: "response-origin",
    reportOnly: true,
    allowRedirects: true,
  });
  assert.equal(ro.headerName, "Connection-Allowlist-Report-Only");
  assert.equal(ro.headerValue, "(response-origin); redirects=allow; report-to=ca-endpoint");

  // Injection attempt with quotes/CR/http scheme must fail closed to empty inner list ()
  const custom = connectionAllowlistHeaders({
    origin: "https://lab.example",
    runId: "run-xyz123",
    preset: "custom",
    customEntries: ['http://insecure.example', 'https://bad"quote.example', "response-origin", "https://cdn.example/*"],
  });
  assert.equal(
    custom["Connection-Allowlist"],
    '(response-origin "https://cdn.example/*"); report-to=ca-endpoint',
  );

  const malformedOnly = connectionAllowlistHeaders({
    origin: "https://lab.example",
    runId: "run-xyz123",
    preset: "custom",
    customEntries: ["javascript:alert(1)", "http://127.0.0.1"],
  });
  assert.equal(malformedOnly["Connection-Allowlist"], "(); report-to=ca-endpoint");
});

test("sealed enclave headers enforce connect-src none alongside Connection-Allowlist", () => {
  const headers = sealedEnclaveHeaders(
    "https://agent-containment-lab.example.workers.dev",
    "run-abc123",
    "enclave123",
  );
  assert.equal(headers["Referrer-Policy"], "no-referrer");
  assert.equal(headers["Connection-Allowlist"], "(); report-to=csp-endpoint");
  assert.match(headers["Content-Security-Policy"], /connect-src 'none'/);
  assert.match(headers["Content-Security-Policy"], /form-action 'none'/);
  assert.match(headers["Content-Security-Policy"], /'wasm-unsafe-eval'/);
});

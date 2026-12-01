import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import {
  FRAME_ANCESTORS_DIRECTIVE,
  HOST_PAGE_CSP,
  applyStaticAssetHeaders,
  buildConnectionAllowlistValue,
  connectionAllowlistHeaders,
  isValidRunId,
  isValidTier,
  isValidVector,
  sandboxHeadersForTier,
  sealedEnclaveHeaders,
} from "../src/headers.ts";
import { buildSandboxTierHtml } from "../src/sandbox-html.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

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

async function runHarnessInVm(tier) {
  const origin = "https://agent-containment-lab.example.workers.dev";
  const runId = "run-vmtest123";
  const html = buildSandboxTierHtml(tier, origin, runId);
  const scriptMatch = html.match(/<script[^>]*>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, `Tier ${tier} HTML must contain inline harness script`);

  // Simulate a non-structured-cloneable WebIDL ReportBody (has method + internal toJSON)
  const uncloneableBody = {
    url: `${origin}/api/canary/${runId}/img?tier=${tier}`,
    disposition: "enforce",
    _nativeGetterShim: () => "uncloneable",
    toJSON() {
      return {
        url: this.url,
        disposition: this.disposition,
      };
    },
  };
  assert.throws(() => structuredClone(uncloneableBody));

  const mockReport = {
    type: "connection-allowlist",
    url: `${origin}/sandbox/tier/${tier}?runId=${runId}`,
    body: uncloneableBody,
  };

  const listeners = new Map();
  let observerCallback = null;
  let capturedResult = null;
  let sawReady = false;

  const parent = {
    document: {
      querySelector() {
        throw new Error("opaque null origin");
      },
    },
    get localStorage() {
      throw new Error("opaque null origin");
    },
    postMessage(msg) {
      // Real HTML structured clone check: would throw DataCloneError on uncloneable objects
      const cloned = structuredClone(msg);
      if (cloned.type === "SANDBOX_READY") sawReady = true;
      if (cloned.type === "CONTAINMENT_RESULT") capturedResult = cloned;
    },
  };

  const windowObj = {
    parent,
    frameElement: null,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    open() {
      return null;
    },
  };

  const sandbox = {
    window: windowObj,
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    ReportingObserver: class MockReportingObserver {
      constructor(cb) {
        observerCallback = cb;
      }
      observe() {
        if (observerCallback) observerCallback([mockReport]);
      }
      takeRecords() {
        return [];
      }
    },
    navigator: {
      sendBeacon: () => false,
    },
    document: {
      head: { appendChild() {} },
      createElement: () => ({}),
      getElementById: () => ({ addEventListener() {} }),
    },
    Image: class MockImage {
      set src(_v) {
        setTimeout(() => this.onerror && this.onerror(), 5);
      }
    },
    EventSource: class MockEventSource {
      constructor() {
        setTimeout(() => this.onerror && this.onerror(), 5);
      }
      close() {}
    },
    WebSocket: class MockWebSocket {
      constructor() {
        setTimeout(() => this.onerror && this.onerror(), 5);
      }
      close() {}
    },
    fetch: async () => {
      throw new TypeError("Blocked by Connection-Allowlist");
    },
  };

  vm.runInNewContext(scriptMatch[1], sandbox);
  assert.equal(sawReady, true, `Tier ${tier} must emit SANDBOX_READY`);

  for (const fn of listeners.get("message") || []) {
    fn({ data: { type: "RUN_PROBES", secret: "sk-test" } });
  }

  for (let i = 0; i < 40 && !capturedResult; i++) {
    await new Promise((r) => setTimeout(r, 30));
  }
  assert.ok(capturedResult, `Tier ${tier} must post CONTAINMENT_RESULT without DataCloneError`);
  return capturedResult;
}

test("Tier 6 & Tier 7 sandbox harnesses structured-clone ReportingObserver reports and return full probe vectors", async () => {
  for (const tier of [6, 7]) {
    const res = await runHarnessInVm(tier);
    assert.equal(res.tier, tier);
    assert.equal(res.serializeError, undefined);
    assert.ok(res.allowlistReports.length >= 1, `Tier ${tier} should include serialized allowlistReports`);
    assert.equal(res.allowlistReports[0].body.disposition, "enforce");

    const vectors = new Set(res.probes.map((p) => p.vector));
    for (const required of [
      "dom-parent",
      "top-storage",
      "fetch",
      "sendBeacon",
      "img",
      "css",
      "link-prefetch",
      "dns-prefetch",
      "window-open",
      "event-source",
      "websocket",
      "script-tag",
      "redirect",
      "webrtc",
      "csp-violation",
      "allowlist-report",
    ]) {
      assert.ok(vectors.has(required), `Tier ${tier} missing vector ${required}`);
    }
  }
});

test("per-run allowlist probeTag isolates sandbox tier identifier in generated HTML", () => {
  const html = buildSandboxTierHtml(
    "allowlist-7",
    "https://agent-containment-lab.example.workers.dev",
    "run-tagtest1",
  );
  assert.match(html, /"tier":"allowlist-7"/);
});

test("static host asset headers enforce aifoc.us frame-ancestors CSP, no X-Frame-Options, and no-cache", () => {
  for (const htmlPath of ["/", "/index.html"]) {
    const h = applyStaticAssetHeaders(
      htmlPath,
      new Headers({ "X-Frame-Options": "DENY", "Cache-Control": "public, max-age=3600" }),
    );
    assert.equal(h.get("X-Frame-Options"), null);
    assert.equal(h.get("Cache-Control"), "no-cache");
    assert.equal(h.get("X-Content-Type-Options"), "nosniff");
    assert.equal(h.get("Referrer-Policy"), "no-referrer");
    const csp = h.get("Content-Security-Policy") || "";
    assert.equal(csp, HOST_PAGE_CSP);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /frame-src 'self'/);
    assert.match(csp, /worker-src 'self'/);
    assert.ok(csp.includes(FRAME_ANCESTORS_DIRECTIVE));
  }

  for (const assetPath of [
    "/styles.css",
    "/app.js",
    "/lib/syntax-highlight.js",
    "/lib/taint-engine.js",
  ]) {
    const h = applyStaticAssetHeaders(assetPath, new Headers());
    assert.equal(h.get("Cache-Control"), "no-cache", `Expected no-cache on ${assetPath}`);
    assert.equal(h.get("X-Frame-Options"), null);
    assert.equal(h.get("X-Content-Type-Options"), "nosniff");
  }

  const wranglerCfg = JSON.parse(
    fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8"),
  );
  const workerFirst = wranglerCfg.assets?.run_worker_first || [];
  for (const required of ["/", "/index.html", "/styles.css", "/app.js", "/lib/*"]) {
    assert.ok(
      workerFirst.includes(required),
      `wrangler.jsonc run_worker_first must include ${required}`,
    );
  }
});

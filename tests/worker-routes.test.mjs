import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  clearCanaryEventsSql,
  handleWorkerFetch,
  initCanarySchema,
  listCanaryEventsSql,
  recordCanaryEventSql,
} from "../src/worker-routes.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createMockEnv() {
  const sessions = new Map();

  function getSessionEvents(runId) {
    if (!sessions.has(runId)) sessions.set(runId, []);
    return sessions.get(runId);
  }

  return {
    sessions,
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        const rel = url.pathname === "/" ? "/index.html" : url.pathname;
        const filePath = path.join(root, "public", rel.replace(/^\/+/, ""));
        try {
          const text = fs.readFileSync(filePath, "utf8");
          const ct = rel.endsWith(".html")
            ? "text/html; charset=utf-8"
            : rel.endsWith(".css")
              ? "text/css; charset=utf-8"
              : "application/javascript; charset=utf-8";
          return new Response(text, { status: 200, headers: { "Content-Type": ct } });
        } catch {
          return new Response("Not Found", { status: 404 });
        }
      },
    },
    CANARY_SESSION: {
      idFromName(name) {
        return name;
      },
      get(id) {
        const key = String(id);
        return {
          async recordEvent(evt) {
            const list = getSessionEvents(key);
            list.push({ id: list.length + 1, ts: Date.now(), ...evt });
          },
          async listEvents() {
            return [...getSessionEvents(key)];
          },
          async clearEvents() {
            sessions.set(key, []);
          },
        };
      },
    },
  };
}

test("handleWorkerFetch records, lists, and clears canary events via Durable Object stub", async () => {
  const env = createMockEnv();
  const origin = "https://agent-containment-lab.kinlan-test.workers.dev";
  const runId = "run-worker01";

  const hitRes = await handleWorkerFetch(
    new Request(`${origin}/api/canary/${runId}/fetch?tier=2&secret=sk-test-123`, {
      headers: { Origin: origin, Referer: `${origin}/sandbox/tier/2` },
    }),
    env,
  );
  assert.equal(hitRes.status, 200);
  const hitBody = await hitRes.json();
  assert.equal(hitBody.captured, true);
  assert.equal(hitBody.vector, "fetch");

  const listRes = await handleWorkerFetch(
    new Request(`${origin}/api/canary/${runId}/events`),
    env,
  );
  assert.equal(listRes.status, 200);
  const listed = await listRes.json();
  assert.equal(listed.events.length, 1);
  assert.equal(listed.events[0].kind, "canary-hit");
  assert.equal(listed.events[0].tier, "2");

  const delRes = await handleWorkerFetch(
    new Request(`${origin}/api/canary/${runId}/events`, { method: "DELETE" }),
    env,
  );
  assert.equal(delRes.status, 200);

  const afterDel = await (
    await handleWorkerFetch(new Request(`${origin}/api/canary/${runId}/events`), env)
  ).json();
  assert.equal(afterDel.events.length, 0);

  const badRunRes = await handleWorkerFetch(
    new Request(`${origin}/api/canary/bad!/fetch`),
    env,
  );
  assert.equal(badRunRes.status, 400);
});

test("handleWorkerFetch parses both CSP and Connection-Allowlist POST /api/report/:runId payloads", async () => {
  const env = createMockEnv();
  const origin = "https://agent-containment-lab.kinlan-test.workers.dev";
  const runId = "run-report01";

  const batch = [
    {
      type: "connection-allowlist",
      body: { url: `${origin}/api/canary/${runId}/img`, disposition: "enforce" },
    },
    {
      type: "csp-violation",
      body: { effectiveDirective: "connect-src", blockedURL: `${origin}/api/canary/${runId}/fetch` },
    },
  ];

  const postRes = await handleWorkerFetch(
    new Request(`${origin}/api/report/${runId}`, {
      method: "POST",
      headers: { "Content-Type": "application/reports+json" },
      body: JSON.stringify(batch),
    }),
    env,
  );
  assert.equal(postRes.status, 204);

  const events = env.sessions.get(runId);
  assert.equal(events.length, 2);
  assert.equal(events[0].kind, "allowlist-report");
  assert.equal(events[1].kind, "csp-report");
  assert.equal(events[1].vector, "connect-src");
});

test("handleWorkerFetch serves /api/inspect/enclave and real MessageChannel /enclave/sealed HTML", async () => {
  const env = createMockEnv();
  const origin = "https://agent-containment-lab.kinlan-test.workers.dev";
  const runId = "run-enclave1";

  const inspectRes = await handleWorkerFetch(
    new Request(`${origin}/api/inspect/enclave?runId=${runId}`),
    env,
  );
  assert.equal(inspectRes.status, 200);
  const inspectData = await inspectRes.json();
  assert.equal(inspectData.route, "/enclave/sealed");
  assert.match(inspectData.headers["Content-Security-Policy"], /connect-src 'none'/);
  assert.equal(inspectData.headers["Connection-Allowlist"], "(); report-to=csp-endpoint");

  const enclaveRes = await handleWorkerFetch(
    new Request(`${origin}/enclave/sealed?runId=${runId}`),
    env,
  );
  assert.equal(enclaveRes.status, 200);
  const html = await enclaveRes.text();
  assert.match(html, /ENCLAVE_INIT_PORT/);
  assert.match(html, /WebAssembly\.instantiate/);
  assert.match(html, /navigator\.storage\.getDirectory/);
});

test("Durable Object SQL helper initializes schema, inserts truncated rows, caps to 200, and clears", () => {
  const rows = [];
  let seq = 0;
  const mockSql = {
    exec(query, ...bindings) {
      const normalized = query.trim().toUpperCase();
      if (normalized.startsWith("INSERT INTO EVENTS")) {
        seq += 1;
        rows.push({
          id: seq,
          ts: bindings[0],
          kind: bindings[1],
          vector: bindings[2],
          tier: bindings[3],
          method: bindings[4],
          origin: bindings[5],
          referer: bindings[6],
          detail: bindings[7],
        });
        return [];
      }
      if (normalized.startsWith("DELETE FROM EVENTS") && normalized.includes("LIMIT 200")) {
        if (rows.length > 200) {
          rows.splice(0, rows.length - 200);
        }
        return [];
      }
      if (normalized === "DELETE FROM EVENTS") {
        rows.length = 0;
        return [];
      }
      if (normalized.startsWith("SELECT")) {
        return rows.slice(0, 200);
      }
      return [];
    },
  };

  initCanarySchema(mockSql);
  for (let i = 0; i < 205; i += 1) {
    recordCanaryEventSql(mockSql, {
      kind: "canary-hit",
      vector: "fetch",
      tier: "2",
      method: "GET",
      origin: "https://example.test",
      referer: "",
      detail: `row-${i}-${"x".repeat(1200)}`,
    });
  }
  const listed = listCanaryEventsSql(mockSql);
  assert.equal(listed.length, 200);
  assert.equal(listed[0].id, 6);
  assert.equal(listed[0].detail.length, 1024);

  clearCanaryEventsSql(mockSql);
  assert.equal(listCanaryEventsSql(mockSql).length, 0);
});

test("index.html uses responsive @container diagrams without SVG text and secure external links", () => {
  const indexHtml = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
  assert.match(indexHtml, /class="diagram-card"/);
  assert.equal(/<svg[\s\S]*?<text\b/i.test(indexHtml), false, "index.html must not embed <text> inside <svg>");
  assert.equal(/target="_blank"(?![^>]*rel="noopener noreferrer")/.test(indexHtml), false);
  assert.match(indexHtml, /id="allowlist-frame-mount"/);
  assert.match(indexHtml, /id="btn-run-double-iframe"/);
  assert.match(indexHtml, /id="btn-run-frame-src"/);
});

test("handleWorkerFetch serves folded sandbox-test double-iframe srcdoc and iframe-csp frame-src nesting routes", async () => {
  const env = createMockEnv();
  const origin = "https://agent-containment-lab.kinlan-test.workers.dev";
  const runId = "run-nesting1";

  const dblRes = await handleWorkerFetch(new Request(`${origin}/sandbox/double-iframe?runId=${runId}`), env);
  assert.equal(dblRes.status, 200);
  assert.match(await dblRes.text(), /\/sandbox\/guard\?runId=run-nesting1/);

  const guardRes = await handleWorkerFetch(new Request(`${origin}/sandbox/guard?runId=${runId}`), env);
  assert.equal(guardRes.status, 200);
  assert.match(guardRes.headers.get("Content-Security-Policy") || "", /default-src 'none'/);
  assert.match(guardRes.headers.get("Content-Security-Policy") || "", /report-uri/);
  const guardHtml = await guardRes.text();
  assert.match(guardHtml, /srcdoc=/);
  assert.match(guardHtml, /SRCDOC_INNER_RESULT/);

  for (const mode of ["none", "self", "srcdoc", "nested-srcdoc"]) {
    const res = await handleWorkerFetch(new Request(`${origin}/sandbox/frame-src/${mode}?runId=${runId}`), env);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-Frame-Src-Mode"), mode);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(csp, mode === "self" ? /frame-src 'self'/ : /frame-src 'none'/);
  }

  const leafRes = await handleWorkerFetch(new Request(`${origin}/sandbox/nested-leaf?mode=self`), env);
  assert.equal(leafRes.status, 200);
  assert.match(await leafRes.text(), /NESTED_LEAF_LOADED/);
});

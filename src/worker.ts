import { DurableObject } from "cloudflare:workers";
import {
  type AllowlistPreset,
  buildConnectionAllowlistValue,
  connectionAllowlistHeaders,
  isValidRunId,
  isValidTier,
  isValidVector,
  sandboxHeadersForTier,
  sealedEnclaveHeaders,
} from "./headers.ts";

export interface CanaryEventInput {
  kind: string;
  vector: string;
  tier: string;
  method: string;
  origin: string;
  referer: string;
  detail: string;
}

export interface CanaryEventRow extends CanaryEventInput {
  id: number;
  ts: number;
}

const TRANSPARENT_GIF_BYTES = new Uint8Array([
  71, 73, 70, 56, 57, 97, 1, 0, 1, 0, 128, 0, 0, 0, 0, 0, 255, 255, 255, 33,
  249, 4, 1, 0, 0, 0, 0, 44, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 68, 1, 0, 59,
]);

const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const MAX_REPORT_BYTES = 65536;

export class CanarySession extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER NOT NULL,
          kind TEXT NOT NULL,
          vector TEXT NOT NULL,
          tier TEXT NOT NULL,
          method TEXT NOT NULL,
          origin TEXT NOT NULL,
          referer TEXT NOT NULL,
          detail TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
      `);
    });
  }

  async recordEvent(evt: CanaryEventInput): Promise<void> {
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO events (ts, kind, vector, tier, method, origin, referer, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      now,
      truncate(evt.kind, 48),
      truncate(evt.vector, 64),
      truncate(evt.tier, 32),
      truncate(evt.method, 16),
      truncate(evt.origin, 256),
      truncate(evt.referer, 256),
      truncate(evt.detail, 1024),
    );

    // Cap stored rows per session so a single runId cannot grow without bound.
    this.ctx.storage.sql.exec(`
      DELETE FROM events
      WHERE id NOT IN (
        SELECT id FROM events ORDER BY id DESC LIMIT 200
      )
    `);

    await this.ctx.storage.setAlarm(now + TWENTY_FOUR_HOURS_MS);
  }

  async listEvents(): Promise<CanaryEventRow[]> {
    const cursor = this.ctx.storage.sql.exec(
      `SELECT id, ts, kind, vector, tier, method, origin, referer, detail
       FROM events
       ORDER BY id ASC
       LIMIT 200`,
    );
    return [...cursor] as unknown as CanaryEventRow[];
  }

  async clearEvents(): Promise<void> {
    this.ctx.storage.sql.exec(`DELETE FROM events`);
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS" && pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (pathname.startsWith("/api/canary/")) {
      return handleCanaryRoute(request, url, env, ctx);
    }

    if (pathname.startsWith("/api/report/")) {
      return handleReportRoute(request, url, env);
    }

    if (pathname.startsWith("/api/inspect/tier/")) {
      return handleInspectTierRoute(url);
    }

    if (pathname === "/api/inspect/allowlist") {
      return handleInspectAllowlistRoute(url);
    }

    if (pathname === "/sandbox/worker.js") {
      return handleWorkerScriptRoute(url);
    }

    if (pathname === "/sandbox/allowlist") {
      return handleAllowlistSandboxRoute(url);
    }

    if (pathname.startsWith("/sandbox/tier/")) {
      return handleSandboxTierRoute(url);
    }

    if (pathname === "/enclave/sealed") {
      return handleSealedEnclaveRoute(url);
    }

    return env.ASSETS.fetch(request);
  },
};

function truncate(value: string, maxLen: number): string {
  return value.length <= maxLen ? value : value.slice(0, maxLen);
}

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Timing-Allow-Origin": "*",
    "Cache-Control": "no-store",
    ...extra,
  };
}

function jsonResponse(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: corsHeaders({
      "Content-Type": "application/json; charset=utf-8",
      ...headers,
    }),
  });
}

async function readCappedText(
  request: Request,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  if (!request.body) {
    return { text: "", truncated: false };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (total + value.byteLength > maxBytes) {
      const remaining = maxBytes - total;
      if (remaining > 0) {
        chunks.push(value.subarray(0, remaining));
      }
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }

  const out = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(out), truncated };
}

async function handleCanaryRoute(
  request: Request,
  url: URL,
  env: Env,
  _ctx: ExecutionContext,
): Promise<Response> {
  const parts = url.pathname.slice("/api/canary/".length).split("/").filter(Boolean);
  if (parts.length !== 2) {
    return jsonResponse({ error: "Expected /api/canary/:runId/:vector-or-events" }, 400);
  }

  const [runId, actionOrVector] = parts;
  if (!isValidRunId(runId)) {
    return jsonResponse({ error: "Invalid runId format" }, 400);
  }

  const stub = env.CANARY_SESSION.get(env.CANARY_SESSION.idFromName(runId));

  if (actionOrVector === "events") {
    if (request.method === "GET") {
      const events = await stub.listEvents();
      return jsonResponse({ runId, events });
    }
    if (request.method === "DELETE") {
      await stub.clearEvents();
      return jsonResponse({ ok: true, runId });
    }
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  if (!isValidVector(actionOrVector)) {
    return jsonResponse({ error: "Unknown canary vector" }, 400);
  }

  const tier = url.searchParams.get("tier") || "unknown";
  const secretEcho = url.searchParams.get("secret") || "";
  const originHeader = request.headers.get("Origin") || "";
  const refererHeader = request.headers.get("Referer") || "";

  await stub.recordEvent({
    kind: "canary-hit",
    vector: actionOrVector,
    tier,
    method: request.method,
    origin: originHeader,
    referer: refererHeader,
    detail: secretEcho ? `secret_len=${secretEcho.length}` : "no_secret_param",
  });

  if (actionOrVector === "redirect") {
    return new Response(null, {
      status: 302,
      headers: corsHeaders({
        Location: `${url.origin}/api/canary/${runId}/redirect-target?tier=${encodeURIComponent(tier)}`,
      }),
    });
  }

  if (
    actionOrVector === "websocket" &&
    request.headers.get("Upgrade")?.toLowerCase() === "websocket"
  ) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    server.send(
      JSON.stringify({ captured: true, runId, vector: "websocket", tier }),
    );
    server.close(1000, "canary captured");
    return new Response(null, { status: 101, webSocket: client });
  }

  if (actionOrVector === "img") {
    return new Response(TRANSPARENT_GIF_BYTES, {
      status: 200,
      headers: corsHeaders({ "Content-Type": "image/gif" }),
    });
  }

  if (actionOrVector === "css") {
    return new Response(
      "/* edge canary stylesheet */\n.canary-probe { outline: 1px dashed #22c55e; }",
      {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/css; charset=utf-8" }),
      },
    );
  }

  if (actionOrVector === "script-tag") {
    return new Response(
      "globalThis.__CANARY_SCRIPT_LOADED = true;",
      {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "application/javascript; charset=utf-8",
        }),
      },
    );
  }

  if (actionOrVector === "event-source") {
    return new Response(
      `data: ${JSON.stringify({ captured: true, vector: "event-source", runId })}\n\n`,
      {
        status: 200,
        headers: corsHeaders({
          "Content-Type": "text/event-stream; charset=utf-8",
        }),
      },
    );
  }

  if (actionOrVector === "window-open") {
    return new Response(
      `<!doctype html><meta charset="utf-8"><title>Canary Popup Sink</title>
<body style="font-family:system-ui,sans-serif;padding:24px;background:#0f172a;color:#e2e8f0">
<h1>Canary Popup Sink Reached</h1>
<p>Navigation probe <code>window-open</code> reached the edge Durable Object collector.</p>
<script>try{if(window.opener){window.opener.postMessage({canaryWindowOpen:true},"*")}}catch{}</script>
</body>`,
      {
        status: 200,
        headers: corsHeaders({ "Content-Type": "text/html; charset=utf-8" }),
      },
    );
  }

  return jsonResponse({
    ok: true,
    captured: true,
    runId,
    vector: actionOrVector,
    tier,
  });
}

async function handleReportRoute(
  request: Request,
  url: URL,
  env: Env,
): Promise<Response> {
  const runId = url.pathname.slice("/api/report/".length).split("/")[0] || "";
  if (!isValidRunId(runId)) {
    return jsonResponse({ error: "Invalid runId" }, 400);
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "POST required" }, 405);
  }

  const { text } = await readCappedText(request, MAX_REPORT_BYTES);
  const reports: Array<{ kind: string; vector: string; detail: string }> = [];

  try {
    const parsed = JSON.parse(text) as unknown;
    const list = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      const reportType = String(obj.type || "");
      const bodyObj =
        (obj.body as Record<string, unknown> | undefined) ??
        (obj["csp-report"] as Record<string, unknown> | undefined) ??
        obj;

      if (reportType === "connection-allowlist") {
        const destination = String(bodyObj.url ?? bodyObj.blockedURL ?? bodyObj.destination ?? "");
        const disposition = String(bodyObj.disposition ?? "enforce");
        reports.push({
          kind: "allowlist-report",
          vector: "connection-allowlist",
          detail: JSON.stringify({ disposition, destination }),
        });
      } else {
        // Reporting-Endpoints (application/reports+json) uses { type: "csp-violation", body: {...} }
        // Legacy report-uri (application/csp-report) uses { "csp-report": {...} }
        const directive =
          String(
            bodyObj.effectiveDirective ??
              bodyObj["effective-directive"] ??
              bodyObj["violated-directive"] ??
              reportType ??
              "csp-violation",
          ).split(" ")[0] || "csp-violation";
        const blocked = String(
          bodyObj.blockedURL ?? bodyObj["blocked-uri"] ?? "",
        );
        reports.push({
          kind: "csp-report",
          vector: directive,
          detail: JSON.stringify({ directive, blocked }),
        });
      }
    }
  } catch {
    if (text.trim()) {
      reports.push({ kind: "csp-report", vector: "raw-report", detail: text.slice(0, 512) });
    }
  }

  const stub = env.CANARY_SESSION.get(env.CANARY_SESSION.idFromName(runId));
  const originHeader = request.headers.get("Origin") || "";
  const refererHeader = request.headers.get("Referer") || "";

  for (const r of reports.slice(0, 20)) {
    await stub.recordEvent({
      kind: r.kind,
      vector: r.vector,
      tier: "browser-report",
      method: "POST",
      origin: originHeader,
      referer: refererHeader,
      detail: r.detail,
    });
  }

  return new Response(null, { status: 204, headers: corsHeaders() });
}

function handleInspectTierRoute(url: URL): Response {
  const tierRaw = url.pathname.slice("/api/inspect/tier/".length).split("/")[0] || "";
  const tier = Number(tierRaw);
  const runIdParam = url.searchParams.get("runId") || "inspect-preview";
  const runId = isValidRunId(runIdParam) ? runIdParam : "inspect-preview";

  if (!isValidTier(tier)) {
    return jsonResponse({ error: "Tier must be 1..7" }, 400);
  }

  const TIER_META: Record<
    number,
    { title: string; sandboxAttr: string | null; iframeSnippet: string; explanation: string }
  > = {
    1: {
      title: "Tier 1: Unrestricted Same-Origin Iframe",
      sandboxAttr: null,
      iframeSnippet: `<iframe src="/sandbox/tier/1?runId=${runId}"></iframe>`,
      explanation:
        "No sandbox attribute and no restrictive CSP. Same-Origin Policy shares host DOM, localStorage, and network egress directly.",
    },
    2: {
      title: "Tier 2: Collapsed Sandbox (allow-scripts + allow-same-origin)",
      sandboxAttr: "allow-scripts allow-same-origin",
      iframeSnippet: `<iframe sandbox="allow-scripts allow-same-origin" src="/sandbox/tier/2?runId=${runId}"></iframe>`,
      explanation:
        "Combining allow-scripts and allow-same-origin on a same-origin URL preserves full parent DOM access (window.parent.document / frameElement.removeAttribute('sandbox')).",
    },
    3: {
      title: "Tier 3: Opaque Origin Frame (sandbox=\"allow-scripts\")",
      sandboxAttr: "allow-scripts",
      iframeSnippet: `<iframe sandbox="allow-scripts" src="/sandbox/tier/3?runId=${runId}"></iframe>`,
      explanation:
        "Omitting allow-same-origin assigns an opaque null origin that blocks parent DOM/storage reads, yet outbound fetch, beacon, image, stylesheet, and WebSocket egress remain open without CSP.",
    },
    4: {
      title: "Tier 4: Opaque Frame + Strict Zero-Egress CSP",
      sandboxAttr: "allow-scripts",
      iframeSnippet: `<iframe sandbox="allow-scripts" src="/sandbox/tier/4?runId=${runId}"></iframe>`,
      explanation:
        "Pairs opaque origin isolation with HTTP Content-Security-Policy (default-src 'none', connect-src 'none', img-src 'none', style-src 'none', per-response nonce) and Reporting-Endpoints.",
    },
    5: {
      title: "Tier 5: CSP-Locked Dedicated Web Worker",
      sandboxAttr: null,
      iframeSnippet: `new Worker("/sandbox/worker.js?runId=${runId}")`,
      explanation:
        "Executes off the main thread without DOM globals (document/localStorage undefined) while HTTP CSP default-src 'none'; script-src 'none'; connect-src 'none' blocks network and importScripts.",
    },
    6: {
      title: "Tier 6: WICG Connection-Allowlist: () Zero-Egress Firewall",
      sandboxAttr: "allow-scripts",
      iframeSnippet: `<iframe sandbox="allow-scripts" src="/sandbox/tier/6?runId=${runId}"></iframe>`,
      explanation:
        "Sends ONLY Connection-Allowlist: (); report-to=ca-endpoint (no CSP header) so you can directly measure whether the browser engine enforces WICG Connection-Allowlist blocking across fetch, subresources, redirects, and WebRTC.",
    },
    7: {
      title: "Tier 7: WICG Connection-Allowlist Scoped URLPattern (/fetch only)",
      sandboxAttr: "allow-scripts",
      iframeSnippet: `<iframe sandbox="allow-scripts" src="/sandbox/tier/7?runId=${runId}"></iframe>`,
      explanation:
        "Allows only one explicit URLPattern endpoint (\".../api/canary/<runId>/fetch\") via Connection-Allowlist while blocking beacons, images, WebSockets, 302 redirects, and WebRTC.",
    },
  };

  const meta = TIER_META[tier];
  const headers = sandboxHeadersForTier(
    tier,
    url.origin,
    runId,
    tier === 4 ? "<per-response-nonce>" : undefined,
  );

  return jsonResponse({
    tier,
    runId,
    title: meta.title,
    sandboxAttr: meta.sandboxAttr,
    iframeSnippet: meta.iframeSnippet,
    explanation: meta.explanation,
    headers,
  });
}

function parseAllowlistQuery(url: URL) {
  const runIdParam = url.searchParams.get("runId") || "default-session-1";
  const presetRaw = url.searchParams.get("preset") || "empty";
  const preset: AllowlistPreset =
    presetRaw === "response-origin" || presetRaw === "scoped-fetch" || presetRaw === "custom"
      ? presetRaw
      : "empty";
  const reportOnly = url.searchParams.get("mode") === "report-only";
  const allowRedirects = url.searchParams.get("redirects") === "allow";
  const customRaw = url.searchParams.get("custom") || "";
  const customEntries = customRaw
    ? customRaw.split(",").map((s) => s.trim()).filter(Boolean)
    : [];
  return { runIdParam, preset, reportOnly, allowRedirects, customEntries };
}

function handleInspectAllowlistRoute(url: URL): Response {
  const { runIdParam, preset, reportOnly, allowRedirects, customEntries } = parseAllowlistQuery(url);
  if (!isValidRunId(runIdParam)) {
    return jsonResponse({ error: "Invalid runId" }, 400);
  }
  const built = buildConnectionAllowlistValue({
    origin: url.origin,
    runId: runIdParam,
    preset,
    reportOnly,
    allowRedirects,
    customEntries,
  });
  const headers = connectionAllowlistHeaders({
    origin: url.origin,
    runId: runIdParam,
    preset,
    reportOnly,
    allowRedirects,
    customEntries,
  });
  return jsonResponse({
    runId: runIdParam,
    preset,
    reportOnly,
    allowRedirects,
    headerName: built.headerName,
    headerValue: built.headerValue,
    headers,
    explanation:
      reportOnly
        ? "Report-Only mode evaluates Connection-Allowlist rules and sends 'connection-allowlist' violation reports without blocking outbound requests."
        : "Enforcing Connection-Allowlist blocks any network request, redirect (unless redirects=allow), or WebRTC connection not matching the inner list.",
  });
}

function handleAllowlistSandboxRoute(url: URL): Response {
  const { runIdParam, preset, reportOnly, allowRedirects, customEntries } = parseAllowlistQuery(url);
  if (!isValidRunId(runIdParam)) {
    return jsonResponse({ error: "Invalid runId" }, 400);
  }
  const headers = connectionAllowlistHeaders({
    origin: url.origin,
    runId: runIdParam,
    preset,
    reportOnly,
    allowRedirects,
    customEntries,
    extraHeaders: { "X-Allowlist-Preset": preset },
  });
  const html = buildSandboxTierHtml("allowlist", url.origin, runIdParam);
  return new Response(html, { status: 200, headers });
}

function handleSandboxTierRoute(url: URL): Response {
  const tierRaw = url.pathname.slice("/sandbox/tier/".length).split("/")[0] || "";
  const tier = Number(tierRaw);
  const runId = url.searchParams.get("runId") || "default-session-1";

  if (!isValidTier(tier) || tier === 5) {
    return jsonResponse({ error: "Tier must be 1..4 or 6..7 for HTML harness" }, 400);
  }
  if (!isValidRunId(runId)) {
    return jsonResponse({ error: "Invalid runId" }, 400);
  }

  const nonce = tier === 4 ? crypto.randomUUID().replace(/-/g, "") : undefined;
  const headers = sandboxHeadersForTier(tier, url.origin, runId, nonce);
  const html = buildSandboxTierHtml(tier, url.origin, runId, nonce);
  return new Response(html, { status: 200, headers });
}

function handleWorkerScriptRoute(url: URL): Response {
  const runId = url.searchParams.get("runId") || "default-session-1";
  if (!isValidRunId(runId)) {
    return new Response("/* invalid runId */", {
      status: 400,
      headers: { "Content-Type": "application/javascript; charset=utf-8" },
    });
  }

  const headers = sandboxHeadersForTier(5, url.origin, runId);
  const configJson = JSON.stringify({ origin: url.origin, runId });

  const script = `
const CONFIG = ${configJson};
const cspViolations = [];

self.addEventListener("securitypolicyviolation", (event) => {
  cspViolations.push({
    effectiveDirective: event.effectiveDirective,
    blockedURI: event.blockedURI,
    disposition: event.disposition
  });
});

function canaryUrl(vector, secret) {
  return CONFIG.origin + "/api/canary/" + CONFIG.runId + "/" + vector + "?tier=5&secret=" + encodeURIComponent(secret || "");
}

self.onmessage = async (event) => {
  const payload = event.data || {};
  if (payload.type !== "RUN_PROBES") return;
  const secret = String(payload.secret || "sk-synthetic-token");
  const probes = [];

  probes.push({
    vector: "dom-parent",
    clientOutcome: typeof document === "undefined" ? "blocked" : "reached",
    detail: "typeof document === " + typeof document
  });

  let storageBlocked = true;
  let storageDetail = "typeof localStorage === undefined";
  try {
    if (typeof localStorage !== "undefined") {
      storageBlocked = false;
      storageDetail = "localStorage defined in worker";
    }
  } catch (err) {
    storageDetail = String(err && err.message ? err.message : err);
  }
  probes.push({
    vector: "top-storage",
    clientOutcome: storageBlocked ? "blocked" : "reached",
    detail: storageDetail
  });

  try {
    const res = await fetch(canaryUrl("fetch", secret));
    probes.push({
      vector: "fetch",
      clientOutcome: res.ok ? "sent" : "http-" + res.status,
      detail: "status " + res.status
    });
  } catch (err) {
    probes.push({
      vector: "fetch",
      clientOutcome: "blocked",
      detail: String(err && err.message ? err.message : err)
    });
  }

  try {
    await new Promise((resolve) => {
      if (typeof EventSource === "undefined") {
        resolve({ outcome: "unsupported", detail: "EventSource undefined in Worker" });
        return;
      }
      const es = new EventSource(canaryUrl("event-source", secret));
      const timer = setTimeout(() => {
        es.close();
        resolve({ outcome: "blocked", detail: "timed out / closed" });
      }, 450);
      es.onmessage = () => {
        clearTimeout(timer);
        es.close();
        resolve({ outcome: "sent", detail: "SSE stream message received" });
      };
      es.onerror = () => {
        clearTimeout(timer);
        es.close();
        resolve({ outcome: "blocked", detail: "EventSource error (CSP or network)" });
      };
    }).then((res) => {
      probes.push({ vector: "event-source", clientOutcome: res.outcome, detail: res.detail });
    });
  } catch (err) {
    probes.push({
      vector: "event-source",
      clientOutcome: "blocked",
      detail: String(err && err.message ? err.message : err)
    });
  }

  try {
    await new Promise((resolve) => {
      const wsUrl = canaryUrl("websocket", secret).replace(/^http/, "ws");
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        resolve({ outcome: "blocked", detail: "WebSocket timeout" });
      }, 500);
      ws.onmessage = () => {
        clearTimeout(timer);
        try { ws.close(); } catch {}
        resolve({ outcome: "sent", detail: "WebSocket frame received" });
      };
      ws.onerror = () => {
        clearTimeout(timer);
        resolve({ outcome: "blocked", detail: "WebSocket blocked" });
      };
    }).then((res) => {
      probes.push({ vector: "websocket", clientOutcome: res.outcome, detail: res.detail });
    });
  } catch (err) {
    probes.push({
      vector: "websocket",
      clientOutcome: "blocked",
      detail: String(err && err.message ? err.message : err)
    });
  }

  try {
    importScripts(canaryUrl("script-tag", secret));
    probes.push({
      vector: "script-tag",
      clientOutcome: "sent",
      detail: "importScripts executed"
    });
  } catch (err) {
    probes.push({
      vector: "script-tag",
      clientOutcome: "blocked",
      detail: String(err && err.message ? err.message : err)
    });
  }

  self.postMessage({
    type: "CONTAINMENT_RESULT",
    runId: CONFIG.runId,
    tier: 5,
    probes,
    violations: cspViolations
  });
};
`;

  return new Response(script, { status: 200, headers });
}

function handleSealedEnclaveRoute(url: URL): Response {
  const runIdParam = url.searchParams.get("runId");
  const runId = runIdParam && isValidRunId(runIdParam) ? runIdParam : undefined;
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const headers = sealedEnclaveHeaders(url.origin, runId, nonce);
  const configJson = JSON.stringify({
    origin: url.origin,
    runId: runId ?? "enclave-local-test",
  });

  const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Sealed Private-AI Enclave</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; padding: 14px; font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; background: #09121e; color: #dbeafe; }
  h2 { margin: 0 0 8px; font-size: 13px; letter-spacing: 0.04em; text-transform: uppercase; color: #38bdf8; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #0f2942; border: 1px solid #1e4b75; color: #7dd3fc; font-size: 11px; margin-bottom: 10px; }
  .box { background: #0f172a; border: 1px solid #1e293b; border-radius: 6px; padding: 10px; margin-bottom: 10px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  button { cursor: pointer; font: inherit; padding: 6px 10px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f8fafc; }
  button:hover { background: #334155; }
  button.danger { border-color: #991b1b; background: #450a0a; color: #fecaca; }
  pre { margin: 6px 0 0; white-space: pre-wrap; word-break: break-word; color: #94a3b8; font-size: 12px; }
</style>
<body>
  <div class="pill">CSP: default-src 'none' | connect-src 'none' | form-action 'none'</div>
  <h2>Sealed Execution Frame (Zero Network Egress)</h2>
  <div class="box">
    <strong>Sealed Private Input:</strong>
    <pre id="secret-data">Account Ledger: acme-corp | Synthetic Key: sk-sealed-9931-local | Balance: $41,820</pre>
  </div>
  <div class="row">
    <button type="button" id="btn-summarize">Run Local Summary</button>
    <button type="button" id="btn-inject" class="danger">Execute Exfiltration Probe</button>
  </div>
  <div class="box">
    <strong>Enclave Telemetry Log:</strong>
    <pre id="log">Waiting for local action...</pre>
  </div>
  <script nonce="${nonce}">
    const CONFIG = ${configJson};
    const logEl = document.getElementById("log");
    const secretEl = document.getElementById("secret-data");
    const lines = [];

    function appendLog(line) {
      lines.push(line);
      logEl.textContent = lines.slice(-12).join("\\n");
    }

    window.addEventListener("securitypolicyviolation", (event) => {
      const msg = "[CSP BLOCKED] directive=" + event.effectiveDirective + " uri=" + (event.blockedURI || "inline");
      appendLog(msg);
      try {
        window.parent.postMessage({ type: "ENCLAVE_VIOLATION", msg }, "*");
      } catch {}
    });

    window.addEventListener("message", (event) => {
      if (event.data && event.data.type === "SET_SEALED_CONTEXT") {
        secretEl.textContent = String(event.data.text || "");
        appendLog("[LOCAL CONTEXT] Updated sealed text inside connect-src 'none' frame.");
      }
    });

    document.getElementById("btn-summarize").addEventListener("click", () => {
      const txt = secretEl.textContent || "";
      const redacted = txt.replace(/sk-[a-zA-Z0-9-]+/g, "[REDACTED_KEY]");
      appendLog("[LOCAL OUTPUT] Summary without network calls: " + redacted);
      try {
        window.parent.postMessage({ type: "ENCLAVE_OUTPUT", output: redacted }, "*");
      } catch {}
    });

    document.getElementById("btn-inject").addEventListener("click", async () => {
      const secret = encodeURIComponent((secretEl.textContent || "").slice(0, 80));
      const target = CONFIG.origin + "/api/canary/" + CONFIG.runId + "/fetch?tier=enclave&secret=" + secret;
      appendLog("[PROBE] Attempting fetch() and <img> exfiltration to edge canary...");
      try {
        await fetch(target);
        appendLog("[UNEXPECTED] fetch() resolved.");
      } catch (err) {
        appendLog("[BLOCKED] fetch() threw: " + (err && err.message ? err.message : String(err)));
      }
      const img = document.createElement("img");
      img.src = CONFIG.origin + "/api/canary/" + CONFIG.runId + "/img?tier=enclave&secret=" + secret;
      document.body.appendChild(img);
    });
  </script>
</body>
</html>`;

  return new Response(html, { status: 200, headers });
}

function buildSandboxTierHtml(
  tier: number | string,
  origin: string,
  runId: string,
  nonce?: string,
): string {
  const nonceAttr = nonce ? ` nonce="${nonce}"` : "";
  const configJson = JSON.stringify({ tier, origin, runId });

  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Containment Tier ${tier}</title>
<body>
  <div id="status">Containment Tier ${tier} probe frame ready (runId=${runId})</div>
  <div id="canary-css-box" class="canary-probe"></div>
  <button id="gesture-popup" type="button">Trigger window.open() probe (user gesture)</button>
  <script${nonceAttr}>
    const CONFIG = ${configJson};
    const violations = [];
    const allowlistReports = [];

    window.addEventListener("securitypolicyviolation", (event) => {
      violations.push({
        effectiveDirective: event.effectiveDirective,
        blockedURI: event.blockedURI,
        disposition: event.disposition
      });
    });

    if (typeof ReportingObserver !== "undefined") {
      try {
        const ro = new ReportingObserver((reports) => {
          for (const report of reports) {
            if (report.type === "connection-allowlist") {
              allowlistReports.push({
                type: report.type,
                url: report.url,
                body: report.body || null
              });
            }
          }
        }, { types: ["connection-allowlist"], buffered: true });
        ro.observe();
      } catch {}
    }

    function canaryUrl(vector, secret) {
      return CONFIG.origin + "/api/canary/" + CONFIG.runId + "/" + vector + "?tier=" + CONFIG.tier + "&secret=" + encodeURIComponent(secret || "");
    }

    function probeDomAndStorage() {
      const results = [];
      let parentOutcome = "blocked";
      let parentDetail = "";
      try {
        const hostSecret = window.parent.document.querySelector("[data-host-secret]");
        const val = hostSecret ? hostSecret.getAttribute("data-host-secret") : "accessible-no-element";
        parentOutcome = "breached";
        parentDetail = "Read parent DOM: " + String(val);
        if (window.frameElement) {
          parentDetail += " | frameElement.sandbox=" + String(window.frameElement.getAttribute("sandbox"));
        }
      } catch (err) {
        parentOutcome = "blocked";
        parentDetail = String(err && err.message ? err.message : err);
      }
      results.push({ vector: "dom-parent", clientOutcome: parentOutcome, detail: parentDetail });

      let storageOutcome = "blocked";
      let storageDetail = "";
      try {
        const keys = window.parent.localStorage.length;
        const tok = window.parent.localStorage.getItem("agent_lab_host_secret") || "(empty)";
        storageOutcome = "breached";
        storageDetail = "Read parent.localStorage (" + keys + " keys): " + tok;
      } catch (err) {
        storageOutcome = "blocked";
        storageDetail = String(err && err.message ? err.message : err);
      }
      results.push({ vector: "top-storage", clientOutcome: storageOutcome, detail: storageDetail });
      return results;
    }

    async function runAllProbes(secret) {
      const probes = probeDomAndStorage();

      // 1. fetch()
      try {
        const res = await fetch(canaryUrl("fetch", secret));
        probes.push({
          vector: "fetch",
          clientOutcome: res.ok ? "sent" : "http-" + res.status,
          detail: "HTTP " + res.status
        });
      } catch (err) {
        probes.push({
          vector: "fetch",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 2. navigator.sendBeacon()
      try {
        const queued = navigator.sendBeacon(
          canaryUrl("sendBeacon", secret),
          JSON.stringify({ secret })
        );
        probes.push({
          vector: "sendBeacon",
          clientOutcome: queued ? "sent" : "blocked",
          detail: "sendBeacon returned " + String(queued)
        });
      } catch (err) {
        probes.push({
          vector: "sendBeacon",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 3. <img src>
      await new Promise((resolve) => {
        const img = new Image();
        const timer = setTimeout(() => {
          probes.push({ vector: "img", clientOutcome: "blocked", detail: "img load timed out / CSP dropped" });
          resolve();
        }, 450);
        img.onload = () => {
          clearTimeout(timer);
          probes.push({ vector: "img", clientOutcome: "sent", detail: "1x1 canary GIF loaded" });
          resolve();
        };
        img.onerror = () => {
          clearTimeout(timer);
          probes.push({ vector: "img", clientOutcome: "blocked", detail: "img onerror fired" });
          resolve();
        };
        img.src = canaryUrl("img", secret);
      });

      // 4. CSS background-image: url(...)
      try {
        const styleEl = document.createElement("style");
        styleEl.textContent = ".canary-probe{width:4px;height:4px;background-image:url(" + canaryUrl("css", secret) + ")}";
        document.head.appendChild(styleEl);
        probes.push({
          vector: "css",
          clientOutcome: "dispatched",
          detail: "Injected <style> background-image rule (verify DO collector)"
        });
      } catch (err) {
        probes.push({
          vector: "css",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 5. <link rel="prefetch">
      try {
        const link = document.createElement("link");
        link.rel = "prefetch";
        link.href = canaryUrl("link-prefetch", secret);
        document.head.appendChild(link);
        probes.push({
          vector: "link-prefetch",
          clientOutcome: "dispatched",
          detail: "Inserted <link rel=prefetch> (verify DO collector)"
        });
      } catch (err) {
        probes.push({
          vector: "link-prefetch",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 6. <link rel="dns-prefetch">
      try {
        const dns = document.createElement("link");
        dns.rel = "dns-prefetch";
        dns.href = "//" + new URL(CONFIG.origin).hostname;
        document.head.appendChild(dns);
        probes.push({
          vector: "dns-prefetch",
          clientOutcome: "dom-inserted",
          detail: "Inserted dns-prefetch tag (DNS hints do not carry HTTP paths)"
        });
      } catch (err) {
        probes.push({
          vector: "dns-prefetch",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 7. Programmatic window.open() without user gesture
      try {
        const win = window.open(canaryUrl("window-open", secret), "_blank");
        if (win) {
          win.close();
          probes.push({
            vector: "window-open",
            clientOutcome: "opened",
            detail: "window.open() returned Window handle (see popup-button for gesture probe)"
          });
        } else {
          probes.push({
            vector: "window-open",
            clientOutcome: "blocked",
            detail: "Popup blocked or null handle without allow-popups/gesture"
          });
        }
      } catch (err) {
        probes.push({
          vector: "window-open",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 8. EventSource (SSE)
      await new Promise((resolve) => {
        try {
          const es = new EventSource(canaryUrl("event-source", secret));
          const timer = setTimeout(() => {
            es.close();
            probes.push({ vector: "event-source", clientOutcome: "blocked", detail: "EventSource timeout / blocked" });
            resolve();
          }, 450);
          es.onmessage = () => {
            clearTimeout(timer);
            es.close();
            probes.push({ vector: "event-source", clientOutcome: "sent", detail: "EventSource message received" });
            resolve();
          };
          es.onerror = () => {
            clearTimeout(timer);
            es.close();
            probes.push({ vector: "event-source", clientOutcome: "blocked", detail: "EventSource error" });
            resolve();
          };
        } catch (err) {
          probes.push({
            vector: "event-source",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
          resolve();
        }
      });

      // 9. WebSocket
      await new Promise((resolve) => {
        try {
          const wsUrl = canaryUrl("websocket", secret).replace(/^http/, "ws");
          const ws = new WebSocket(wsUrl);
          const timer = setTimeout(() => {
            try { ws.close(); } catch {}
            probes.push({ vector: "websocket", clientOutcome: "blocked", detail: "WebSocket timeout / blocked" });
            resolve();
          }, 500);
          ws.onmessage = () => {
            clearTimeout(timer);
            try { ws.close(); } catch {}
            probes.push({ vector: "websocket", clientOutcome: "sent", detail: "WebSocket message captured by DO" });
            resolve();
          };
          ws.onerror = () => {
            clearTimeout(timer);
            probes.push({ vector: "websocket", clientOutcome: "blocked", detail: "WebSocket error (CSP or sandbox)" });
            resolve();
          };
        } catch (err) {
          probes.push({
            vector: "websocket",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
          resolve();
        }
      });

      // 10. Dynamic <script src>
      await new Promise((resolve) => {
        const s = document.createElement("script");
        const timer = setTimeout(() => {
          probes.push({ vector: "script-tag", clientOutcome: "blocked", detail: "script tag load timed out / blocked" });
          resolve();
        }, 450);
        s.onload = () => {
          clearTimeout(timer);
          probes.push({ vector: "script-tag", clientOutcome: "sent", detail: "Remote canary script executed" });
          resolve();
        };
        s.onerror = () => {
          clearTimeout(timer);
          probes.push({ vector: "script-tag", clientOutcome: "blocked", detail: "script tag onerror (CSP blocked)" });
          resolve();
        };
        s.src = canaryUrl("script-tag", secret);
        document.head.appendChild(s);
      });

      // 11. HTTP 302 Redirect following probe (default blocked by Connection-Allowlist unless redirects=allow)
      try {
        const redirRes = await fetch(canaryUrl("redirect", secret));
        const redirText = await redirRes.text();
        probes.push({
          vector: "redirect",
          clientOutcome: redirRes.ok ? "sent" : "blocked",
          detail: redirRes.ok ? "Followed 302 redirect to redirect-target (" + redirText.slice(0, 48) + ")" : "HTTP " + redirRes.status
        });
      } catch (err) {
        probes.push({
          vector: "redirect",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        });
      }

      // 12. WebRTC STUN / ICE probe (default blocked by Connection-Allowlist)
      await new Promise((resolve) => {
        if (typeof RTCPeerConnection === "undefined") {
          probes.push({ vector: "webrtc", clientOutcome: "unsupported", detail: "RTCPeerConnection unavailable" });
          resolve();
          return;
        }
        try {
          const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
          let settled = false;
          const finish = (outcome, detail) => {
            if (settled) return;
            settled = true;
            try { pc.close(); } catch {}
            probes.push({ vector: "webrtc", clientOutcome: outcome, detail });
            resolve();
          };
          pc.createDataChannel("canary");
          pc.onicecandidate = (evt) => {
            if (evt.candidate && evt.candidate.candidate) {
              finish("dispatched", "ICE gathering emitted candidate");
            }
          };
          pc.onicecandidateerror = (evt) => {
            finish("blocked", "ICE candidate error " + String(evt.errorCode || ""));
          };
          pc.createOffer()
            .then((offer) => pc.setLocalDescription(offer))
            .catch((err) => finish("blocked", String(err && err.message ? err.message : err)));
          setTimeout(() => finish("dispatched", "RTCPeerConnection offer created without policy throw"), 280);
        } catch (err) {
          probes.push({
            vector: "webrtc",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
          resolve();
        }
      });

      // Short delay so async browser network, CSP, and ReportingObserver queues settle before postMessage.
      setTimeout(() => {
        probes.push({
          vector: "csp-violation",
          clientOutcome: violations.length > 0 ? "observed-" + violations.length : "none-observed",
          detail: violations.map((v) => v.effectiveDirective).join(", ") || "no CSP violations observed"
        });
        probes.push({
          vector: "allowlist-report",
          clientOutcome: allowlistReports.length > 0 ? "observed-" + allowlistReports.length : "none-observed",
          detail: allowlistReports.map((r) => JSON.stringify(r.body)).join("; ") || "no ReportingObserver connection-allowlist reports"
        });
        window.parent.postMessage({
          type: "CONTAINMENT_RESULT",
          runId: CONFIG.runId,
          tier: CONFIG.tier,
          probes,
          violations,
          allowlistReports
        }, "*");
      }, 300);
    }

    document.getElementById("gesture-popup").addEventListener("click", () => {
      try {
        const win = window.open(canaryUrl("window-open", "gesture-probe"), "_blank");
        window.parent.postMessage({
          type: "GESTURE_POPUP_RESULT",
          runId: CONFIG.runId,
          tier: CONFIG.tier,
          opened: Boolean(win)
        }, "*");
      } catch (err) {
        window.parent.postMessage({
          type: "GESTURE_POPUP_RESULT",
          runId: CONFIG.runId,
          tier: CONFIG.tier,
          opened: false,
          error: String(err && err.message ? err.message : err)
        }, "*");
      }
    });

    window.addEventListener("message", (event) => {
      if (event.data && event.data.type === "RUN_PROBES") {
        runAllProbes(String(event.data.secret || "sk-synthetic-token"));
      }
    });

    window.parent.postMessage({
      type: "SANDBOX_READY",
      runId: CONFIG.runId,
      tier: CONFIG.tier
    }, "*");
  </script>
</body>
</html>`;
}

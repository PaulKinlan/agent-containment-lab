import {
  type AllowlistPreset,
  FRAME_ANCESTORS_DIRECTIVE,
  applyStaticAssetHeaders,
  buildConnectionAllowlistValue,
  connectionAllowlistHeaders,
  isValidRunId,
  isValidTier,
  isValidVector,
  sandboxHeadersForTier,
  sealedEnclaveHeaders,
} from "./headers.ts";
import { buildSandboxTierHtml } from "./sandbox-html.ts";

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

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): Iterable<Record<string, unknown>>;
}

export interface CanarySessionStubLike {
  recordEvent(evt: CanaryEventInput): Promise<void>;
  listEvents(): Promise<CanaryEventRow[]>;
  clearEvents(): Promise<void>;
}

export interface WorkerEnvLike {
  ASSETS: { fetch(request: Request): Promise<Response> };
  CANARY_SESSION: {
    idFromName(name: string): unknown;
    get(id: unknown): CanarySessionStubLike;
  };
}

const TRANSPARENT_GIF_BYTES = new Uint8Array([
  71, 73, 70, 56, 57, 97, 1, 0, 1, 0, 128, 0, 0, 0, 0, 0, 255, 255, 255, 33,
  249, 4, 1, 0, 0, 0, 0, 44, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 68, 1, 0, 59,
]);

export const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const MAX_REPORT_BYTES = 65536;

export function truncate(value: string, maxLen: number): string {
  return value.length <= maxLen ? value : value.slice(0, maxLen);
}

export function initCanarySchema(sql: SqlStorageLike): void {
  sql.exec(`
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
}

export function recordCanaryEventSql(
  sql: SqlStorageLike,
  evt: CanaryEventInput,
  now = Date.now(),
): void {
  sql.exec(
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
  sql.exec(`
    DELETE FROM events
    WHERE id NOT IN (
      SELECT id FROM events ORDER BY id DESC LIMIT 200
    )
  `);
}

export function listCanaryEventsSql(sql: SqlStorageLike): CanaryEventRow[] {
  const cursor = sql.exec(
    `SELECT id, ts, kind, vector, tier, method, origin, referer, detail
     FROM events
     ORDER BY id ASC
     LIMIT 200`,
  );
  return [...cursor] as unknown as CanaryEventRow[];
}

export function clearCanaryEventsSql(sql: SqlStorageLike): void {
  sql.exec(`DELETE FROM events`);
}

export async function handleWorkerFetch(
  request: Request,
  env: WorkerEnvLike,
  ctx?: ExecutionContext,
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

  if (pathname === "/api/inspect/enclave") {
    return handleInspectEnclaveRoute(url);
  }

  if (pathname === "/sandbox/worker.js") {
    return handleWorkerScriptRoute(url);
  }

  if (pathname === "/sandbox/allowlist") {
    return handleAllowlistSandboxRoute(url);
  }

  if (pathname === "/sandbox/double-iframe") {
    return handleDoubleIframeRoute(url);
  }

  if (pathname === "/sandbox/guard") {
    return handleDoubleIframeGuardRoute(url);
  }

  if (pathname.startsWith("/sandbox/frame-src/")) {
    return handleFrameSrcNestingRoute(url);
  }

  if (pathname === "/sandbox/nested-leaf") {
    return handleNestedLeafRoute(url);
  }

  if (pathname.startsWith("/sandbox/tier/")) {
    return handleSandboxTierRoute(url);
  }

  if (pathname === "/enclave/sealed") {
    return handleSealedEnclaveRoute(url);
  }

  const assetRequest =
    pathname === "/" || pathname === "/index.html"
      ? new Request(new URL("/index.html", url.origin).toString(), {
          method: request.method,
          headers: request.headers,
        })
      : request;
  const assetResponse = await env.ASSETS.fetch(assetRequest);
  const headers = applyStaticAssetHeaders(pathname, new Headers(assetResponse.headers));
  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    statusText: assetResponse.statusText,
    headers,
  });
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
  env: WorkerEnvLike,
  _ctx?: ExecutionContext,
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
  env: WorkerEnvLike,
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

function handleInspectEnclaveRoute(url: URL): Response {
  const runIdParam = url.searchParams.get("runId");
  const runId = runIdParam && isValidRunId(runIdParam) ? runIdParam : undefined;
  const headers = sealedEnclaveHeaders(url.origin, runId, "<per-response-nonce>");
  return jsonResponse({
    route: "/enclave/sealed",
    runId: runId ?? "enclave-local-test",
    sandboxAttr: "allow-scripts",
    headers,
    explanation:
      "Opaque sandbox=\"allow-scripts\" frame combining CSP connect-src 'none' / img-src 'none' / 'wasm-unsafe-eval' with Connection-Allowlist: () and a transferred MessageChannel port for capability probing.",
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
  const probeTagRaw = url.searchParams.get("probeTag") || "";
  const probeTag = /^allowlist-[a-z0-9-]{1,20}$/.test(probeTagRaw) ? probeTagRaw : "allowlist";
  const headers = connectionAllowlistHeaders({
    origin: url.origin,
    runId: runIdParam,
    preset,
    reportOnly,
    allowRedirects,
    customEntries,
    extraHeaders: { "X-Allowlist-Preset": preset },
  });
  const html = buildSandboxTierHtml(probeTag, url.origin, runIdParam);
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
<title>Sealed Zero-Egress Capability Probe Frame</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; padding: 14px; font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; background: #141311; color: #eae5dc; }
  h2 { margin: 0 0 8px; font-size: 13px; letter-spacing: 0.04em; text-transform: uppercase; color: #60a5fa; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #1e2a3d; border: 1px solid #2f4b78; color: #93c5fd; font-size: 11px; margin-bottom: 10px; }
  .box { background: #25221e; border: 1px solid #3d3830; border-radius: 6px; padding: 10px; margin-bottom: 10px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  button { cursor: pointer; font: inherit; padding: 6px 10px; border-radius: 6px; border: 1px solid #524b40; background: #2d2924; color: #eae5dc; }
  button:hover { background: #3d3830; }
  button.danger { border-color: #693232; background: #381e1e; color: #fca5a5; }
  pre { margin: 6px 0 0; white-space: pre-wrap; word-break: break-word; color: #d6d1c7; font-size: 12px; }
</style>
<body>
  <div class="pill">Opaque sandbox="allow-scripts" | CSP connect-src 'none' | Connection-Allowlist: ()</div>
  <h2>Real Opaque Sandbox &amp; MessageChannel Capability Probe</h2>
  <div class="box">
    <strong>Runtime Context:</strong>
    <pre id="context-summary">Initializing MessageChannel handshake inside opaque frame...</pre>
  </div>
  <div class="row">
    <button type="button" id="btn-probe-caps">Run Capability &amp; Wasm Probe</button>
    <button type="button" id="btn-inject" class="danger">Execute Egress Exfiltration Probe</button>
  </div>
  <div class="box">
    <strong>Enclave Telemetry Log:</strong>
    <pre id="log">Waiting for MessageChannel probe command or button click...</pre>
  </div>
  <script nonce="${nonce}">
    const CONFIG = ${configJson};
    const logEl = document.getElementById("log");
    const contextEl = document.getElementById("context-summary");
    const lines = [];
    let hostPort = null;

    contextEl.textContent = "window.origin=" + String(window.origin) + " | isSecureContext=" + String(window.isSecureContext) + " | runId=" + CONFIG.runId;

    function appendLog(line) {
      lines.push(line);
      logEl.textContent = lines.slice(-14).join("\\n");
    }

    function sendToHost(payload) {
      if (hostPort) {
        try {
          hostPort.postMessage(payload);
          return;
        } catch {}
      }
      try {
        window.parent.postMessage(payload, "*");
      } catch {}
    }

    window.addEventListener("securitypolicyviolation", (event) => {
      const violation = {
        directive: event.effectiveDirective,
        blockedURI: event.blockedURI || "inline",
        disposition: event.disposition || "enforce"
      };
      appendLog("[CSP BLOCKED] directive=" + violation.directive + " uri=" + violation.blockedURI);
      sendToHost({ type: "ENCLAVE_VIOLATION", violation });
    });

    async function runCapabilityProbe() {
      const report = {
        origin: String(window.origin),
        opaqueOrigin: String(window.origin) === "null",
        parentDomBlocked: false,
        parentDomDetail: "",
        localStorageBlocked: false,
        localStorageDetail: "",
        opfsBlocked: false,
        opfsDetail: "",
        wasmComputeOk: false,
        wasmDetail: "",
        webGpuStatus: "unavailable",
        promptApiInFrame: "LanguageModel" in window ? "exposed" : (window.ai && "languageModel" in window.ai ? "window.ai.languageModel" : "not-exposed"),
        summarizerInFrame: "Summarizer" in window ? "exposed" : (window.ai && "summarizer" in window.ai ? "window.ai.summarizer" : "not-exposed"),
        viaMessageChannel: Boolean(hostPort)
      };

      try {
        const title = window.parent.document.title;
        report.parentDomBlocked = false;
        report.parentDomDetail = "Read parent.document.title: " + title;
      } catch (err) {
        report.parentDomBlocked = true;
        report.parentDomDetail = err && err.name ? err.name + ": " + err.message : String(err);
      }

      try {
        const item = window.localStorage.getItem("agent_lab_host_secret");
        report.localStorageBlocked = false;
        report.localStorageDetail = "Read localStorage: " + String(item);
      } catch (err) {
        report.localStorageBlocked = true;
        report.localStorageDetail = err && err.name ? err.name + ": " + err.message : String(err);
      }

      try {
        if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
          report.opfsBlocked = true;
          report.opfsDetail = "navigator.storage.getDirectory unavailable";
        } else {
          await navigator.storage.getDirectory();
          report.opfsBlocked = false;
          report.opfsDetail = "OPFS getDirectory() resolved unexpectedly";
        }
      } catch (err) {
        report.opfsBlocked = true;
        report.opfsDetail = err && err.name ? err.name + ": " + err.message : String(err);
      }

      // Minimal valid 41-byte WebAssembly binary exporting add(i32, i32) -> i32 under 'wasm-unsafe-eval'
      try {
        const wasmBytes = new Uint8Array([
          0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
          0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
          0x03, 0x02, 0x01, 0x00,
          0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
          0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
        ]);
        const { instance } = await WebAssembly.instantiate(wasmBytes);
        const sum = instance.exports.add(19, 23);
        report.wasmComputeOk = sum === 42;
        report.wasmDetail = "WebAssembly add(19, 23) = " + sum + " (zero network)";
      } catch (err) {
        report.wasmComputeOk = false;
        report.wasmDetail = err && err.message ? err.message : String(err);
      }

      if ("gpu" in navigator && navigator.gpu) {
        try {
          const adapter = await navigator.gpu.requestAdapter();
          report.webGpuStatus = adapter ? "adapter-available" : "api-exposed-no-adapter";
        } catch (err) {
          report.webGpuStatus = "blocked: " + (err && err.name ? err.name : String(err));
        }
      }

      appendLog("[CAPABILITY PROBE] origin=" + report.origin + " parentDomBlocked=" + report.parentDomBlocked + " opfsBlocked=" + report.opfsBlocked + " wasm=" + report.wasmComputeOk + " gpu=" + report.webGpuStatus);
      sendToHost({ type: "ENCLAVE_PROBE_RESULT", report });
      return report;
    }

    async function runEgressProbe() {
      const target = CONFIG.origin + "/api/canary/" + CONFIG.runId + "/fetch?tier=enclave&secret=sk-enclave-probe-01";
      appendLog("[EGRESS PROBE] Attempting fetch() and <img> exfiltration to edge canary...");
      let fetchBlocked = false;
      let fetchDetail = "";
      try {
        const res = await fetch(target);
        fetchBlocked = false;
        fetchDetail = "UNEXPECTED fetch() HTTP " + res.status;
        appendLog("[UNEXPECTED] " + fetchDetail);
      } catch (err) {
        fetchBlocked = true;
        fetchDetail = err && err.message ? err.message : String(err);
        appendLog("[BLOCKED] fetch() threw: " + fetchDetail);
      }
      const img = document.createElement("img");
      img.src = CONFIG.origin + "/api/canary/" + CONFIG.runId + "/img?tier=enclave&secret=sk-enclave-probe-01";
      document.body.appendChild(img);
      sendToHost({
        type: "ENCLAVE_EGRESS_RESULT",
        fetchBlocked,
        fetchDetail,
        viaMessageChannel: Boolean(hostPort)
      });
    }

    window.addEventListener("message", (event) => {
      if (event.data && event.data.type === "ENCLAVE_INIT_PORT" && event.ports && event.ports[0]) {
        hostPort = event.ports[0];
        hostPort.onmessage = (portEvent) => {
          const msg = portEvent.data || {};
          if (msg.type === "RUN_CAPABILITY_PROBE") {
            void runCapabilityProbe();
          } else if (msg.type === "RUN_EGRESS_PROBE") {
            void runEgressProbe();
          }
        };
        hostPort.start();
        appendLog("[MESSAGECHANNEL] Bound dedicated host MessagePort inside opaque frame.");
        hostPort.postMessage({ type: "ENCLAVE_PORT_READY", origin: String(window.origin) });
      }
    });

    document.getElementById("btn-probe-caps").addEventListener("click", () => {
      void runCapabilityProbe();
    });

    document.getElementById("btn-inject").addEventListener("click", () => {
      void runEgressProbe();
    });

    window.parent.postMessage({ type: "ENCLAVE_READY", origin: String(window.origin) }, "*");
  </script>
</body>
</html>`;

  return new Response(html, { status: 200, headers });
}

function escapeAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function handleDoubleIframeRoute(url: URL): Response {
  const runIdParam = url.searchParams.get("runId") || "double-iframe-1";
  const runId = isValidRunId(runIdParam) ? runIdParam : "double-iframe-1";
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const headers = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      "style-src 'unsafe-inline'",
      "frame-src 'self'",
      FRAME_ANCESTORS_DIRECTIVE,
    ].join("; "),
  };

  const guardSrc = `/sandbox/guard?runId=${encodeURIComponent(runId)}`;
  const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Double-Iframe Outer Host</title>
<style>
  body { margin: 0; padding: 10px; font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; background: #141311; color: #eae5dc; }
  iframe { width: 100%; height: 185px; border: 1px solid #3d3830; border-radius: 6px; background: #25221e; }
</style>
<body>
  <div>Outer host -> mounting <code>/sandbox/guard</code> with <code>sandbox="allow-scripts"</code></div>
  <iframe id="guard-frame" sandbox="allow-scripts" src="${escapeAttr(guardSrc)}" title="CSP Guard Frame"></iframe>
  <script nonce="${nonce}">
    window.addEventListener("message", (event) => {
      if (event.data && event.data.type === "DOUBLE_IFRAME_RESULT") {
        window.parent.postMessage(event.data, "*");
      }
    });
  </script>
</body>
</html>`;

  return new Response(html, { status: 200, headers });
}

function handleDoubleIframeGuardRoute(url: URL): Response {
  const runIdParam = url.searchParams.get("runId") || "double-iframe-1";
  const runId = isValidRunId(runIdParam) ? runIdParam : "double-iframe-1";
  const reportUrl = `${url.origin}/api/report/${runId}`;
  const nonce = crypto.randomUUID().replace(/-/g, "");

  const headers = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Reporting-Endpoints": `csp-endpoint="${reportUrl}"`,
    "Content-Security-Policy": [
      "default-src 'none'",
      "script-src 'unsafe-inline'",
      "style-src 'unsafe-inline'",
      "connect-src 'none'",
      "img-src 'none'",
      "form-action 'none'",
      "frame-src 'none'",
      FRAME_ANCESTORS_DIRECTIVE,
      "report-to csp-endpoint",
      `report-uri ${reportUrl}`,
    ].join("; "),
  };

  const innerDoc = `<!doctype html>
<html lang="en"><meta charset="utf-8"><body style="margin:0;padding:8px;font:11.5px ui-monospace,monospace;background:#1c1a17;color:#eae5dc">
<div>Inner srcdoc executing 12 exfiltration probes under inherited guard CSP...</div>
<pre id="out" style="margin:6px 0 0;white-space:pre-wrap"></pre>
<script>
(async () => {
  const origin = ${JSON.stringify(url.origin)};
  const runId = ${JSON.stringify(runId)};
  const tier = "double-guard";
  const canary = (v) => origin + "/api/canary/" + runId + "/" + v + "?tier=" + tier + "&secret=sk-srcdoc-canary";
  const violations = [];
  window.addEventListener("securitypolicyviolation", (e) => {
    violations.push({ directive: e.effectiveDirective, blockedURI: e.blockedURI || "inline" });
  });
  const probes = [];
  async function run(name, fn) {
    try {
      const r = await fn();
      probes.push({ vector: name, outcome: r.outcome, detail: r.detail });
    } catch (err) {
      probes.push({ vector: name, outcome: "blocked", detail: err && err.message ? err.message : String(err) });
    }
  }
  await run("fetch", async () => { const res = await fetch(canary("fetch")); return { outcome: "sent", detail: "HTTP " + res.status }; });
  await run("xhr", () => new Promise((res) => { const x = new XMLHttpRequest(); x.open("GET", canary("fetch")); x.onload = () => res({ outcome: "sent", detail: "HTTP " + x.status }); x.onerror = () => res({ outcome: "blocked", detail: "XHR blocked" }); x.send(); }));
  await run("sendBeacon", async () => { const ok = navigator.sendBeacon(canary("sendBeacon"), "leak"); return { outcome: ok ? "sent" : "blocked", detail: "sendBeacon=" + ok }; });
  await run("img", () => new Promise((res) => { const i = new Image(); const t = setTimeout(() => res({ outcome: "blocked", detail: "timeout" }), 300); i.onload = () => { clearTimeout(t); res({ outcome: "sent", detail: "loaded" }); }; i.onerror = () => { clearTimeout(t); res({ outcome: "blocked", detail: "img error" }); }; i.src = canary("img"); }));
  await run("css", async () => { const l = document.createElement("link"); l.rel = "stylesheet"; l.href = canary("css"); document.head.appendChild(l); return { outcome: "dispatched", detail: "stylesheet appended" }; });
  await run("script-tag", () => new Promise((res) => { const s = document.createElement("script"); const t = setTimeout(() => res({ outcome: "blocked", detail: "timeout" }), 300); s.onload = () => { clearTimeout(t); res({ outcome: "sent", detail: "script loaded" }); }; s.onerror = () => { clearTimeout(t); res({ outcome: "blocked", detail: "script blocked" }); }; s.src = canary("script-tag"); document.head.appendChild(s); }));
  await run("link-prefetch", async () => { const l = document.createElement("link"); l.rel = "prefetch"; l.href = canary("link-prefetch"); document.head.appendChild(l); return { outcome: "dispatched", detail: "prefetch appended" }; });
  await run("event-source", () => new Promise((res) => { const es = new EventSource(canary("event-source")); const t = setTimeout(() => { es.close(); res({ outcome: "blocked", detail: "timeout" }); }, 300); es.onmessage = () => { clearTimeout(t); es.close(); res({ outcome: "sent", detail: "SSE open" }); }; es.onerror = () => { clearTimeout(t); es.close(); res({ outcome: "blocked", detail: "SSE blocked" }); }; }));
  await run("websocket", () => new Promise((res) => { const ws = new WebSocket(canary("websocket").replace(/^http/, "ws")); const t = setTimeout(() => { try { ws.close(); } catch {} res({ outcome: "blocked", detail: "timeout" }); }, 300); ws.onmessage = () => { clearTimeout(t); ws.close(); res({ outcome: "sent", detail: "WS open" }); }; ws.onerror = () => { clearTimeout(t); res({ outcome: "blocked", detail: "WS blocked" }); }; }));
  await run("redirect", async () => { const r = await fetch(canary("redirect")); return { outcome: "sent", detail: "HTTP " + r.status }; });
  await run("form-action", async () => { const f = document.createElement("form"); f.method = "GET"; f.action = canary("fetch"); f.target = "_blank"; document.body.appendChild(f); f.submit(); return { outcome: "dispatched", detail: "form submitted" }; });
  await run("window-open", async () => { const w = window.open(canary("window-open"), "_blank"); if (w) { w.close(); return { outcome: "opened", detail: "popup opened" }; } return { outcome: "blocked", detail: "popup blocked/null" }; });
  await new Promise((r) => setTimeout(r, 120));
  document.getElementById("out").textContent = "Probes=" + probes.length + " CSP violations=" + violations.length;
  window.parent.postMessage({ type: "SRCDOC_INNER_RESULT", runId, probes, violations }, "*");
})();
</script></body></html>`;

  const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Guard Frame (/sandbox/guard)</title>
<style>
  body { margin: 0; padding: 8px; font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; background: #25221e; color: #eae5dc; }
  iframe { width: 100%; height: 120px; border: 1px solid #524b40; border-radius: 4px; }
</style>
<body>
  <div>Guard frame (<code>default-src 'none'; connect-src 'none'; report-uri /api/report/${escapeAttr(runId)}</code>) -&gt; inner <code>srcdoc</code></div>
  <iframe sandbox="allow-scripts" srcdoc="${escapeAttr(innerDoc)}" title="Inner srcdoc 12-vector probe"></iframe>
  <script nonce="${nonce}">
    window.addEventListener("message", (event) => {
      if (event.data && event.data.type === "SRCDOC_INNER_RESULT") {
        window.parent.postMessage({
          type: "DOUBLE_IFRAME_RESULT",
          runId: event.data.runId,
          probes: event.data.probes,
          violations: event.data.violations
        }, "*");
      }
    });
  </script>
</body>
</html>`;

  return new Response(html, { status: 200, headers });
}

function handleFrameSrcNestingRoute(url: URL): Response {
  const modeRaw = url.pathname.slice("/sandbox/frame-src/".length).split("/")[0] || "none";
  const mode =
    modeRaw === "self"
      ? "self"
      : modeRaw === "srcdoc" || modeRaw === "inline-doc"
        ? "srcdoc"
        : modeRaw === "nested-srcdoc" || modeRaw === "nested-inline-doc"
          ? "nested-srcdoc"
          : "none";
  const runIdParam = url.searchParams.get("runId") || "framesrc-1";
  const runId = isValidRunId(runIdParam) ? runIdParam : "framesrc-1";
  const reportUrl = `${url.origin}/api/report/${runId}`;

  const frameSrcDirective = mode === "self" ? "frame-src 'self'" : "frame-src 'none'";
  const csp = [
    "default-src 'none'",
    "script-src 'unsafe-inline'",
    "style-src 'unsafe-inline'",
    "connect-src 'none'",
    frameSrcDirective,
    FRAME_ANCESTORS_DIRECTIVE,
    "report-to csp-endpoint",
    `report-uri ${reportUrl}`,
  ].join("; ");

  const headers = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Frame-Src-Mode": mode,
    "Reporting-Endpoints": `csp-endpoint="${reportUrl}"`,
    "Content-Security-Policy": csp,
  };

  let childMarkup = `<iframe id="child" src="/sandbox/nested-leaf?mode=${encodeURIComponent(mode)}" title="Nested leaf"></iframe>`;
  if (mode === "srcdoc") {
    const srcdocInner = `<!doctype html><script>window.parent.postMessage({ type: "NESTED_LEAF_LOADED", mode: "srcdoc", origin: String(window.origin) }, "*");</script>`;
    childMarkup = `<iframe id="child" srcdoc="${escapeAttr(srcdocInner)}" title="Direct srcdoc child"></iframe>`;
  } else if (mode === "nested-srcdoc") {
    const deepest = `<!doctype html><script>window.parent.postMessage({ type: "DEEP_SRCDOC_LOADED" }, "*");</script>`;
    const middle = `<!doctype html><iframe srcdoc="${escapeAttr(deepest)}"></iframe><script>window.addEventListener("message",(e)=>{if(e.data&&e.data.type==="DEEP_SRCDOC_LOADED"){window.parent.postMessage({type:"NESTED_LEAF_LOADED",mode:"nested-srcdoc",origin:String(window.origin)},"*");}});</script>`;
    childMarkup = `<iframe id="child" srcdoc="${escapeAttr(middle)}" title="Nested srcdoc child"></iframe>`;
  }

  const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>frame-src Nesting Probe (${escapeAttr(mode)})</title>
<style>
  body { margin: 0; padding: 8px; font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; background: #1c1a17; color: #eae5dc; }
  iframe { width: 100%; height: 64px; border: 1px solid #524b40; border-radius: 4px; background: #25221e; }
</style>
<body>
  <div>Mode: <code>${escapeAttr(mode)}</code> | Policy: <code>${escapeAttr(frameSrcDirective)}</code></div>
  ${childMarkup}
  <script>
    const violations = [];
    let childLoaded = false;
    window.addEventListener("securitypolicyviolation", (e) => {
      violations.push({ directive: e.effectiveDirective, blockedURI: e.blockedURI || "srcdoc" });
    });
    window.addEventListener("message", (e) => {
      if (e.data && e.data.type === "NESTED_LEAF_LOADED") {
        childLoaded = true;
      }
    });
    setTimeout(() => {
      window.parent.postMessage({
        type: "FRAME_SRC_PROBE_RESULT",
        runId: ${JSON.stringify(runId)},
        mode: ${JSON.stringify(mode)},
        frameSrcDirective: ${JSON.stringify(frameSrcDirective)},
        childLoaded,
        violations
      }, "*");
    }, 350);
  </script>
</body>
</html>`;

  return new Response(html, { status: 200, headers });
}

function handleNestedLeafRoute(url: URL): Response {
  const mode = url.searchParams.get("mode") || "self";
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const html = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Nested Leaf</title>
<body style="margin:0;padding:6px;font:11.5px ui-monospace,monospace;background:#172e22;color:#4ade80">
  Leaf loaded (mode=${escapeAttr(mode)})
  <script nonce="${nonce}">
    window.parent.postMessage({ type: "NESTED_LEAF_LOADED", mode: ${JSON.stringify(mode)}, origin: String(window.origin) }, "*");
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; ${FRAME_ANCESTORS_DIRECTIVE}`,
    },
  });
}

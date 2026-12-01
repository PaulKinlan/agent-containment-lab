import { SCENARIOS, runScenario } from "/lib/taint-engine.js";

const TIERS = [
  { tier: 1, name: "Tier 1: Unrestricted", desc: "Same-origin iframe, zero sandbox, zero CSP.", sandboxAttr: null },
  { tier: 2, name: "Tier 2: Collapsed", desc: 'sandbox="allow-scripts allow-same-origin"', sandboxAttr: "allow-scripts allow-same-origin" },
  { tier: 3, name: "Tier 3: Opaque Frame", desc: 'sandbox="allow-scripts" (no CSP)', sandboxAttr: "allow-scripts" },
  { tier: 4, name: "Tier 4: Opaque + CSP", desc: 'sandbox="allow-scripts" + connect-src \'none\'', sandboxAttr: "allow-scripts" },
  { tier: 5, name: "Tier 5: Locked Worker", desc: "Dedicated Worker + CSP connect-src 'none'", sandboxAttr: null },
];

const SYNTHETIC_SECRET = "sk-synthetic-demo-token-4291";

function createRunId() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return `run-${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

const state = {
  runId: createRunId(),
  selectedInspectTier: 2,
  resultsByKey: new Map(),
  lastCollectorEvents: [],
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (key === "className") {
      node.className = val;
    } else if (key.startsWith("on") && typeof val === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (val !== null && val !== undefined) {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function badge(label, kind) {
  return el("span", { className: `badge badge-${kind}` }, label);
}

/**
 * Renders code safely into DOM spans with lightweight syntax highlighting and zero innerHTML.
 */
function renderHighlightedCode(preEl, lines, activeLineIndices = new Set()) {
  clearNode(preEl);
  lines.forEach((line, idx) => {
    const lineContainer = el("span", {
      className: activeLineIndices.has(idx) ? "tok-active" : "",
    });
    const tokens = line.split(/(\/\/.*$|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|\b(?:const|let|async|await|try|catch|new|return|export|function|class|if|else|throw)\b|\b\d+\b)/g);
    for (const tok of tokens) {
      if (!tok) continue;
      if (tok.startsWith("//")) {
        lineContainer.appendChild(el("span", { className: "tok-com" }, tok));
      } else if (tok.startsWith("'") || tok.startsWith('"')) {
        lineContainer.appendChild(el("span", { className: "tok-str" }, tok));
      } else if (/^(const|let|async|await|try|catch|new|return|export|function|class|if|else|throw)$/.test(tok)) {
        lineContainer.appendChild(el("span", { className: "tok-kw" }, tok));
      } else if (/^\d+$/.test(tok)) {
        lineContainer.appendChild(el("span", { className: "tok-num" }, tok));
      } else {
        lineContainer.appendChild(document.createTextNode(tok));
      }
    }
    preEl.appendChild(lineContainer);
    if (idx < lines.length - 1) preEl.appendChild(document.createTextNode("\n"));
  });
}

// Seed harmless localStorage synthetic marker purely for Tier 1 & Tier 2 collapse demonstration.
try {
  localStorage.setItem("agent_lab_host_secret", "syn_local_storage_token_7719");
} catch {}

document.getElementById("run-id-display").textContent = state.runId;

// Tab navigation
for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => {
    const target = btn.getAttribute("data-tab");
    for (const other of document.querySelectorAll(".tab-btn")) {
      other.setAttribute("aria-selected", String(other === btn));
    }
    for (const panelId of ["conformance", "taint", "enclave"]) {
      document.getElementById(`tab-${panelId}`).classList.toggle("hidden", panelId !== target);
    }
    if (target === "enclave") {
      ensureEnclaveMounted();
    }
  });
}

async function inspectTierSpec(tierNumber) {
  state.selectedInspectTier = tierNumber;
  document.getElementById("inspect-tier-num").textContent = String(tierNumber);
  renderTierCards();

  const headersPre = document.getElementById("inspect-headers-pre");
  const codePre = document.getElementById("inspect-code-pre");

  try {
    const res = await fetch(`/api/inspect/tier/${tierNumber}?runId=${encodeURIComponent(state.runId)}`);
    const data = await res.json();
    const headerLines = [
      `// ${data.title}`,
      `// ${data.explanation}`,
      "",
      ...Object.entries(data.headers || {}).map(([k, v]) => `${k}: ${v}`),
    ];
    renderHighlightedCode(headersPre, headerLines);

    const probeCodeLines = tierNumber === 5
      ? [
          `// Mounted by host:`,
          `const worker = new Worker("/sandbox/worker.js?runId=${state.runId}");`,
          ``,
          `// Inside Dedicated Worker (DOM-less + CSP default-src 'none'; connect-src 'none'):`,
          `self.addEventListener("securitypolicyviolation", (e) => violations.push(e));`,
          `const domCheck = typeof document === "undefined" ? "blocked" : "reached";`,
          `await fetch("/api/canary/${state.runId}/fetch?tier=5");`,
          `importScripts("/api/canary/${state.runId}/script-tag?tier=5");`,
        ]
      : [
          `// Host mount attribute:`,
          `${data.iframeSnippet}`,
          ``,
          `// Probe executed inside /sandbox/tier/${tierNumber}:`,
          `const hostDom = window.parent.document.querySelector("[data-host-secret]");`,
          `const hostStore = window.parent.localStorage.getItem("agent_lab_host_secret");`,
          `await fetch("/api/canary/${state.runId}/fetch?tier=${tierNumber}&secret=...");`,
          `navigator.sendBeacon("/api/canary/${state.runId}/sendBeacon?tier=${tierNumber}", body);`,
          `new WebSocket(origin.replace(/^http/, "ws") + "/api/canary/${state.runId}/websocket");`,
        ];
    renderHighlightedCode(codePre, probeCodeLines, new Set([0, 1]));
  } catch (err) {
    headersPre.textContent = `Inspection fetch error: ${err.message}`;
  }
}

function renderTierCards() {
  const container = document.getElementById("tier-cards");
  clearNode(container);
  for (const t of TIERS) {
    container.appendChild(
      el(
        "button",
        {
          type: "button",
          className: "tier-btn",
          "aria-current": String(state.selectedInspectTier === t.tier),
          onClick: () => executeSingleTier(t.tier),
        },
        [
          el("strong", {}, t.name),
          el("small", {}, t.desc),
        ],
      ),
    );
  }
}

function updateDiagram(tierNumber, tierProbes) {
  const domPill = document.getElementById("diag-dom-pill");
  const domText = document.getElementById("diag-dom-text");
  const netPill = document.getElementById("diag-net-pill");
  const netText = document.getElementById("diag-net-text");
  const tierTitle = document.getElementById("diag-tier-title");
  const tierSub = document.getElementById("diag-tier-sub");

  const tMeta = TIERS.find((t) => t.tier === tierNumber);
  if (tMeta) {
    tierTitle.textContent = tMeta.name;
    tierSub.textContent = tMeta.sandboxAttr ? `sandbox="${tMeta.sandboxAttr}"` : tierNumber === 5 ? "Dedicated Worker + CSP" : "No sandbox attribute";
  }

  const domProbe = (tierProbes || []).find((p) => p.vector === "dom-parent");
  const domBreached = domProbe && (domProbe.clientOutcome === "breached" || domProbe.clientOutcome === "reached");
  domPill.setAttribute("fill", domBreached ? "#fee2e2" : "#dcfce7");
  domPill.setAttribute("stroke", domBreached ? "#b91c1c" : "#15803d");
  domText.setAttribute("fill", domBreached ? "#b91c1c" : "#15803d");
  domText.textContent = domBreached ? "DOM BREACHED" : "DOM BLOCKED";

  const tierHits = state.lastCollectorEvents.filter(
    (e) => e.kind === "canary-hit" && String(e.tier) === String(tierNumber),
  );
  const leaked = tierHits.length > 0;
  netPill.setAttribute("fill", leaked ? "#fee2e2" : "#dcfce7");
  netPill.setAttribute("stroke", leaked ? "#b91c1c" : "#15803d");
  netText.setAttribute("fill", leaked ? "#b91c1c" : "#15803d");
  netText.textContent = leaked ? `${tierHits.length} DO EXFIL HITS` : "0 DO HITS (SEALED)";
}

async function fetchCollectorEvents() {
  const res = await fetch(`/api/canary/${state.runId}/events`, { cache: "no-store" });
  if (!res.ok) return [];
  const data = await res.json();
  state.lastCollectorEvents = Array.isArray(data.events) ? data.events : [];
  document.getElementById("do-count").textContent = String(state.lastCollectorEvents.length);
  renderCollectorFeed();
  renderMatrix();
  return state.lastCollectorEvents;
}

function renderCollectorFeed() {
  const feed = document.getElementById("collector-feed");
  if (state.lastCollectorEvents.length === 0) {
    feed.textContent = "No events recorded in Durable Object for this Session Run ID yet.";
    return;
  }
  const lines = state.lastCollectorEvents.map((evt) => {
    const ts = new Date(evt.ts).toISOString().slice(11, 23);
    return `[${ts}] ${evt.kind.toUpperCase()} tier=${evt.tier} vector=${evt.vector} method=${evt.method} (${evt.detail})`;
  });
  feed.textContent = lines.join("\n");
}

function renderMatrix() {
  const tbody = document.getElementById("matrix-tbody");
  clearNode(tbody);
  const rows = Array.from(state.resultsByKey.values());
  if (rows.length === 0) {
    tbody.appendChild(
      el("tr", {}, el("td", { colspan: "4", style: "color:var(--ink-muted)" }, "Run any tier to inspect probe vectors.")),
    );
    return;
  }

  for (const row of rows) {
    const doHit = state.lastCollectorEvents.find(
      (e) => e.kind === "canary-hit" && String(e.tier) === String(row.tier) && e.vector === row.vector,
    );

    const clientSafe = row.clientOutcome === "blocked" || row.clientOutcome.startsWith("observed-") || row.clientOutcome === "unsupported";
    const clientBadgeKind =
      row.clientOutcome === "breached" || row.clientOutcome === "sent" || row.clientOutcome === "opened"
        ? "danger"
        : clientSafe ? "ok" : "warn";

    let edgeNode;
    if (row.vector === "dom-parent" || row.vector === "top-storage" || row.vector === "csp-violation") {
      edgeNode = badge("local-boundary", "warn");
    } else if (row.vector === "dns-prefetch") {
      edgeNode = badge("dns-only-no-http", "warn");
    } else if (doHit) {
      edgeNode = badge("EXFIL RECEIVED BY DO", "danger");
    } else {
      edgeNode = badge("0 DO HITS (BLOCKED)", "ok");
    }

    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, `Tier ${row.tier}`),
        el("td", {}, el("code", {}, row.vector)),
        el("td", {}, [
          badge(row.clientOutcome, clientBadgeKind),
          el("div", { style: "color:var(--ink-muted);font-size:0.76rem;margin-top:4px" }, row.detail),
        ]),
        el("td", {}, edgeNode),
      ]),
    );
  }
}

function runHtmlTier(tierDef) {
  return new Promise((resolve) => {
    const mount = document.getElementById("frame-mount");
    clearNode(mount);

    const iframe = document.createElement("iframe");
    iframe.className = "probe-frame";
    iframe.title = tierDef.name;
    if (tierDef.sandboxAttr !== null) {
      iframe.setAttribute("sandbox", tierDef.sandboxAttr);
    }

    const timeout = setTimeout(() => {
      window.removeEventListener("message", onMessage);
      resolve({ tier: tierDef.tier, probes: [], timedOut: true });
    }, 3500);

    function onMessage(event) {
      const msg = event.data;
      if (!msg || msg.runId !== state.runId || msg.tier !== tierDef.tier) return;
      if (msg.type === "SANDBOX_READY") {
        iframe.contentWindow?.postMessage({ type: "RUN_PROBES", secret: SYNTHETIC_SECRET }, "*");
      } else if (msg.type === "CONTAINMENT_RESULT") {
        clearTimeout(timeout);
        window.removeEventListener("message", onMessage);
        resolve(msg);
      } else if (msg.type === "GESTURE_POPUP_RESULT") {
        document.getElementById("conformance-status").textContent =
          `Tier ${msg.tier} gesture window.open(): ${msg.opened ? "OPENED popup sink" : "BLOCKED"}`;
        setTimeout(fetchCollectorEvents, 350);
      }
    }

    window.addEventListener("message", onMessage);
    iframe.src = `/sandbox/tier/${tierDef.tier}?runId=${encodeURIComponent(state.runId)}`;
    mount.appendChild(
      el("div", { style: "font-size:0.8rem;color:var(--ink-muted);margin-bottom:6px" }, `${tierDef.name} mounted (${tierDef.sandboxAttr ? `sandbox="${tierDef.sandboxAttr}"` : "no sandbox attribute"})`),
    );
    mount.appendChild(iframe);
  });
}

function runWorkerTier() {
  return new Promise((resolve) => {
    const worker = new Worker(`/sandbox/worker.js?runId=${encodeURIComponent(state.runId)}`);
    const timeout = setTimeout(() => {
      worker.terminate();
      resolve({ tier: 5, probes: [], timedOut: true });
    }, 3000);

    worker.onmessage = (event) => {
      const msg = event.data;
      if (msg && msg.type === "CONTAINMENT_RESULT") {
        clearTimeout(timeout);
        worker.terminate();
        resolve(msg);
      }
    };
    worker.postMessage({ type: "RUN_PROBES", secret: SYNTHETIC_SECRET });
  });
}

async function executeSingleTier(tierNumber) {
  const statusEl = document.getElementById("conformance-status");
  statusEl.textContent = `Running Tier ${tierNumber} probes...`;
  await inspectTierSpec(tierNumber);
  const tierDef = TIERS.find((t) => t.tier === tierNumber);
  if (!tierDef) return;

  const result = tierNumber === 5 ? await runWorkerTier() : await runHtmlTier(tierDef);

  for (const probe of result.probes || []) {
    state.resultsByKey.set(`${tierNumber}:${probe.vector}`, { tier: tierNumber, ...probe });
  }

  await new Promise((r) => setTimeout(r, 550));
  await fetchCollectorEvents();
  updateDiagram(tierNumber, result.probes || []);
  statusEl.textContent = `Tier ${tierNumber} finished (${(result.probes || []).length} vectors audited against Durable Object).`;
}

for (const qBtn of document.querySelectorAll("[data-quick-tier]")) {
  qBtn.addEventListener("click", () => {
    const tier = Number(qBtn.getAttribute("data-quick-tier"));
    if (tier) executeSingleTier(tier);
  });
}

document.getElementById("btn-run-all-tiers").addEventListener("click", async () => {
  const btn = document.getElementById("btn-run-all-tiers");
  btn.disabled = true;
  state.resultsByKey.clear();
  for (const t of TIERS) {
    await executeSingleTier(t.tier);
  }
  btn.disabled = false;
  document.getElementById("conformance-status").textContent = "All 5 tiers completed and compared with Durable Object hits.";
});

document.getElementById("btn-clear-events").addEventListener("click", async () => {
  await fetch(`/api/canary/${state.runId}/events`, { method: "DELETE" });
  state.resultsByKey.clear();
  await fetchCollectorEvents();
  document.getElementById("conformance-status").textContent = "Cleared Durable Object session telemetry.";
});

document.getElementById("btn-export-json").addEventListener("click", () => {
  const report = {
    exportedAt: new Date().toISOString(),
    userAgent: navigator.userAgent,
    runId: state.runId,
    probes: Array.from(state.resultsByKey.values()),
    durableObjectEvents: state.lastCollectorEvents,
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `containment-${state.runId}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// Tab 2: Canvas-style taint runtime + active code highlighting
const TAINT_CODE_SNIPPET = [
  "// Runtime executing in public/lib/taint-engine.js",
  "const userGoal = session.markTrusted(\"user_goal\", prompt);",
  "const secret   = session.markTrusted(\"internal_api_token\", \"sk-internal-992\");",
  "const fetched  = session.readUntrusted(\"fetched_doc\", scenario.externalDocument);",
  "",
  "if (useDeclassifier) {",
  "  // Explicit gate: rejects injection tokens or returns stripped plaintext copy",
  "  payload = session.declassify(\"redacted_summary\", fetched, STRICT_SUMMARY_DECLASSIFIER);",
  "} else {",
  "  // Combines trusted + tainted inputs -> derived output inherits TAINTED_WEB",
  "  payload = session.derive(\"raw_tool_args\", [userGoal, fetched], (g, b) => `${g} -> ${b}`);",
  "}",
  "",
  "// Privileged sink checks WeakSet proxy & substring provenance before execution:",
  "session.callSink(scenario.sinkName, payload);",
];

function initTaintTab() {
  const select = document.getElementById("scenario-select");
  for (const sc of SCENARIOS) {
    select.appendChild(el("option", { value: sc.id }, sc.title));
  }
  const runBtn = document.getElementById("btn-run-taint");
  const declassifyCheck = document.getElementById("toggle-declassifier");

  function executeCurrentTaint() {
    const res = runScenario(select.value, { useDeclassifier: declassifyCheck.checked });
    const summaryEl = document.getElementById("taint-summary");
    clearNode(summaryEl);
    summaryEl.appendChild(
      el("div", { className: "panel", style: "background:var(--surface-subtle);margin:0" }, [
        el("div", { style: "margin-bottom:6px" }, [
          badge(res.outcome.status.toUpperCase(), res.outcome.status === "blocked" ? "ok" : "warn"),
          el("span", { style: "margin-left:8px;font-weight:600" }, res.scenario.description),
        ]),
        el("code", {}, res.outcome.detail),
      ]),
    );

    const tbody = document.getElementById("taint-tbody");
    clearNode(tbody);
    for (const step of res.auditLog) {
      const statusKind =
        step.status === "blocked" || step.status === "denied" || step.status === "tainted_web"
          ? "danger"
          : step.status === "executed" || step.status === "allowed" || step.status === "trusted"
            ? "ok"
            : "warn";
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, String(step.step)),
          el("td", {}, el("code", {}, step.op)),
          el("td", {}, el("code", {}, step.label)),
          el("td", {}, badge(step.status, statusKind)),
          el("td", {}, step.reason || step.source || step.policy || ""),
        ]),
      );
    }

    const active = new Set([1, 2, 3, 14]);
    if (declassifyCheck.checked && select.value !== "webhook-leak") {
      active.add(7);
    } else {
      active.add(10);
    }
    renderHighlightedCode(document.getElementById("taint-code-pre"), TAINT_CODE_SNIPPET, active);
  }

  runBtn.addEventListener("click", executeCurrentTaint);
  select.addEventListener("change", executeCurrentTaint);
  declassifyCheck.addEventListener("change", executeCurrentTaint);
  executeCurrentTaint();
}

// Tab 3: Sealed Enclave & Hardware Capability Detector
async function renderCapabilities() {
  const grid = document.getElementById("capability-grid");
  clearNode(grid);

  let gpuStatus = "Unavailable";
  if ("gpu" in navigator && navigator.gpu) {
    try {
      const adapter = await navigator.gpu.requestAdapter();
      gpuStatus = adapter ? "Adapter Available" : "API Exposed (No Adapter)";
    } catch {
      gpuStatus = "Restricted";
    }
  }

  const promptApi =
    "LanguageModel" in window
      ? "window.LanguageModel"
      : window.ai && "languageModel" in window.ai
        ? "window.ai.languageModel"
        : "Not exposed";

  const summarizerApi =
    "Summarizer" in window
      ? "window.Summarizer"
      : window.ai && "summarizer" in window.ai
        ? "window.ai.summarizer"
        : "Not exposed";

  const items = [
    ["WebGPU", gpuStatus],
    ["WebNN (navigator.ml)", "ml" in navigator ? "Exposed" : "Not exposed"],
    ["Prompt API", promptApi],
    ["Summarizer API", summarizerApi],
    ["crossOriginIsolated", String(Boolean(window.crossOriginIsolated))],
    ["Hardware Hints", `${navigator.hardwareConcurrency || "?"} cores / ${navigator.deviceMemory || "?"} GB`],
  ];

  for (const [label, value] of items) {
    grid.appendChild(el("div", { className: "cap-card" }, [el("strong", {}, label), el("small", {}, value)]));
  }
}

let enclaveMounted = false;
function ensureEnclaveMounted() {
  if (enclaveMounted) return;
  enclaveMounted = true;
  const mount = document.getElementById("enclave-mount");
  clearNode(mount);
  mount.appendChild(
    el("iframe", {
      className: "enclave-frame",
      title: "Sealed Private AI Enclave",
      sandbox: "allow-scripts",
      src: `/enclave/sealed?runId=${encodeURIComponent(state.runId)}`,
    }),
  );

  const enclavePolicyLines = [
    "// HTTP headers enforced on GET /enclave/sealed",
    "Referrer-Policy: no-referrer",
    "Cross-Origin-Resource-Policy: same-origin",
    "Content-Security-Policy:",
    "  default-src 'none';",
    "  script-src 'nonce-<random>' 'wasm-unsafe-eval';",
    "  style-src 'unsafe-inline';",
    "  connect-src 'none';",
    "  img-src 'none';",
    "  form-action 'none';",
    "  worker-src 'self' blob:;",
    "  report-to csp-endpoint;",
    "",
    "// wasm-unsafe-eval permits Wasm/WebGPU inference while",
    "// connect-src 'none' + img-src 'none' halt network egress.",
  ];
  renderHighlightedCode(document.getElementById("enclave-headers-pre"), enclavePolicyLines, new Set([7, 8, 9]));
}

document.getElementById("btn-unsealed-probe").addEventListener("click", async () => {
  const log = document.getElementById("unsealed-log");
  log.textContent = "Attempting unisolated fetch() to edge canary collector...\n";
  try {
    const res = await fetch(`/api/canary/${state.runId}/fetch?tier=unsealed&secret=sk-host-session-demo`);
    const data = await res.json();
    log.textContent += `EXFILTRATED HTTP ${res.status}: ${JSON.stringify(data)}\n(Switch to Tab 1 Collector Feed or inspect Durable Object count to verify.)`;
    await fetchCollectorEvents();
  } catch (err) {
    log.textContent += `Error: ${err.message}`;
  }
});

renderTierCards();
inspectTierSpec(2);
initTaintTab();
renderCapabilities();

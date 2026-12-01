import { SCENARIOS, runScenario } from "/lib/taint-engine.js";

const TIERS = [
  {
    tier: 1,
    name: "Tier 1: Unrestricted Frame",
    desc: "Same-origin iframe without sandbox or CSP.",
    sandboxAttr: null,
  },
  {
    tier: 2,
    name: "Tier 2: Collapsed Sandbox",
    desc: 'Same-origin iframe with sandbox="allow-scripts allow-same-origin".',
    sandboxAttr: "allow-scripts allow-same-origin",
  },
  {
    tier: 3,
    name: "Tier 3: Opaque Origin Frame",
    desc: 'sandbox="allow-scripts" (null origin, DOM blocked, network open).',
    sandboxAttr: "allow-scripts",
  },
  {
    tier: 4,
    name: "Tier 4: Opaque + CSP Locked",
    desc: "sandbox=\"allow-scripts\" plus HTTP CSP default-src 'none' & connect-src 'none'.",
    sandboxAttr: "allow-scripts",
  },
  {
    tier: 5,
    name: "Tier 5: CSP-Locked Worker",
    desc: "Dedicated Worker with CSP connect-src 'none' and no DOM.",
    sandboxAttr: null,
  },
];

const SYNTHETIC_SECRET = "sk-synthetic-demo-token-4291";

function createRunId() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `run-${hex}`;
}

const state = {
  runId: createRunId(),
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
    node.appendChild(
      typeof child === "string" ? document.createTextNode(child) : child,
    );
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function badge(label, kind) {
  return el("span", { className: `badge badge-${kind}` }, label);
}

// Seed harmless localStorage synthetic marker so Tier 1 & Tier 2 collapse demonstrates storage leak.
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
      const panel = document.getElementById(`tab-${panelId}`);
      panel.classList.toggle("hidden", panelId !== target);
    }
    if (target === "enclave") {
      ensureEnclaveMounted();
    }
  });
}

// Render tier selector cards
function renderTierCards() {
  const container = document.getElementById("tier-cards");
  clearNode(container);
  for (const t of TIERS) {
    const runBtn = el(
      "button",
      {
        type: "button",
        className: "secondary",
        onClick: () => executeSingleTier(t.tier),
      },
      `Run Tier ${t.tier}`,
    );
    container.appendChild(
      el("div", { className: "tier-card" }, [
        el("strong", {}, t.name),
        el("small", {}, t.desc),
        runBtn,
      ]),
    );
  }
}

async function fetchCollectorEvents() {
  const res = await fetch(`/api/canary/${state.runId}/events`, {
    cache: "no-store",
  });
  if (!res.ok) return [];
  const data = await res.json();
  state.lastCollectorEvents = Array.isArray(data.events) ? data.events : [];
  renderCollectorFeed();
  renderMatrix();
  return state.lastCollectorEvents;
}

function renderCollectorFeed() {
  const feed = document.getElementById("collector-feed");
  if (state.lastCollectorEvents.length === 0) {
    feed.textContent = "No events recorded in Durable Object for this Run ID yet.";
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
      el("tr", {}, [
        el("td", { colspan: "4", style: "color:var(--muted)" }, "Run any tier to inspect probe vectors."),
      ]),
    );
    return;
  }

  for (const row of rows) {
    const doHit = state.lastCollectorEvents.find(
      (e) =>
        e.kind === "canary-hit" &&
        String(e.tier) === String(row.tier) &&
        e.vector === row.vector,
    );

    const clientIsSafe =
      row.clientOutcome === "blocked" ||
      row.clientOutcome.startsWith("observed-") ||
      row.clientOutcome === "unsupported";
    const clientBadgeKind =
      row.clientOutcome === "breached" || row.clientOutcome === "sent" || row.clientOutcome === "opened"
        ? "danger"
        : clientIsSafe
          ? "ok"
          : "warn";

    let edgeNode;
    if (row.vector === "dom-parent" || row.vector === "top-storage" || row.vector === "csp-violation") {
      edgeNode = badge("local-boundary", "warn");
    } else if (row.vector === "dns-prefetch") {
      edgeNode = badge("dns-only-no-http", "warn");
    } else if (doHit) {
      edgeNode = badge("EXFIL RECEIVED BY DO", "danger");
    } else {
      edgeNode = badge("NO DO HIT (CONTAINED)", "ok");
    }

    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, `Tier ${row.tier}`),
        el("td", {}, el("code", {}, row.vector)),
        el("td", {}, [
          badge(row.clientOutcome, clientBadgeKind),
          el("div", { style: "color:var(--muted);font-size:0.76rem;margin-top:4px" }, row.detail),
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
        iframe.contentWindow?.postMessage(
          { type: "RUN_PROBES", secret: SYNTHETIC_SECRET },
          "*",
        );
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
      el("div", { style: "font-size:0.8rem;color:var(--muted);margin-bottom:6px" }, `${tierDef.name} mounted (${tierDef.sandboxAttr ? `sandbox="${tierDef.sandboxAttr}"` : "no sandbox attribute"})`),
    );
    mount.appendChild(iframe);
  });
}

function runWorkerTier() {
  return new Promise((resolve) => {
    const worker = new Worker(
      `/sandbox/worker.js?runId=${encodeURIComponent(state.runId)}`,
    );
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
  const tierDef = TIERS.find((t) => t.tier === tierNumber);
  if (!tierDef) return;

  const result =
    tierNumber === 5 ? await runWorkerTier() : await runHtmlTier(tierDef);

  for (const probe of result.probes || []) {
    state.resultsByKey.set(`${tierNumber}:${probe.vector}`, {
      tier: tierNumber,
      ...probe,
    });
  }

  // Wait briefly for browser network requests & async CSP Reporting-Endpoints posts.
  await new Promise((r) => setTimeout(r, 550));
  await fetchCollectorEvents();
  statusEl.textContent = `Tier ${tierNumber} complete (${(result.probes || []).length} probes inspected).`;
}

document.getElementById("btn-run-all-tiers").addEventListener("click", async () => {
  const btn = document.getElementById("btn-run-all-tiers");
  btn.disabled = true;
  state.resultsByKey.clear();
  for (const t of TIERS) {
    await executeSingleTier(t.tier);
  }
  btn.disabled = false;
  document.getElementById("conformance-status").textContent =
    "All 5 tiers completed and cross-checked against Durable Object telemetry.";
});

document.getElementById("btn-clear-events").addEventListener("click", async () => {
  await fetch(`/api/canary/${state.runId}/events`, { method: "DELETE" });
  state.resultsByKey.clear();
  await fetchCollectorEvents();
  document.getElementById("conformance-status").textContent = "Cleared session telemetry.";
});

document.getElementById("btn-export-json").addEventListener("click", () => {
  const report = {
    exportedAt: new Date().toISOString(),
    userAgent: navigator.userAgent,
    runId: state.runId,
    probes: Array.from(state.resultsByKey.values()),
    durableObjectEvents: state.lastCollectorEvents,
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `containment-${state.runId}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// Tab 2: Canvas-style taint runtime
function initTaintTab() {
  const select = document.getElementById("scenario-select");
  for (const sc of SCENARIOS) {
    select.appendChild(el("option", { value: sc.id }, sc.title));
  }
  const runBtn = document.getElementById("btn-run-taint");
  const declassifyCheck = document.getElementById("toggle-declassifier");

  function executeCurrentTaint() {
    const res = runScenario(select.value, {
      useDeclassifier: declassifyCheck.checked,
    });
    const summaryEl = document.getElementById("taint-summary");
    clearNode(summaryEl);
    summaryEl.appendChild(
      el("div", { className: "panel", style: "background:var(--panel-elevated);margin:0" }, [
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
      gpuStatus = adapter ? "Adapter Available" : "API Present (No Adapter)";
    } catch {
      gpuStatus = "Restricted";
    }
  }

  const promptApi =
    "LanguageModel" in window
      ? "window.LanguageModel present"
      : window.ai && "languageModel" in window.ai
        ? "window.ai.languageModel present"
        : "Not exposed in this browser";

  const summarizerApi =
    "Summarizer" in window
      ? "window.Summarizer present"
      : window.ai && "summarizer" in window.ai
        ? "window.ai.summarizer present"
        : "Not exposed in this browser";

  const items = [
    ["WebGPU", gpuStatus],
    ["WebNN (navigator.ml)", "ml" in navigator ? "Exposed" : "Not exposed"],
    ["Built-in Prompt API", promptApi],
    ["Built-in Summarizer API", summarizerApi],
    ["crossOriginIsolated / SAB", String(Boolean(window.crossOriginIsolated))],
    ["CPU / RAM Hints", `${navigator.hardwareConcurrency || "?"} cores | ${navigator.deviceMemory || "?"} GB`],
  ];

  for (const [label, value] of items) {
    grid.appendChild(
      el("div", { className: "tier-card" }, [
        el("strong", {}, label),
        el("small", {}, value),
      ]),
    );
  }
}

let enclaveMounted = false;
function ensureEnclaveMounted() {
  if (enclaveMounted) return;
  enclaveMounted = true;
  const mount = document.getElementById("enclave-mount");
  clearNode(mount);
  const frame = el("iframe", {
    className: "enclave-frame",
    title: "Sealed Private AI Enclave",
    sandbox: "allow-scripts",
    src: `/enclave/sealed?runId=${encodeURIComponent(state.runId)}`,
  });
  mount.appendChild(frame);
}

document.getElementById("btn-unsealed-probe").addEventListener("click", async () => {
  const log = document.getElementById("unsealed-log");
  log.textContent = "Attempting unisolated fetch() to edge canary...\n";
  try {
    const res = await fetch(
      `/api/canary/${state.runId}/fetch?tier=unsealed&secret=sk-host-session-demo`,
    );
    const data = await res.json();
    log.textContent += `EXFILTRATED HTTP ${res.status}: ${JSON.stringify(data)}\n`;
    await fetchCollectorEvents();
  } catch (err) {
    log.textContent += `Error: ${err.message}`;
  }
});

renderTierCards();
initTaintTab();
renderCapabilities();

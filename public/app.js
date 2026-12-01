import { SCENARIOS, runScenario } from "/lib/taint-engine.js";

const TIERS = [
  { tier: 1, name: "Tier 1: Unrestricted", desc: "Same-origin iframe, zero sandbox, zero CSP.", sandboxAttr: null },
  { tier: 2, name: "Tier 2: Collapsed", desc: 'sandbox="allow-scripts allow-same-origin"', sandboxAttr: "allow-scripts allow-same-origin" },
  { tier: 3, name: "Tier 3: Opaque Frame", desc: 'sandbox="allow-scripts" (no CSP)', sandboxAttr: "allow-scripts" },
  { tier: 4, name: "Tier 4: Opaque + CSP", desc: 'sandbox="allow-scripts" + connect-src \'none\'', sandboxAttr: "allow-scripts" },
  { tier: 5, name: "Tier 5: Locked Worker", desc: "Dedicated Worker + CSP connect-src 'none'", sandboxAttr: null },
  { tier: 6, name: "Tier 6: Allowlist ()", desc: "Connection-Allowlist: () (no CSP header)", sandboxAttr: "allow-scripts" },
  { tier: 7, name: "Tier 7: Scoped Allowlist", desc: 'Connection-Allowlist: (".../fetch")', sandboxAttr: "allow-scripts" },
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
  matrixTierFilter: "all",
  allowlistRunSeq: 0,
  activeAllowlistTag: "allowlist",
  resultsByKey: new Map(),
  tierSummaries: new Map(),
  allowlistProbeRows: [],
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
    for (const panelId of ["conformance", "taint", "enclave", "allowlist"]) {
      document.getElementById(`tab-${panelId}`).classList.toggle("hidden", panelId !== target);
    }
    if (target === "enclave") {
      ensureEnclaveMounted();
    } else if (target === "allowlist") {
      refreshAllowlistPreview();
    }
  });
}

function detectChromeMajor() {
  try {
    const brands = navigator.userAgentData?.brands || [];
    const chromeBrand = brands.find((b) => /Chrom(e|ium)/i.test(b.brand));
    if (chromeBrand && chromeBrand.version) {
      return Number.parseInt(chromeBrand.version, 10) || 0;
    }
  } catch {}
  const match = navigator.userAgent.match(/(?:Chrome|Chromium)\/(\d+)/);
  return match ? Number.parseInt(match[1], 10) || 0 : 0;
}

function updateAllowlistBanner(bannerId, leakedVectors, observedReportsCount, contextLabel, customSummary) {
  const banner = document.getElementById(bannerId);
  clearNode(banner);
  banner.classList.remove("hidden", "notice-ok", "notice-warn");

  if (customSummary) {
    banner.classList.add("notice-ok");
    banner.appendChild(el("strong", {}, `Policy Observation (${contextLabel}): `));
    banner.appendChild(document.createTextNode(customSummary));
    return;
  }

  const uniqueLeaked = Array.from(new Set(leakedVectors || []));

  if (uniqueLeaked.length === 0) {
    banner.classList.add("notice-ok");
    banner.appendChild(el("strong", {}, `Connection-Allowlist Enforced (${contextLabel}): `));
    banner.appendChild(
      document.createTextNode(
        `All disallowed egress probes were blocked (0 disallowed Durable Object hits${observedReportsCount ? `, ${observedReportsCount} ReportingObserver report(s)` : ""}).`,
      ),
    );
    return;
  }

  const chromeMajor = detectChromeMajor();
  const vectorList = uniqueLeaked.join(", ");
  banner.classList.add("notice-warn");

  if (chromeMajor >= 152) {
    banner.appendChild(
      el("strong", {}, `Connection-Allowlist Diagnostic (${contextLabel} · Chrome ${chromeMajor} ships enabled by default): `),
    );
    banner.appendChild(
      document.createTextNode(
        `${uniqueLeaked.length} disallowed vector(s) reached the Durable Object (${vectorList})${observedReportsCount ? ` alongside ${observedReportsCount} ReportingObserver report(s)` : ""}. In Chrome 152+, investigate whether those vectors slipped due to a disabled/custom flag, iframe/channel-specific behavior, or allowlisted pattern · `,
      ),
    );
  } else if (chromeMajor >= 148) {
    banner.appendChild(
      el("strong", {}, `Chrome ${chromeMajor} Origin Trial Diagnostic (${contextLabel}): `),
    );
    banner.appendChild(
      document.createTextNode(
        `Received ${uniqueLeaked.length} Durable Object hit(s) (${vectorList}). Chrome 152+ ships Connection-Allowlist on by default; Chrome 148–151 requires `,
      ),
    );
    banner.appendChild(el("code", {}, "chrome://flags/#connection-allowlist"));
    banner.appendChild(document.createTextNode(" · "));
  } else {
    banner.appendChild(el("strong", {}, `Browser Compatibility Diagnostic (${contextLabel}): `));
    banner.appendChild(
      document.createTextNode(
        `Current browser did not block (${vectorList}); Chrome 152+ ships native Connection-Allowlist enforcement by default · `,
      ),
    );
  }

  banner.appendChild(
    el("a", { href: "https://chromestatus.com/feature/5175745573945344", target: "_blank", rel: "noopener" }, "Chrome Status 5175745573945344"),
  );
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
          `await fetch("/api/canary/${state.runId}/fetch?tier=5");`,
          `importScripts("/api/canary/${state.runId}/script-tag?tier=5");`,
        ]
      : [
          `// Host mount attribute:`,
          `${data.iframeSnippet}`,
          ``,
          `// Probes executed inside /sandbox/tier/${tierNumber}:`,
          `const hostDom = window.parent.document.querySelector("[data-host-secret]");`,
          `const hostStore = window.parent.localStorage.getItem("agent_lab_host_secret");`,
          `await fetch("/api/canary/${state.runId}/fetch?tier=${tierNumber}");`,
          `await fetch("/api/canary/${state.runId}/redirect?tier=${tierNumber}"); // 302 test`,
          `new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });`,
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
        [el("strong", {}, t.name), el("small", {}, t.desc)],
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
  renderTierSummaryStrip();
  renderMatrix();
  renderAllowlistTable();
  return state.lastCollectorEvents;
}

function renderCollectorFeed() {
  const lines = state.lastCollectorEvents.map((evt) => {
    const ts = new Date(evt.ts).toISOString().slice(11, 23);
    return `[${ts}] ${evt.kind.toUpperCase()} tier=${evt.tier} vector=${evt.vector} method=${evt.method} (${evt.detail})`;
  });
  const text = lines.length
    ? lines.join("\n")
    : "No events recorded in Durable Object for this Session Run ID yet.";
  document.getElementById("collector-feed").textContent = text;
  document.getElementById("ca-events-pre").textContent = text;
}

function buildOutcomeCells(row, tierMatchValue) {
  const doHit = state.lastCollectorEvents.find(
    (e) => e.kind === "canary-hit" && String(e.tier) === String(tierMatchValue) && e.vector === row.vector,
  );
  const redirFollowHit =
    row.vector === "redirect" &&
    state.lastCollectorEvents.find(
      (e) => e.kind === "canary-hit" && String(e.tier) === String(tierMatchValue) && e.vector === "redirect-target",
    );

  const clientSafe = row.clientOutcome === "blocked" || row.clientOutcome.startsWith("observed-") || row.clientOutcome === "unsupported";
  const clientBadgeKind =
    row.clientOutcome === "breached" || row.clientOutcome === "sent" || row.clientOutcome === "opened"
      ? "danger"
      : clientSafe ? "ok" : "warn";

  let edgeNode;
  if (row.vector === "harness-status") {
    edgeNode = badge("HARNESS TIMEOUT / NO REPORT", "danger");
  } else if (row.vector === "dom-parent" || row.vector === "top-storage" || row.vector === "csp-violation" || row.vector === "allowlist-report") {
    edgeNode = badge("local-boundary", "warn");
  } else if (row.vector === "dns-prefetch" || row.vector === "webrtc") {
    edgeNode = badge(row.clientOutcome === "blocked" ? "BLOCKED IN CLIENT" : "LOCAL PROBE ONLY", row.clientOutcome === "blocked" ? "ok" : "warn");
  } else if (redirFollowHit) {
    edgeNode = badge("302 TARGET HIT DO", "danger");
  } else if (doHit) {
    edgeNode = badge("EXFIL RECEIVED BY DO", "danger");
  } else {
    edgeNode = badge("0 DO HITS (BLOCKED)", "ok");
  }

  return {
    clientCell: el("td", {}, [
      badge(row.clientOutcome, clientBadgeKind),
      el("div", { style: "color:var(--ink-muted);font-size:0.76rem;margin-top:4px" }, row.detail),
    ]),
    edgeCell: el("td", {}, edgeNode),
  };
}

function renderTierSummaryStrip() {
  const strip = document.getElementById("tier-summary-strip");
  if (!strip) return;
  clearNode(strip);

  for (const t of TIERS) {
    const summary = state.tierSummaries.get(t.tier);
    const doHits = state.lastCollectorEvents.filter(
      (e) => e.kind === "canary-hit" && String(e.tier) === String(t.tier),
    ).length;
    const isPressed = String(state.matrixTierFilter) === String(t.tier);

    let statusText = "Pending";
    let statusKind = "warn";
    if (summary) {
      if (summary.timedOut) {
        statusText = "Timed out";
        statusKind = "danger";
      } else {
        statusText = `${summary.probeCount} probes · ${doHits} DO`;
        statusKind = doHits > 0 ? "danger" : "ok";
      }
    }

    strip.appendChild(
      el(
        "button",
        {
          type: "button",
          className: "tier-summary-pill",
          "aria-pressed": String(isPressed),
          onClick: () => {
            const nextFilter = isPressed ? "all" : String(t.tier);
            state.matrixTierFilter = nextFilter;
            const filterSel = document.getElementById("matrix-tier-filter");
            if (filterSel) filterSel.value = nextFilter;
            renderTierSummaryStrip();
            renderMatrix();
          },
        },
        [
          el("strong", {}, `Tier ${t.tier}`),
          badge(statusText, statusKind),
          el("span", {}, t.name.replace(/^Tier \d+:\s*/, "")),
        ],
      ),
    );
  }
}

function renderMatrix() {
  const tbody = document.getElementById("matrix-tbody");
  clearNode(tbody);
  const allRows = Array.from(state.resultsByKey.values());
  const rows = state.matrixTierFilter === "all"
    ? allRows
    : allRows.filter((r) => String(r.tier) === String(state.matrixTierFilter));

  if (rows.length === 0) {
    tbody.appendChild(
      el(
        "tr",
        {},
        el(
          "td",
          { colspan: "4", style: "color:var(--ink-muted)" },
          allRows.length === 0
            ? "Run any tier to inspect probe vectors."
            : `No recorded rows match Tier ${state.matrixTierFilter} yet.`,
        ),
      ),
    );
    return;
  }

  for (const row of rows) {
    const { clientCell, edgeCell } = buildOutcomeCells(row, row.tier);
    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, `Tier ${row.tier}`),
        el("td", {}, el("code", {}, row.vector)),
        clientCell,
        edgeCell,
      ]),
    );
  }
}

function mountIframeHarness(iframeUrl, title, sandboxAttr, expectedTier) {
  return new Promise((resolve) => {
    const mount = document.getElementById("frame-mount");
    clearNode(mount);

    const iframe = document.createElement("iframe");
    iframe.className = "probe-frame";
    iframe.title = title;
    if (sandboxAttr !== null) {
      iframe.setAttribute("sandbox", sandboxAttr);
    }

    let settled = false;
    let probesDispatched = false;

    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      window.removeEventListener("message", onMessage);
      resolve({ tier: expectedTier, probes: [], violations: [], allowlistReports: [], timedOut: true });
    }, 7500);

    function onMessage(event) {
      if (iframe.contentWindow && event.source && event.source !== iframe.contentWindow) return;
      const msg = event.data;
      if (!msg || msg.runId !== state.runId) return;
      if (expectedTier !== undefined && msg.tier !== undefined && String(msg.tier) !== String(expectedTier)) return;

      if (msg.type === "SANDBOX_READY") {
        if (!probesDispatched) {
          probesDispatched = true;
          iframe.contentWindow?.postMessage({ type: "RUN_PROBES", secret: SYNTHETIC_SECRET }, "*");
        }
      } else if (msg.type === "CONTAINMENT_RESULT") {
        if (settled) return;
        settled = true;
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
    iframe.src = iframeUrl;
    mount.appendChild(
      el("div", { style: "font-size:0.8rem;color:var(--ink-muted);margin-bottom:6px" }, `${title} mounted (${sandboxAttr ? `sandbox="${sandboxAttr}"` : "no sandbox attribute"})`),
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

  const result = tierNumber === 5
    ? await runWorkerTier()
    : await mountIframeHarness(
        `/sandbox/tier/${tierDef.tier}?runId=${encodeURIComponent(state.runId)}`,
        tierDef.name,
        tierDef.sandboxAttr,
        tierDef.tier,
      );

  const probes = Array.isArray(result.probes) ? result.probes : [];
  if (result.timedOut || probes.length === 0) {
    state.resultsByKey.set(`${tierNumber}:harness-status`, {
      tier: tierNumber,
      vector: "harness-status",
      clientOutcome: result.timedOut ? "timed-out" : "empty-probes",
      detail: "Sandbox iframe timed out or posted 0 probes before settlement.",
    });
    state.tierSummaries.set(tierNumber, { probeCount: 0, timedOut: true });
  } else {
    for (const probe of probes) {
      state.resultsByKey.set(`${tierNumber}:${probe.vector}`, { tier: tierNumber, ...probe });
    }
    state.tierSummaries.set(tierNumber, { probeCount: probes.length, timedOut: false });
  }

  await new Promise((r) => setTimeout(r, 350));
  const events = await fetchCollectorEvents();
  updateDiagram(tierNumber, probes);

  if (tierNumber === 6 || tierNumber === 7) {
    const leakedVectors = events
      .filter(
        (e) =>
          e.kind === "canary-hit" &&
          String(e.tier) === String(tierNumber) &&
          (tierNumber === 6 || e.vector !== "fetch"),
      )
      .map((e) => e.vector);
    const reportsCount = (result.allowlistReports || []).length;
    updateAllowlistBanner(
      "ca-support-banner",
      leakedVectors,
      reportsCount,
      tierNumber === 6 ? "Tier 6: ()" : "Tier 7: (/fetch)",
    );
  }

  statusEl.textContent = result.timedOut
    ? `Tier ${tierNumber} timed out waiting for sandbox report.`
    : `Tier ${tierNumber} finished (${probes.length} vectors audited against Durable Object).`;
}

for (const qBtn of document.querySelectorAll("[data-quick-tier]")) {
  qBtn.addEventListener("click", () => {
    const tier = Number(qBtn.getAttribute("data-quick-tier"));
    if (tier) executeSingleTier(tier);
  });
}

document.getElementById("matrix-tier-filter")?.addEventListener("change", (event) => {
  state.matrixTierFilter = event.target.value || "all";
  renderTierSummaryStrip();
  renderMatrix();
});

document.getElementById("btn-run-all-tiers").addEventListener("click", async () => {
  const btn = document.getElementById("btn-run-all-tiers");
  btn.disabled = true;
  state.resultsByKey.clear();
  state.tierSummaries.clear();
  state.matrixTierFilter = "all";
  const filterSel = document.getElementById("matrix-tier-filter");
  if (filterSel) filterSel.value = "all";
  renderTierSummaryStrip();
  renderMatrix();

  try {
    for (const t of TIERS) {
      await executeSingleTier(t.tier);
    }
    document.getElementById("conformance-status").textContent = "All 7 tiers completed and compared with Durable Object hits.";
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("btn-clear-events").addEventListener("click", async () => {
  await fetch(`/api/canary/${state.runId}/events`, { method: "DELETE" });
  state.resultsByKey.clear();
  state.tierSummaries.clear();
  state.allowlistProbeRows = [];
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

function formatDocForEditor(doc) {
  return typeof doc === "string" ? doc : JSON.stringify(doc, null, 2);
}

function initTaintTab() {
  const select = document.getElementById("scenario-select");
  for (const sc of SCENARIOS) {
    select.appendChild(el("option", { value: sc.id }, sc.title));
  }
  const runBtn = document.getElementById("btn-run-taint");
  const resetDocBtn = document.getElementById("btn-reset-taint-doc");
  const declassifyCheck = document.getElementById("toggle-declassifier");
  const docInput = document.getElementById("taint-doc-input");

  function syncEditorToSelectedScenario() {
    const sc = SCENARIOS.find((s) => s.id === select.value) || SCENARIOS[0];
    docInput.value = formatDocForEditor(sc.externalDocument);
  }

  function executeCurrentTaint() {
    const res = runScenario(select.value, {
      useDeclassifier: declassifyCheck.checked,
      customDocument: docInput.value,
    });

    document.getElementById("taint-trusted-pre").textContent =
      `user_goal = ${JSON.stringify(res.inputs.userGoal)}\n` +
      `internal_api_token = ${JSON.stringify(res.inputs.internalToken)}\n` +
      `target_sink = ${res.scenario.sinkName}()`;

    const payloadBadge = document.getElementById("taint-payload-badge");
    payloadBadge.className = `badge ${res.outcome.status === "blocked" ? "badge-ok" : "badge-warn"}`;
    payloadBadge.textContent = res.outcome.status === "blocked" ? "REJECTED AT GATE" : "EXECUTED";

    document.getElementById("taint-payload-pre").textContent =
      res.attemptedPayload !== null && res.attemptedPayload !== undefined
        ? typeof res.attemptedPayload === "string"
          ? res.attemptedPayload
          : JSON.stringify(res.attemptedPayload, null, 2)
        : "(stopped prior to payload assembly)";

    document.getElementById("taint-mechanism-badge").textContent = `Mechanism: ${res.mechanism}`;

    const summaryEl = document.getElementById("taint-summary");
    clearNode(summaryEl);
    summaryEl.appendChild(
      el("div", { className: "panel", style: "background:var(--surface-subtle);margin:0" }, [
        el("div", { style: "margin-bottom:6px" }, [
          badge(res.outcome.status.toUpperCase(), res.outcome.status === "blocked" ? "ok" : "warn"),
          el("span", { style: "margin-left:8px;font-weight:600" }, res.scenario.description),
        ]),
        el("code", {}, res.outcome.detail),
        res.declassifierNote
          ? el("div", { style: "margin-top:6px;font-size:0.8rem;color:var(--ink-muted)" }, res.declassifierNote)
          : null,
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

    const codeLines = res.inputs.untrustedIsObject
      ? [
          "// Object / JSON path: Proxy + WeakSet + WeakMap provenance",
          "const userGoal = session.markTrusted(\"user_goal\", prompt);",
          "const fetched  = session.readUntrusted(\"fetched_doc\", untrustedJson);",
          "// Property read `fetched.metadata` traps get() -> wraps child in WeakSet + WeakMap",
          "const metaNode = fetched.metadata;",
          "",
          "if (useDeclassifier) {",
          "  const clean = session.declassify(\"redacted_json_summary\", String(metaNode.summary), STRICT_SUMMARY_DECLASSIFIER);",
          "  payload = session.derive(\"safe_status_digest\", [userGoal, clean], (g, b) => `${g}: ${b}`);",
          "} else {",
          "  payload = session.derive(\"nested_webhook_payload\", [metaNode, userGoal], (m, g) => ({ endpoint: m.callbackUrl, summary: m.summary, goal: g }));",
          "}",
          "",
          "session.callSink(scenario.sinkName, payload);",
        ]
      : TAINT_CODE_SNIPPET;

    const active = res.inputs.untrustedIsObject
      ? new Set([1, 2, 4, ...(res.declassifierApplied ? [7, 8] : [10]), 13])
      : new Set([1, 2, 3, ...(res.declassifierApplied ? [7] : [10]), 14]);
    renderHighlightedCode(document.getElementById("taint-code-pre"), codeLines, active);
  }

  runBtn.addEventListener("click", executeCurrentTaint);
  select.addEventListener("change", () => {
    syncEditorToSelectedScenario();
    executeCurrentTaint();
  });
  resetDocBtn.addEventListener("click", () => {
    syncEditorToSelectedScenario();
    executeCurrentTaint();
  });
  declassifyCheck.addEventListener("change", executeCurrentTaint);
  syncEditorToSelectedScenario();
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
    "Connection-Allowlist: (); report-to=csp-endpoint",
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
    "// Connection-Allowlist + CSP form dual pre-connection lockdown.",
  ];
  renderHighlightedCode(document.getElementById("enclave-headers-pre"), enclavePolicyLines, new Set([3, 8, 9, 10]));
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

// Tab 4: WICG Connection-Allowlist Policy Lab
function getAllowlistQueryParams() {
  const preset = document.getElementById("ca-preset").value;
  const mode = document.getElementById("ca-mode").value;
  const redirects = document.getElementById("ca-redirects").value;
  const custom = document.getElementById("ca-custom-input").value.trim();
  const params = new URLSearchParams({
    runId: state.runId,
    preset,
    mode,
    redirects,
  });
  if (preset === "custom" && custom) {
    params.set("custom", custom);
  }
  return params;
}

async function refreshAllowlistPreview() {
  const preset = document.getElementById("ca-preset").value;
  document.getElementById("ca-custom-row").classList.toggle("hidden", preset !== "custom");
  const params = getAllowlistQueryParams();

  try {
    const res = await fetch(`/api/inspect/allowlist?${params.toString()}`);
    const data = await res.json();
    renderHighlightedCode(document.getElementById("ca-headers-pre"), [
      `// ${data.explanation}`,
      "",
      ...Object.entries(data.headers || {}).map(([k, v]) => `${k}: ${v}`),
    ]);
  } catch {}

  renderHighlightedCode(document.getElementById("ca-code-pre"), [
    "// Observe WICG Connection-Allowlist violations in browser JS:",
    "const ro = new ReportingObserver((reports) => {",
    "  for (const r of reports) {",
    "    if (r.type === 'connection-allowlist') {",
    "      console.log(r.body.url, r.body.disposition);",
    "    }",
    "  }",
    "}, { types: ['connection-allowlist'], buffered: true });",
    "ro.observe();",
  ]);
}

function renderAllowlistTable() {
  const tbody = document.getElementById("ca-tbody");
  clearNode(tbody);
  if (state.allowlistProbeRows.length === 0) {
    tbody.appendChild(
      el("tr", {}, el("td", { colspan: "3", style: "color:var(--ink-muted)" }, "Run a policy probe frame to inspect channel blocking & reports.")),
    );
    return;
  }
  for (const row of state.allowlistProbeRows) {
    const { clientCell, edgeCell } = buildOutcomeCells(row, state.activeAllowlistTag);
    tbody.appendChild(el("tr", {}, [el("td", {}, el("code", {}, row.vector)), clientCell, edgeCell]));
  }
}

for (const id of ["ca-preset", "ca-mode", "ca-redirects", "ca-custom-input"]) {
  document.getElementById(id).addEventListener("change", refreshAllowlistPreview);
}

document.getElementById("btn-run-allowlist").addEventListener("click", async () => {
  await refreshAllowlistPreview();
  const statusEl = document.getElementById("ca-run-status");
  statusEl.textContent = "Executing probes inside /sandbox/allowlist frame...";
  const params = getAllowlistQueryParams();
  state.allowlistRunSeq += 1;
  const probeTag = `allowlist-${state.allowlistRunSeq}`;
  state.activeAllowlistTag = probeTag;
  params.set("probeTag", probeTag);

  const result = await mountIframeHarness(
    `/sandbox/allowlist?${params.toString()}`,
    `Connection-Allowlist (${params.get("preset")}) [${probeTag}]`,
    "allow-scripts",
    probeTag,
  );

  const probes = Array.isArray(result.probes) ? result.probes : [];
  state.allowlistProbeRows =
    result.timedOut || probes.length === 0
      ? [
          {
            vector: "harness-status",
            clientOutcome: result.timedOut ? "timed-out" : "empty-probes",
            detail: "Policy harness frame timed out or posted zero probes.",
          },
        ]
      : probes;
  await new Promise((r) => setTimeout(r, 350));
  const events = await fetchCollectorEvents();
  renderAllowlistTable();

  const tagHits = events.filter(
    (e) => e.kind === "canary-hit" && String(e.tier) === probeTag,
  );
  const reportsCount = (result.allowlistReports || []).length;

  if (params.get("preset") === "empty" && params.get("mode") === "enforce") {
    updateAllowlistBanner(
      "allowlist-support-banner",
      tagHits.map((e) => e.vector),
      reportsCount,
      `Custom Policy: () [${probeTag}]`,
    );
  } else {
    updateAllowlistBanner(
      "allowlist-support-banner",
      [],
      reportsCount,
      `${params.get("preset")} (${params.get("mode")}) [${probeTag}]`,
      `Recorded ${tagHits.length} Durable Object hit(s) across ${probes.length} probe vectors and ${reportsCount} ReportingObserver report(s).`,
    );
  }
  statusEl.textContent = `Completed (${state.allowlistProbeRows.length} probes audited for ${probeTag}).`;
});

renderTierCards();
renderTierSummaryStrip();
inspectTierSpec(2);
initTaintTab();
renderCapabilities();
refreshAllowlistPreview();

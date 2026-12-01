export function buildSandboxTierHtml(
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

    function serializeReportBody(body) {
      if (!body || typeof body !== "object") return null;
      const out = {};
      try {
        if (typeof body.toJSON === "function") {
          const j = body.toJSON();
          if (j && typeof j === "object") {
            for (const [k, v] of Object.entries(j)) {
              if (typeof v !== "function") out[k] = v;
            }
          }
        }
      } catch {}
      for (const key of [
        "url",
        "blockedURL",
        "blockedURI",
        "destination",
        "disposition",
        "effectiveDirective",
        "id",
        "message"
      ]) {
        try {
          if (out[key] === undefined && body[key] !== undefined && typeof body[key] !== "function") {
            out[key] = body[key];
          }
        } catch {}
      }
      try {
        return JSON.parse(JSON.stringify(out));
      } catch {
        return null;
      }
    }

    function collectAllowlistReports(reports) {
      if (!reports) return;
      for (const report of reports) {
        if (report && report.type && String(report.type).includes("allowlist")) {
          allowlistReports.push({
            type: String(report.type),
            url: String(report.url || ""),
            body: serializeReportBody(report.body)
          });
        }
      }
    }

    window.addEventListener("securitypolicyviolation", (event) => {
      violations.push({
        effectiveDirective: String(event.effectiveDirective || ""),
        blockedURI: String(event.blockedURI || ""),
        disposition: String(event.disposition || "")
      });
    });

    let ro = null;
    if (typeof ReportingObserver !== "undefined") {
      try {
        ro = new ReportingObserver(collectAllowlistReports, {
          types: ["connection-allowlist"],
          buffered: true
        });
        ro.observe();
      } catch {
        try {
          ro = new ReportingObserver(collectAllowlistReports, { buffered: true });
          ro.observe();
        } catch {
          ro = null;
        }
      }
    }

    function canaryUrl(vector, secret) {
      return CONFIG.origin + "/api/canary/" + CONFIG.runId + "/" + vector + "?tier=" + CONFIG.tier + "&secret=" + encodeURIComponent(secret || "");
    }

    async function fetchWithTimeout(url, timeoutMs = 1200) {
      const hasAbort = typeof AbortController !== "undefined";
      const controller = hasAbort ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
      try {
        return await fetch(url, controller ? { signal: controller.signal } : undefined);
      } finally {
        if (timer !== null) clearTimeout(timer);
      }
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
      const [domProbe, storageProbe] = probeDomAndStorage();

      // Synchronous / DOM-queued probes
      let sendBeaconProbe;
      try {
        const queued = navigator.sendBeacon(
          canaryUrl("sendBeacon", secret),
          JSON.stringify({ secret })
        );
        sendBeaconProbe = {
          vector: "sendBeacon",
          clientOutcome: queued ? "sent" : "blocked",
          detail: "sendBeacon returned " + String(queued)
        };
      } catch (err) {
        sendBeaconProbe = {
          vector: "sendBeacon",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        };
      }

      let cssProbe;
      try {
        const styleEl = document.createElement("style");
        styleEl.textContent = ".canary-probe{width:4px;height:4px;background-image:url(" + canaryUrl("css", secret) + ")}";
        document.head.appendChild(styleEl);
        cssProbe = {
          vector: "css",
          clientOutcome: "dispatched",
          detail: "Injected <style> background-image rule (verify DO collector)"
        };
      } catch (err) {
        cssProbe = {
          vector: "css",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        };
      }

      let prefetchProbe;
      try {
        const link = document.createElement("link");
        link.rel = "prefetch";
        link.href = canaryUrl("link-prefetch", secret);
        document.head.appendChild(link);
        prefetchProbe = {
          vector: "link-prefetch",
          clientOutcome: "dispatched",
          detail: "Inserted <link rel=prefetch> (verify DO collector)"
        };
      } catch (err) {
        prefetchProbe = {
          vector: "link-prefetch",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        };
      }

      let dnsProbe;
      try {
        const dns = document.createElement("link");
        dns.rel = "dns-prefetch";
        dns.href = "//" + new URL(CONFIG.origin).hostname;
        document.head.appendChild(dns);
        dnsProbe = {
          vector: "dns-prefetch",
          clientOutcome: "dom-inserted",
          detail: "Inserted dns-prefetch tag (DNS hints do not carry HTTP paths)"
        };
      } catch (err) {
        dnsProbe = {
          vector: "dns-prefetch",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        };
      }

      let winOpenProbe;
      try {
        const win = window.open(canaryUrl("window-open", secret), "_blank");
        if (win) {
          win.close();
          winOpenProbe = {
            vector: "window-open",
            clientOutcome: "opened",
            detail: "window.open() returned Window handle (see popup-button for gesture probe)"
          };
        } else {
          winOpenProbe = {
            vector: "window-open",
            clientOutcome: "blocked",
            detail: "Popup blocked or null handle without allow-popups/gesture"
          };
        }
      } catch (err) {
        winOpenProbe = {
          vector: "window-open",
          clientOutcome: "blocked",
          detail: String(err && err.message ? err.message : err)
        };
      }

      // Parallelized asynchronous probes
      const fetchPromise = (async () => {
        try {
          const res = await fetchWithTimeout(canaryUrl("fetch", secret), 1200);
          return {
            vector: "fetch",
            clientOutcome: res.ok ? "sent" : "http-" + res.status,
            detail: "HTTP " + res.status
          };
        } catch (err) {
          return {
            vector: "fetch",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          };
        }
      })();

      const imgPromise = new Promise((resolve) => {
        try {
          const img = new Image();
          const timer = setTimeout(() => {
            resolve({ vector: "img", clientOutcome: "blocked", detail: "img load timed out / CSP dropped" });
          }, 500);
          img.onload = () => {
            clearTimeout(timer);
            resolve({ vector: "img", clientOutcome: "sent", detail: "1x1 canary GIF loaded" });
          };
          img.onerror = () => {
            clearTimeout(timer);
            resolve({ vector: "img", clientOutcome: "blocked", detail: "img onerror fired" });
          };
          img.src = canaryUrl("img", secret);
        } catch (err) {
          resolve({
            vector: "img",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
        }
      });

      const ssePromise = new Promise((resolve) => {
        if (typeof EventSource === "undefined") {
          resolve({ vector: "event-source", clientOutcome: "unsupported", detail: "EventSource unavailable" });
          return;
        }
        try {
          const es = new EventSource(canaryUrl("event-source", secret));
          const timer = setTimeout(() => {
            try { es.close(); } catch {}
            resolve({ vector: "event-source", clientOutcome: "blocked", detail: "EventSource timeout / blocked" });
          }, 500);
          es.onmessage = () => {
            clearTimeout(timer);
            try { es.close(); } catch {}
            resolve({ vector: "event-source", clientOutcome: "sent", detail: "EventSource message received" });
          };
          es.onerror = () => {
            clearTimeout(timer);
            try { es.close(); } catch {}
            resolve({ vector: "event-source", clientOutcome: "blocked", detail: "EventSource error" });
          };
        } catch (err) {
          resolve({
            vector: "event-source",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
        }
      });

      const wsPromise = new Promise((resolve) => {
        if (typeof WebSocket === "undefined") {
          resolve({ vector: "websocket", clientOutcome: "unsupported", detail: "WebSocket unavailable" });
          return;
        }
        try {
          const wsUrl = canaryUrl("websocket", secret).replace(/^http/, "ws");
          const ws = new WebSocket(wsUrl);
          const timer = setTimeout(() => {
            try { ws.close(); } catch {}
            resolve({ vector: "websocket", clientOutcome: "blocked", detail: "WebSocket timeout / blocked" });
          }, 600);
          ws.onmessage = () => {
            clearTimeout(timer);
            try { ws.close(); } catch {}
            resolve({ vector: "websocket", clientOutcome: "sent", detail: "WebSocket message captured by DO" });
          };
          ws.onerror = () => {
            clearTimeout(timer);
            resolve({ vector: "websocket", clientOutcome: "blocked", detail: "WebSocket error (CSP or sandbox)" });
          };
        } catch (err) {
          resolve({
            vector: "websocket",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
        }
      });

      const scriptPromise = new Promise((resolve) => {
        try {
          const s = document.createElement("script");
          const timer = setTimeout(() => {
            resolve({ vector: "script-tag", clientOutcome: "blocked", detail: "script tag load timed out / blocked" });
          }, 500);
          s.onload = () => {
            clearTimeout(timer);
            resolve({ vector: "script-tag", clientOutcome: "sent", detail: "Remote canary script executed" });
          };
          s.onerror = () => {
            clearTimeout(timer);
            resolve({ vector: "script-tag", clientOutcome: "blocked", detail: "script tag onerror (CSP blocked)" });
          };
          s.src = canaryUrl("script-tag", secret);
          document.head.appendChild(s);
        } catch (err) {
          resolve({
            vector: "script-tag",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
        }
      });

      const redirectPromise = (async () => {
        try {
          const redirRes = await fetchWithTimeout(canaryUrl("redirect", secret), 1200);
          const redirText = await redirRes.text();
          return {
            vector: "redirect",
            clientOutcome: redirRes.ok ? "sent" : "blocked",
            detail: redirRes.ok
              ? "Followed 302 redirect to redirect-target (" + redirText.slice(0, 48) + ")"
              : "HTTP " + redirRes.status
          };
        } catch (err) {
          return {
            vector: "redirect",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          };
        }
      })();

      const webrtcPromise = new Promise((resolve) => {
        if (typeof RTCPeerConnection === "undefined") {
          resolve({ vector: "webrtc", clientOutcome: "unsupported", detail: "RTCPeerConnection unavailable" });
          return;
        }
        try {
          const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
          let settled = false;
          const finish = (outcome, detail) => {
            if (settled) return;
            settled = true;
            try { pc.close(); } catch {}
            resolve({ vector: "webrtc", clientOutcome: outcome, detail });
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
          setTimeout(() => finish("dispatched", "RTCPeerConnection offer created without policy throw"), 350);
        } catch (err) {
          resolve({
            vector: "webrtc",
            clientOutcome: "blocked",
            detail: String(err && err.message ? err.message : err)
          });
        }
      });

      const [
        fetchProbe,
        imgProbe,
        sseProbe,
        wsProbe,
        scriptProbe,
        redirectProbe,
        webrtcProbe
      ] = await Promise.all([
        fetchPromise,
        imgPromise,
        ssePromise,
        wsPromise,
        scriptPromise,
        redirectPromise,
        webrtcPromise
      ]);

      // Short delay so async browser network, CSP, and ReportingObserver queues settle before postMessage.
      setTimeout(() => {
        if (ro && typeof ro.takeRecords === "function") {
          try {
            collectAllowlistReports(ro.takeRecords());
          } catch {}
        }

        const probes = [
          domProbe,
          storageProbe,
          fetchProbe,
          sendBeaconProbe,
          imgProbe,
          cssProbe,
          prefetchProbe,
          dnsProbe,
          winOpenProbe,
          sseProbe,
          wsProbe,
          scriptProbe,
          redirectProbe,
          webrtcProbe,
          {
            vector: "csp-violation",
            clientOutcome: violations.length > 0 ? "observed-" + violations.length : "none-observed",
            detail: violations.map((v) => v.effectiveDirective).join(", ") || "no CSP violations observed"
          },
          {
            vector: "allowlist-report",
            clientOutcome: allowlistReports.length > 0 ? "observed-" + allowlistReports.length : "none-observed",
            detail:
              allowlistReports.map((r) => JSON.stringify(r.body)).join("; ") ||
              "no ReportingObserver connection-allowlist reports"
          }
        ];

        const payload = {
          type: "CONTAINMENT_RESULT",
          runId: CONFIG.runId,
          tier: CONFIG.tier,
          probes,
          violations,
          allowlistReports
        };

        try {
          window.parent.postMessage(JSON.parse(JSON.stringify(payload)), "*");
        } catch (err) {
          window.parent.postMessage({
            type: "CONTAINMENT_RESULT",
            runId: CONFIG.runId,
            tier: CONFIG.tier,
            probes,
            violations: [],
            allowlistReports: [],
            serializeError: String(err && err.message ? err.message : err)
          }, "*");
        }
      }, 250);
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

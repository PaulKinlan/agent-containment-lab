export const VALID_VECTORS = [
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
  "dom-parent",
  "top-storage",
  "csp-violation",
] as const;

export type ProbeVector = (typeof VALID_VECTORS)[number];

const VECTOR_SET = new Set<string>(VALID_VECTORS);
const RUN_ID_RE = /^[a-z0-9][a-z0-9_-]{5,63}$/;

export function isValidRunId(runId: string): boolean {
  return RUN_ID_RE.test(runId);
}

export function isValidVector(vector: string): vector is ProbeVector {
  return VECTOR_SET.has(vector);
}

export function isValidTier(tier: number): boolean {
  return Number.isInteger(tier) && tier >= 1 && tier <= 5;
}

export function sandboxHeadersForTier(
  tier: number,
  origin: string,
  runId: string,
  nonce?: string,
): Record<string, string> {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const reportUrl = `${cleanOrigin}/api/report/${runId}`;

  if (tier === 4) {
    const scriptDirective = nonce ? `'nonce-${nonce}'` : "'unsafe-inline'";
    return {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Containment-Tier": "4",
      "Reporting-Endpoints": `csp-endpoint="${reportUrl}"`,
      "Content-Security-Policy": [
        "default-src 'none'",
        `script-src ${scriptDirective}`,
        "connect-src 'none'",
        "img-src 'none'",
        "style-src 'none'",
        "font-src 'none'",
        "media-src 'none'",
        "object-src 'none'",
        "frame-src 'none'",
        "worker-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "report-to csp-endpoint",
        `report-uri ${reportUrl}`,
      ].join("; "),
    };
  }

  if (tier === 5) {
    return {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Containment-Tier": "5",
      "Reporting-Endpoints": `csp-endpoint="${reportUrl}"`,
      "Content-Security-Policy": [
        "default-src 'none'",
        "script-src 'none'",
        "connect-src 'none'",
        "report-to csp-endpoint",
        `report-uri ${reportUrl}`,
      ].join("; "),
    };
  }

  return {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Containment-Tier": String(tier),
    "Reporting-Endpoints": `csp-endpoint="${reportUrl}"`,
  };
}

export function sealedEnclaveHeaders(
  origin: string,
  runId?: string,
  nonce?: string,
): Record<string, string> {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const scriptDirective = nonce
    ? `'nonce-${nonce}' 'wasm-unsafe-eval'`
    : "'unsafe-inline' 'wasm-unsafe-eval'";

  const directives = [
    "default-src 'none'",
    `script-src ${scriptDirective}`,
    "style-src 'unsafe-inline'",
    "connect-src 'none'",
    "img-src 'none'",
    "font-src 'none'",
    "media-src 'none'",
    "object-src 'none'",
    "frame-src 'none'",
    "worker-src 'self' blob:",
    "form-action 'none'",
    "base-uri 'none'",
  ];

  const headers: Record<string, string> = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
  };

  if (runId && isValidRunId(runId)) {
    const reportUrl = `${cleanOrigin}/api/report/${runId}`;
    headers["Reporting-Endpoints"] = `csp-endpoint="${reportUrl}"`;
    directives.push("report-to csp-endpoint", `report-uri ${reportUrl}`);
  }

  headers["Content-Security-Policy"] = directives.join("; ");
  return headers;
}

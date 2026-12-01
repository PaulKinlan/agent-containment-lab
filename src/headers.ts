export const FRAME_ANCESTORS_DIRECTIVE =
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*";

export const HOST_PAGE_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  "worker-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  FRAME_ANCESTORS_DIRECTIVE,
].join("; ");

export function applyStaticAssetHeaders(pathname: string, headers: Headers): Headers {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");

  if (pathname === "/" || pathname === "/index.html") {
    headers.set("Content-Security-Policy", HOST_PAGE_CSP);
    headers.set("Cache-Control", "no-cache");
  } else if (
    pathname === "/styles.css" ||
    pathname === "/app.js" ||
    (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
  ) {
    headers.set("Cache-Control", "no-cache");
  }

  return headers;
}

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
  "redirect",
  "redirect-target",
  "webrtc",
  "dom-parent",
  "top-storage",
  "csp-violation",
  "allowlist-report",
] as const;

export type ProbeVector = (typeof VALID_VECTORS)[number];

export type AllowlistPreset = "empty" | "response-origin" | "scoped-fetch" | "custom";

export interface ConnectionAllowlistOptions {
  origin: string;
  runId: string;
  preset: AllowlistPreset;
  reportOnly?: boolean;
  allowRedirects?: boolean;
  customEntries?: string[];
  extraHeaders?: Record<string, string>;
}

const VECTOR_SET = new Set<string>(VALID_VECTORS);
const RUN_ID_RE = /^[a-z0-9][a-z0-9_-]{5,63}$/;

export function isValidRunId(runId: string): boolean {
  return RUN_ID_RE.test(runId);
}

export function isValidVector(vector: string): vector is ProbeVector {
  return VECTOR_SET.has(vector);
}

export function isValidTier(tier: number): boolean {
  return Number.isInteger(tier) && tier >= 1 && tier <= 7;
}

function formatCustomEntries(entries: string[] | undefined): string[] {
  if (!Array.isArray(entries)) return [];
  const valid: string[] = [];
  for (const raw of entries.slice(0, 8)) {
    const trimmed = String(raw || "").trim().slice(0, 160);
    if (!trimmed) continue;
    if (trimmed === "response-origin") {
      valid.push("response-origin");
      continue;
    }
    // Reject CR/LF/quotes/whitespace/backslashes so HTTP Structured Field grammar stays intact.
    if (/[\r\n"'\\\s]/.test(trimmed)) continue;
    if (/^https:\/\/[a-zA-Z0-9.*:-]+(?:\/[^\s"']*)?$/.test(trimmed)) {
      valid.push(`"${trimmed}"`);
    }
  }
  return valid;
}

export function buildConnectionAllowlistValue(opts: ConnectionAllowlistOptions): {
  headerName: "Connection-Allowlist" | "Connection-Allowlist-Report-Only";
  headerValue: string;
  reportUrl: string;
} {
  const cleanOrigin = opts.origin.replace(/\/+$/, "");
  const reportUrl = `${cleanOrigin}/api/report/${opts.runId}`;

  let innerItems: string[] = [];
  if (opts.preset === "response-origin") {
    innerItems = ["response-origin"];
  } else if (opts.preset === "scoped-fetch") {
    innerItems = [`"${cleanOrigin}/api/canary/${opts.runId}/fetch"`];
  } else if (opts.preset === "custom") {
    innerItems = formatCustomEntries(opts.customEntries);
  }

  const innerList = `(${innerItems.join(" ")})`;
  const params: string[] = [];
  if (opts.allowRedirects) {
    params.push("redirects=allow");
  }
  params.push("report-to=ca-endpoint");

  return {
    headerName: opts.reportOnly ? "Connection-Allowlist-Report-Only" : "Connection-Allowlist",
    headerValue: `${innerList}; ${params.join("; ")}`,
    reportUrl,
  };
}

export function connectionAllowlistHeaders(
  opts: ConnectionAllowlistOptions,
): Record<string, string> {
  const { headerName, headerValue, reportUrl } = buildConnectionAllowlistValue(opts);
  return {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Reporting-Endpoints": `ca-endpoint="${reportUrl}"`,
    [headerName]: headerValue,
    ...(opts.extraHeaders ?? {}),
  };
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
        FRAME_ANCESTORS_DIRECTIVE,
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

  if (tier === 6) {
    return connectionAllowlistHeaders({
      origin: cleanOrigin,
      runId,
      preset: "empty",
      extraHeaders: { "X-Containment-Tier": "6" },
    });
  }

  if (tier === 7) {
    return connectionAllowlistHeaders({
      origin: cleanOrigin,
      runId,
      preset: "scoped-fetch",
      extraHeaders: { "X-Containment-Tier": "7" },
    });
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
    FRAME_ANCESTORS_DIRECTIVE,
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
    headers["Connection-Allowlist"] = "(); report-to=csp-endpoint";
    directives.push("report-to csp-endpoint", `report-uri ${reportUrl}`);
  } else {
    headers["Connection-Allowlist"] = "()";
  }

  headers["Content-Security-Policy"] = directives.join("; ");
  return headers;
}

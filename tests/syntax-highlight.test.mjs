import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter and public asset hygiene", () => {
  it("tokenizes JS + HTML setup snippets losslessly with expected token classes", () => {
    const sample = [
      "<!-- 1. Opaque null-origin frame -->",
      '<iframe sandbox="allow-scripts" src="/sandbox/tier/7?runId=run-demo"></iframe>',
      "// Comparison must not misparse as an HTML tag",
      "const active = now < expiresAt && count >= 7;",
      'const session = new TaintedSession();',
      'session.callSink("send_email", clean);',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"), "Expected comments highlighted");
    assert.ok(types.has("tag"), "Expected HTML tags highlighted");
    assert.ok(types.has("attr"), "Expected HTML attributes highlighted");
    assert.ok(types.has("str"), "Expected strings highlighted");
    assert.ok(types.has("kw"), "Expected JS keywords highlighted");
    assert.ok(types.has("num"), "Expected numbers highlighted");
    assert.ok(types.has("fn"), "Expected function calls highlighted");

    const expiresToken = tokens.find((t) => t.value.includes("expiresAt"));
    assert.equal(expiresToken?.type, "plain");
  });

  it("tokenizes JSON payloads losslessly with key, string, ok, deny, num, and kw tokens", () => {
    const sample = JSON.stringify(
      {
        status: "blocked",
        trust: "trusted",
        count: 3,
        enforced: true,
        target: "https://collector.example/drop",
      },
      null,
      2,
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"status"'));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"blocked"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"trusted"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "3"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "true"));
    assert.ok(tokens.some((t) => t.type === "str" && t.value.includes("collector.example")));
  });

  it("tokenizes HTTP security headers and Durable Object telemetry logs losslessly", () => {
    const sample = [
      "// Tier 6: WICG Connection-Allowlist zero-egress firewall",
      'Connection-Allowlist: (); report-to=ca-endpoint',
      'Reporting-Endpoints: ca-endpoint="https://lab.example/api/report/run-abc123"',
      "Content-Security-Policy: default-src 'none'; connect-src 'none'",
      "[12:00:01.234] CANARY-HIT tier=2 vector=fetch method=GET (secret_len=28)",
      "[12:00:02.456] ALLOWLIST-REPORT tier=browser-report vector=connection-allowlist method=POST (blocked)",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "cm" && t.value.startsWith("// Tier 6")));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "Connection-Allowlist:"));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "Content-Security-Policy:"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "CANARY-HIT"));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "ALLOWLIST-REPORT"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "'none'"));
  });

  it("keeps public client code and index.html free of unsafe HTML/script sinks and inline handlers", () => {
    const filesToCheck = [
      "public/index.html",
      "public/app.js",
      "public/lib/syntax-highlight.js",
      "public/lib/taint-engine.js",
    ];
    const unsafeSinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|srcdoc|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b/;

    for (const rel of filesToCheck) {
      const content = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(
        unsafeSinkRe.test(content),
        false,
        `Unexpected unsafe HTML/script sink reference in ${rel}`,
      );
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    // Only external <script type="module" src="/app.js"></script> is allowed in index.html
    const scriptTags = html.match(/<script\b[^>]*>/gi) || [];
    assert.equal(scriptTags.length, 1);
    assert.match(scriptTags[0], /src="\/app\.js"/);

    // Zero inline event handler attributes (onclick=, onload=, etc.)
    assert.equal(/\s+on[a-z]+\s*=/i.test(html), false, "Found inline on*= attribute in index.html");
    // Zero inline style attributes so strict style-src 'self' holds
    assert.equal(/\s+style\s*=/i.test(html), false, "Found inline style= attribute in index.html");
  });
});

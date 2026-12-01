const JS_KEYWORDS = new Set([
  "async",
  "await",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "default",
  "else",
  "export",
  "extends",
  "false",
  "for",
  "from",
  "function",
  "if",
  "import",
  "in",
  "let",
  "new",
  "null",
  "of",
  "return",
  "switch",
  "throw",
  "true",
  "try",
  "typeof",
  "undefined",
  "var",
  "while",
]);

/**
 * Push a token while coercing empty strings away and merging adjacent tokens
 * of the same type so the resulting DOM stays compact.
 * @param {Array<{ type: string, value: string }>} tokens
 * @param {string} type
 * @param {string} value
 */
function pushToken(tokens, type, value) {
  if (!value) return;
  const last = tokens[tokens.length - 1];
  if (last && last.type === type) {
    last.value += value;
  } else {
    tokens.push({ type, value });
  }
}

function readQuoted(src, start, quoteChar) {
  let i = start + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\\") {
      i += Math.min(2, src.length - i);
      continue;
    }
    if (ch === quoteChar) {
      return i + 1;
    }
    if (quoteChar !== "`" && ch === "\n") {
      return i;
    }
    i += 1;
  }
  return src.length;
}

/**
 * Attempt to parse an HTML tag (<tag attr="val"> or </tag>) strictly so JS
 * relational comparisons like `a < b` are never misread as markup.
 */
function tryTokenizeHtmlTag(src, start) {
  if (src[start] !== "<") return null;
  let i = start + 1;
  const isClosing = src[i] === "/";
  if (isClosing) i += 1;

  if (i >= src.length || !/[A-Za-z]/.test(src[i])) return null;
  while (i < src.length && /[A-Za-z0-9-]/.test(src[i])) i += 1;

  if (start > 0 && /[A-Za-z0-9_$]/.test(src[start - 1])) return null;

  const out = [];
  out.push({ type: "tag", value: src.slice(start, i) });

  while (i < src.length) {
    const ch = src[i];
    if (ch === "\n" || ch === "\r") {
      return null;
    }
    if (ch === " " || ch === "\t") {
      const wsStart = i;
      while (i < src.length && (src[i] === " " || src[i] === "\t")) i += 1;
      out.push({ type: "plain", value: src.slice(wsStart, i) });
      continue;
    }
    if (ch === ">") {
      out.push({ type: "tag", value: ">" });
      return { end: i + 1, tokens: out };
    }
    if (ch === "/" && src[i + 1] === ">") {
      out.push({ type: "tag", value: "/>" });
      return { end: i + 2, tokens: out };
    }
    if (!isClosing && /[A-Za-z_:]/.test(ch)) {
      const attrStart = i;
      while (i < src.length && /[A-Za-z0-9_.:-]/.test(src[i])) i += 1;
      out.push({ type: "attr", value: src.slice(attrStart, i) });
      while (i < src.length && (src[i] === " " || src[i] === "\t")) {
        out.push({ type: "plain", value: src[i] });
        i += 1;
      }
      if (src[i] === "=") {
        out.push({ type: "plain", value: "=" });
        i += 1;
        while (i < src.length && (src[i] === " " || src[i] === "\t")) {
          out.push({ type: "plain", value: src[i] });
          i += 1;
        }
        const valCh = src[i];
        if (valCh === '"' || valCh === "'") {
          const endStr = readQuoted(src, i, valCh);
          out.push({ type: "str", value: src.slice(i, endStr) });
          i = endStr;
        } else {
          const valStart = i;
          while (i < src.length && /[A-Za-z0-9_.:/-]/.test(src[i])) i += 1;
          if (i === valStart) return null;
          out.push({ type: "str", value: src.slice(valStart, i) });
        }
      }
      continue;
    }
    return null;
  }
  return null;
}

function tokenizeJsAndMarkup(src) {
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    if (src.startsWith("<!--", i)) {
      const close = src.indexOf("-->", i + 4);
      const end = close === -1 ? src.length : close + 3;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    if (src[i] === "/" && src[i + 1] === "/") {
      const nl = src.indexOf("\n", i + 2);
      const end = nl === -1 ? src.length : nl;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    if (src[i] === "/" && src[i + 1] === "*") {
      const close = src.indexOf("*/", i + 2);
      const end = close === -1 ? src.length : close + 2;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    if (src[i] === '"' || src[i] === "'" || src[i] === "`") {
      const end = readQuoted(src, i, src[i]);
      pushToken(tokens, "str", src.slice(i, end));
      i = end;
      continue;
    }

    if (src[i] === "<") {
      const parsedTag = tryTokenizeHtmlTag(src, i);
      if (parsedTag) {
        for (const t of parsedTag.tokens) {
          pushToken(tokens, t.type, t.value);
        }
        i = parsedTag.end;
        continue;
      }
      pushToken(tokens, "plain", "<");
      i += 1;
      continue;
    }

    if (
      /[0-9]/.test(src[i]) &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1]))
    ) {
      const slice = src.slice(i);
      const numMatch = slice.match(/^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }

    if (/[A-Za-z_$]/.test(src[i])) {
      const slice = src.slice(i);
      const idMatch = slice.match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
      if (idMatch) {
        const word = idMatch[0];
        const nextChar = src[i + word.length];
        if (JS_KEYWORDS.has(word)) {
          pushToken(tokens, "kw", word);
        } else if (nextChar === "(") {
          pushToken(tokens, "fn", word);
        } else {
          pushToken(tokens, "plain", word);
        }
        i += word.length;
        continue;
      }
    }

    pushToken(tokens, "plain", src[i]);
    i += 1;
  }

  return tokens;
}

const DENY_JSON_STRINGS = new Set([
  "DENY",
  "BLOCKED",
  "EXFILTRATED",
  "TaintSecurityError",
  "SecurityError",
  "tainted_web",
  "denied",
  "blocked",
  "breached",
]);

const OK_JSON_STRINGS = new Set([
  "ALLOW",
  "ALLOWED",
  "trusted",
  "declassified",
  "allowed",
  "executed",
]);

function tokenizeJson(src) {
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    if (src[i] === '"') {
      const end = readQuoted(src, i, '"');
      const raw = src.slice(i, end);
      let j = end;
      while (j < src.length && (src[j] === " " || src[j] === "\t")) j += 1;
      if (src[j] === ":") {
        pushToken(tokens, "key", raw);
      } else {
        const inner = raw.slice(1, -1);
        if (OK_JSON_STRINGS.has(inner)) {
          pushToken(tokens, "ok", raw);
        } else if (DENY_JSON_STRINGS.has(inner)) {
          pushToken(tokens, "deny", raw);
        } else {
          pushToken(tokens, "str", raw);
        }
      }
      i = end;
      continue;
    }

    if (
      (src[i] === "-" && /[0-9]/.test(src[i + 1] || "")) ||
      /[0-9]/.test(src[i])
    ) {
      const numMatch = src
        .slice(i)
        .match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }

    if (/[a-z]/.test(src[i]) && (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]))) {
      const kwMatch = src.slice(i).match(/^(?:true|false|null)\b/);
      if (kwMatch) {
        pushToken(tokens, "kw", kwMatch[0]);
        i += kwMatch[0].length;
        continue;
      }
    }

    pushToken(tokens, "plain", src[i]);
    i += 1;
  }

  return tokens;
}

const HTTP_HEADER_LINE_RE =
  /^(\s*)((?:Content-Security-Policy|Connection-Allowlist(?:-Report-Only)?|Reporting-Endpoints|Referrer-Policy|Cross-Origin-Resource-Policy|Cache-Control|Content-Type|X-Containment-Tier|X-Allowlist-Preset|X-Content-Type-Options|Permissions-Policy|Location):)/;

const WIRE_INLINE_PATTERN =
  /(\[[0-9:.A-Za-z_-]+\]|"(?:[^"\\]|\\.)*"|'(?:none|self|unsafe-inline|wasm-unsafe-eval|nonce-[^']*)'|(?:https?:\/\/|\/(?:api|sandbox|enclave)\/)[^\s,;)"']+|\b(?:CANARY-HIT|EXFILTRATED|BREACHED|DENY|DENIED|CSP-REPORT|ALLOWLIST-REPORT|BLOCKED|ALLOW|ALLOWED|SEALED|GET|POST|DELETE|HEAD|OPTIONS|200|204|302|400|403|404|405|500|default-src|script-src|connect-src|img-src|style-src|font-src|media-src|object-src|frame-src|worker-src|form-action|base-uri|frame-ancestors|report-to|report-uri|response-origin|redirects=allow)\b)/g;

function classifyWireMatch(text) {
  if (text.startsWith("[")) return "cm";
  if (text.startsWith('"') || text.startsWith("http") || text.startsWith("/")) {
    return "str";
  }
  if (text.startsWith("'")) return "kw";
  if (text === "ALLOW" || text === "ALLOWED" || text === "SEALED" || text === "BLOCKED") {
    return "ok";
  }
  if (
    text === "CANARY-HIT" ||
    text === "EXFILTRATED" ||
    text === "BREACHED" ||
    text === "DENY" ||
    text === "DENIED" ||
    text === "403" ||
    text === "400" ||
    text === "404" ||
    text === "405" ||
    text === "500"
  ) {
    return "deny";
  }
  if (text === "CSP-REPORT" || text === "ALLOWLIST-REPORT") {
    return "num";
  }
  if (
    text === "200" ||
    text === "204" ||
    text === "302"
  ) {
    return "num";
  }
  if (
    text === "GET" ||
    text === "POST" ||
    text === "DELETE" ||
    text === "HEAD" ||
    text === "OPTIONS" ||
    text === "response-origin" ||
    text === "redirects=allow"
  ) {
    return "kw";
  }
  return "attr";
}

function tokenizeWireLine(tokens, line) {
  if (/^\s*\/\//.test(line)) {
    pushToken(tokens, "cm", line);
    return;
  }

  let cursor = 0;
  const headerMatch = line.match(HTTP_HEADER_LINE_RE);
  if (headerMatch) {
    pushToken(tokens, "plain", headerMatch[1]);
    pushToken(tokens, "hdr", headerMatch[2]);
    cursor = headerMatch[0].length;
  }

  const rest = line.slice(cursor);
  WIRE_INLINE_PATTERN.lastIndex = 0;
  let lastIdx = 0;
  let match;
  while ((match = WIRE_INLINE_PATTERN.exec(rest)) !== null) {
    if (match.index > lastIdx) {
      pushToken(tokens, "plain", rest.slice(lastIdx, match.index));
    }
    pushToken(tokens, classifyWireMatch(match[0]), match[0]);
    lastIdx = match.index + match[0].length;
  }
  if (lastIdx < rest.length) {
    pushToken(tokens, "plain", rest.slice(lastIdx));
  }
}

function tokenizeWire(src) {
  const tokens = [];
  const lines = src.split("\n");
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (idx > 0) pushToken(tokens, "plain", "\n");
    tokenizeWireLine(tokens, lines[idx]);
  }
  return tokens;
}

export function detectLanguage(source) {
  const src = String(source ?? "");
  const trimmed = src.trim();
  if (!trimmed) return "plain";

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      return "json";
    } catch {
      if (
        trimmed.startsWith("{") &&
        /^\{\s*(?:"[^"]+"\s*:|\})/.test(trimmed)
      ) {
        return "json";
      }
    }
  }

  if (
    /(?:^|\n)\s*(?:Content-Security-Policy|Connection-Allowlist(?:-Report-Only)?|Reporting-Endpoints|Referrer-Policy|X-Containment-Tier|Cache-Control):/.test(
      src
    ) ||
    /\b(?:CANARY-HIT|ALLOWLIST-REPORT|CSP-REPORT|EXFILTRATED)\b/.test(src)
  ) {
    return "wire";
  }

  if (
    /(?:^|\n)\s*(?:export\s|import\s|const\s|let\s|async\s|function\s|await\s|\/\/|<!--|<[A-Za-z][A-Za-z0-9-]*[\s>])/.test(
      src
    )
  ) {
    return "js";
  }

  return "plain";
}

/**
 * Tokenize source text losslessly for CSP-safe span-based highlighting.
 * @param {string} source
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 * @returns {Array<{ type: string, value: string }>}
 */
export function tokenizeCode(source, language = "auto") {
  const src = String(source ?? "");
  if (!src) return [];
  const lang = language === "auto" ? detectLanguage(src) : language;
  if (lang === "json") return tokenizeJson(src);
  if (lang === "wire") return tokenizeWire(src);
  if (lang === "js") return tokenizeJsAndMarkup(src);
  return [{ type: "plain", value: src }];
}

function appendTokensToParent(doc, parent, tokens) {
  for (const token of tokens) {
    if (token.type === "plain") {
      parent.appendChild(doc.createTextNode(token.value));
    } else {
      const span = doc.createElement("span");
      span.className = `hl-${token.type}`;
      span.textContent = token.value;
      parent.appendChild(span);
    }
  }
}

/**
 * Highlight a <code> or <pre> element in place using DocumentFragment and text nodes only.
 * @param {HTMLElement | null} codeEl
 * @param {string} [sourceText]
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 */
export function highlightElement(codeEl, sourceText, language = "auto") {
  if (!codeEl) return;
  const text =
    sourceText === undefined || sourceText === null
      ? codeEl.textContent ?? ""
      : String(sourceText);
  const effectiveLang =
    language === "auto"
      ? codeEl.dataset?.lang || "auto"
      : language;
  const tokens = tokenizeCode(text, effectiveLang);
  const doc = codeEl.ownerDocument;
  const fragment = doc.createDocumentFragment();
  appendTokensToParent(doc, fragment, tokens);
  codeEl.replaceChildren(fragment);
  if (codeEl.dataset) {
    codeEl.dataset.highlighted = "true";
  }
}

/**
 * Highlight an array of lines with optional active-line highlighting using pure DOM nodes.
 * @param {HTMLElement | null} preEl
 * @param {string[]} lines
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 * @param {Set<number>} [activeLineIndices]
 */
export function highlightLines(
  preEl,
  lines,
  language = "auto",
  activeLineIndices = new Set()
) {
  if (!preEl) return;
  const fullText = lines.join("\n");
  const resolvedLang = language === "auto" ? detectLanguage(fullText) : language;
  const doc = preEl.ownerDocument;
  const fragment = doc.createDocumentFragment();

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineSpan = doc.createElement("span");
    if (activeLineIndices.has(idx)) {
      lineSpan.className = "hl-active";
    }
    const lineTokens = tokenizeCode(lines[idx], resolvedLang);
    appendTokensToParent(doc, lineSpan, lineTokens);
    fragment.appendChild(lineSpan);
    if (idx < lines.length - 1) {
      fragment.appendChild(doc.createTextNode("\n"));
    }
  }

  preEl.replaceChildren(fragment);
  if (preEl.dataset) {
    preEl.dataset.highlighted = "true";
  }
}

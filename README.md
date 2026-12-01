# agent-containment-lab

Standalone Cloudflare Worker + Durable Object lab probing browser containment boundaries, information-flow taint tracking, and zero-egress on-device AI enclaves.

## Capabilities

1. **Cross-Engine Containment Conformance Suite**
   - Executes real exfiltration and boundary probes (`fetch`, `sendBeacon`, `img`, CSS `background-image`, `<link rel="prefetch">`, `<link rel="dns-prefetch">`, `window.open`, `EventSource`, `WebSocket`, dynamic `<script>`, `parent.document`, `top.localStorage`, and CSP violations) across five tiers:
     - **Tier 1**: Same-origin unrestricted iframe
     - **Tier 2**: Collapsed sandbox (`sandbox="allow-scripts allow-same-origin"`)
     - **Tier 3**: Opaque sandbox (`sandbox="allow-scripts"`)
     - **Tier 4**: Opaque sandbox + strict HTTP CSP (`default-src 'none'; connect-src 'none'`) + `Reporting-Endpoints`
     - **Tier 5**: Dedicated `Worker` served with CSP `connect-src 'none'; script-src 'none'`
   - Verifies server-side captures in a per-run **Cloudflare SQLite Durable Object** (`CanarySession`) so client observations match edge network ground truth.
2. **Canvas-Style Information-Flow Taint Runtime**
   - Tracks `TRUSTED` vs `TAINTED_WEB` provenance with `WeakSet` + `Proxy` tagging and substring lineage checks, rejecting tainted arguments at privileged tool sinks unless filtered through a `Declassifier`.
3. **Sealed Private-AI Enclave**
   - Demonstrates a `connect-src 'none'` + `img-src 'none'` + `form-action 'none'` execution frame alongside live hardware detection for WebGPU, WebNN, `LanguageModel`, and `Summarizer`.

## Local Development & Verification

```bash
npm install
npm run types
npm run check
npm run dev
```

## Deploying & Connecting Cloudflare Workers Git Integration

Manual CLI deploy:

```bash
npx wrangler deploy
```

To enable automatic deployments from GitHub in the Cloudflare dashboard:
1. Open **Workers & Pages -> `agent-containment-lab` -> Settings -> Build**.
2. Connect the GitHub repository `PaulKinlan/agent-containment-lab` (`main` branch).
3. Set the deploy command to `npx wrangler deploy` (build command optional: `npm run check`).

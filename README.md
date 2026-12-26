# EU AI Act Risk Classifier & Annex IV Audit MCP (`eu-ai-act-risk-mcp`)

Zero-dependency, deterministic **Model Context Protocol (MCP)** server running on **Cloudflare Workers** (ESM) for technical pre-flight assessment against **Regulation (EU) 2024/1689 (EU AI Act)**.

> **Legal Disclaimer:** Automated technical and regulatory checklist based on Regulation (EU) 2024/1689 (EU AI Act). This software and its outputs do **not** constitute formal legal advice, conformity assessment, or official regulatory certification. Always verify applicability, national transposition, and subsequent EU amendments with qualified legal counsel and competent market surveillance authorities.


## Live Deployment (Cloudflare Workers)

- **Base URL:** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev`
- **MCP Streamable HTTP:** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/mcp`
- **Health:** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/health`
- **Registry Descriptor:** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/.well-known/mcp/server.json`
- **Pricing:** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/pricing`
- **Icon (SVG):** `https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/assets/icon.svg`

---

## Features & MCP Tools

All 4 tools are strictly deterministic, stateless, read-only (`readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: false`), and carry zero runtime npm dependencies:

| Tool | Purpose | Key Regulation Coverage |
|---|---|---|
| `classify_ai_system_risk` | Multi-layer risk classification | **Art. 5(1)(a)-(h)** Prohibited practices (8), **Art. 6(1) + Annex I**, **Art. 6(2) + Annex III** (8 domains), **Art. 6(3)** derogation & profiling override, **Art. 51-55** GPAI (`>= 10^25 FLOPs`), **Art. 50** Limited Risk, **Minimal Risk** (Art. 95) |
| `generate_art50_disclosure` | Transparency notice generator (`EN`, `DE`, `SK`, `FR`) | **Art. 50(1)-(4)** escaped HTML, machine-readable JSON, Markdown, and **C2PA v2.1 / IPTC / XMP** provenance recommendations |
| `audit_annex4_readiness` | Technical documentation readiness scorer (`0-100`, `A-F`) | **All 9 mandatory sections of Annex IV**, weighted scoring, missing deliverables, `P0/P1/P2` action plan, **Art. 18** 10-year retention note |
| `check_gpai_obligations` | General-Purpose AI provider obligation checker | **Art. 53** (Annex XI/XII, copyright policy, training content summary), **Art. 53(2)** open-source partial exemption, **Art. 54** EU representative, **Art. 55** systemic risk (`10^25 FLOPs`), **Art. 111(3)** grace period |

---

## Endpoints

| Method | Path | Auth / Quota | Purpose |
|---|---|---|---|
| `GET` | `/health` | Free | Service status, version, tool list, `x402` state |
| `GET` | `/.well-known/mcp/server.json` | Free | Official MCP Registry `2025-12-11` descriptor |
| `GET` | `/pricing` | Free | Free tier, `x402 v2` Base USDC, and Polar.sh tiers |
| `GET` | `/assets/icon.svg` | Free | 512x512 dark vector SVG icon |
| `POST` | `/mcp` | Free discovery; metered `tools/call` | Streamable HTTP JSON-RPC 2.0 MCP endpoint |
| `POST` | `/api/v1/classify` | Metered | Direct REST alias for `classify_ai_system_risk` |
| `POST` | `/api/v1/art50` | Metered | Direct REST alias for `generate_art50_disclosure` |
| `POST` | `/api/v1/annex4` | Metered | Direct REST alias for `audit_annex4_readiness` |
| `POST` | `/api/v1/gpai` | Metered | Direct REST alias for `check_gpai_obligations` |

---

## Monetization & Quota (`HTTP 402 / x402 v2`)

- **Free Tier:** `50` tool calls/day per salted SHA-256 client fingerprint (no raw IP storage). Discovery endpoints (`/health`, `server.json`, `initialize`, `tools/list`) never consume quota.
- **x402 v2 Micropayments:** `$0.02 USDC` per call on **Base (`eip155:8453`)** (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`). Fail-closed when `X402_PAY_TO` is unset or invalid. Facilitator URL is SSRF-validated (public HTTPS only) and payment headers are SHA-256 deduplicated against replay attacks.
- **Polar.sh License Keys:** Optional `X-License-Key` header verified against Polar Customer Portal API.
- **Billing Gateway Integration:** Optional constant-time `X-Internal-Secret` check for metered gateway routing (`Bearer <api-key>` handled upstream).

---

## Quick Start & Verification

Requires Node.js >= 22 (zero `npm install` needed):

```bash
npm run check
npm test
```

## Deploy to Cloudflare Workers

```bash
npx wrangler login
npx wrangler secret put IP_HASH_SALT
npx wrangler deploy
```

To enable `x402 v2` Base USDC payments, set your public receiving EVM address (`X402_PAY_TO`, never a private key) inside `wrangler.toml` `[vars]`. To share rate-limit counters and replay protection globally across edge PoPs, uncomment the `[[kv_namespaces]]` binding (`RATE_LIMIT_KV`).

---

## Security Highlights

- Zero external npm dependencies and zero `eval()` / dynamic code execution.
- Bounded streaming body reads (`256 KB` cap -> HTTP `413`).
- Strict security headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- Strict HTML escaping on all generated Art. 50 disclosure markup (XSS-safe).
- Pure Web Crypto SHA-256 constant-time comparisons and salted IP hashing.

## License

MIT — see [LICENSE](LICENSE).

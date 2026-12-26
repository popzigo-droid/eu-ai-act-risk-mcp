/**
 * Static constants for EU AI Act Risk Classifier MCP Server (Regulation (EU) 2024/1689).
 * Zero secrets, zero runtime side effects, zero external dependencies.
 */

export const SERVICE_NAME = "eu-ai-act-risk-mcp";
export const REGISTRY_NAME = "dev.pages.emavema-tools/eu-ai-act-risk-mcp";
export const SERVICE_VERSION = "1.0.0";
export const MCP_PROTOCOL_VERSION = "2025-11-25";
export const SUPPORTED_MCP_VERSIONS = Object.freeze([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);

export const REGULATION_REF = "Regulation (EU) 2024/1689 (EU AI Act)";
export const EUR_LEX_URL = "https://eur-lex.europa.eu/eli/reg/2024/1689/oj";

export const LEGAL_DISCLAIMER =
  "Automated technical and regulatory checklist based on Regulation (EU) 2024/1689 (EU AI Act). This output is NOT formal legal advice, conformity assessment, or official regulatory certification. Verify applicability, national transposition, and any subsequent EU Omnibus amendments with qualified legal counsel and competent market surveillance authorities.";

export const DEFAULT_FREE_DAILY_LIMIT = 50;
export const DEFAULT_X402_PRICE_USDC_UNITS = "20000"; // $0.02 USDC (6 decimals)
export const DEFAULT_X402_FACILITATOR_URL = "https://x402.org/facilitator";
export const BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const DEFAULT_POLAR_ORG_ID = "b06ca757-41b6-4f2a-b198-c9b367f900c5";

export const MAX_REQUEST_BYTES = 262_144; // 256 KB bounded JSON input
export const EXTERNAL_API_TIMEOUT_MS = 5_000;

export const GATEWAY_METADATA = Object.freeze({
  direct_mcp_url: "https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/mcp",
  metered_gateway_url: "https://ema-mcp-billing-gateway.ema-eu-compliance-mcp.workers.dev/v1/eu-ai-act-risk/mcp",
  icon_url: "https://ema-eu-ai-act-risk-mcp.ema-eu-compliance-mcp.workers.dev/assets/icon.svg",
  website_url: "https://emavema-tools.pages.dev/",
});

export const POLAR_CHECKOUTS = Object.freeze({
  pro_license_19_eur: Object.freeze({
    name: "EAA / WCAG 2.2 Compliance Gate Pro — Lifetime Key",
    price_eur: 19.0,
    daily_limit: 2500,
    url: "https://buy.polar.sh/polar_cl_LB08HUdtWL7x9Q8f776ajm4vNYL3IVmt7v2Cj11NT03",
  }),
  compliance_kit_39_eur: Object.freeze({
    name: "EU AI Act Art. 50 + EmpCo & BFSG Self-Serve Compliance Kit",
    price_eur: 39.0,
    daily_limit: 5000,
    url: "https://buy.polar.sh/polar_cl_V09QiG6FZkSMgaiZFyrVDVejzsRkEPhCoieAZ0chSRv",
  }),
  rapid_audit_79_eur: Object.freeze({
    name: "EU EAA / WCAG 2.2 Rapid Audit & Fix Pack",
    price_eur: 79.0,
    daily_limit: 10000,
    url: "https://buy.polar.sh/polar_cl_Rxx1CeY1wpkO9Lk5tNhZ3NnFS7fegg4YzlDuP0iTM0Z",
  }),
  dach_bfsg_149_eur: Object.freeze({
    name: "BFSG/EAA Barrierefreiheits-Audit PRO (E-Shop Fix-Paket)",
    price_eur: 149.0,
    daily_limit: 25000,
    url: "https://buy.polar.sh/polar_cl_9VSMlyoEKychd4gxon20TIvjPpY0LB1xrjhy822rBI1",
  }),
  portal_url: "https://polar.sh/ema/portal",
});

export const TIMELINE_MILESTONES = Object.freeze({
  entry_into_force: "2024-08-01",
  prohibited_and_ai_literacy: "2025-02-02",
  gpai_governance_penalties: "2025-08-02",
  general_application_annex_iii_art50: "2026-08-02",
  annex_i_safety_components: "2027-08-02",
  legacy_gpai_compliance: "2027-08-02",
});

export const PENALTY_TIERS = Object.freeze({
  PROHIBITED_ART5: Object.freeze({
    article: "Art. 99(3)",
    max_eur: 35_000_000,
    max_turnover_pct: 7,
    summary: "Up to EUR 35,000,000 or 7% of total worldwide annual turnover (whichever is higher); SMEs/start-ups capped at the lower figure per Art. 99(6).",
  }),
  CORE_OBLIGATIONS: Object.freeze({
    article: "Art. 99(4)",
    max_eur: 15_000_000,
    max_turnover_pct: 3,
    summary: "Up to EUR 15,000,000 or 3% of total worldwide annual turnover (whichever is higher) for non-compliance with High-Risk, Art. 50, or operator duties.",
  }),
  INCORRECT_INFO: Object.freeze({
    article: "Art. 99(5)",
    max_eur: 7_500_000,
    max_turnover_pct: 1,
    summary: "Up to EUR 7,500,000 or 1% of total worldwide annual turnover for supplying incorrect, incomplete, or misleading information.",
  }),
  GPAI_MODELS: Object.freeze({
    article: "Art. 101(1)",
    max_eur: 15_000_000,
    max_turnover_pct: 3,
    summary: "Up to EUR 15,000,000 or 3% of total worldwide annual turnover for GPAI model providers infringing Chapter V obligations.",
  }),
  NONE: Object.freeze({
    article: "Art. 95",
    max_eur: 0,
    max_turnover_pct: 0,
    summary: "No tier-specific administrative fine for voluntary codes of conduct, though general AI literacy (Art. 4) and consumer/GDPR laws still apply.",
  }),
});

export const SYSTEMIC_RISK_FLOPS_EXPONENT = 25;
export const SYSTEMIC_RISK_FLOPS_LABEL = "1e25";

export function getFreeDailyLimit(env) {
  const n = Number(env?.FREE_DAILY_LIMIT);
  if (Number.isInteger(n) && n >= 1 && n <= 10_000) return n;
  return DEFAULT_FREE_DAILY_LIMIT;
}

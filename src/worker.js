/**
 * Cloudflare Worker ESM Entrypoint: eu-ai-act-risk-mcp
 * Stateless, zero-dependency MCP Server for EU AI Act (Regulation (EU) 2024/1689).
 *
 * Routes:
 *   GET  /health                        -> Service metadata, tool list, x402 status
 *   GET  /.well-known/mcp/server.json   -> Official MCP Registry 2025-12-11 metadata
 *   GET  /server.json                   -> Alias for server.json
 *   GET  /pricing                       -> Free tier + x402 v2 ($0.02 USDC Base) + Polar tiers
 *   GET  /assets/icon.svg               -> 512x512 dark vector icon
 *   POST /mcp                           -> Streamable HTTP JSON-RPC 2.0 MCP endpoint
 *   POST /api/v1/classify               -> Direct REST shortcut for classify_ai_system_risk
 *   POST /api/v1/art50                  -> Direct REST shortcut for generate_art50_disclosure
 *   POST /api/v1/annex4                 -> Direct REST shortcut for audit_annex4_readiness
 *   POST /api/v1/gpai                   -> Direct REST shortcut for check_gpai_obligations
 */

import { authorizeToolCall, isValidEvmAddress } from "./billing.js";
import {
  BASE_USDC_CONTRACT,
  DEFAULT_X402_PRICE_USDC_UNITS,
  EUR_LEX_URL,
  GATEWAY_METADATA,
  LEGAL_DISCLAIMER,
  MAX_REQUEST_BYTES,
  POLAR_CHECKOUTS,
  REGISTRY_NAME,
  REGULATION_REF,
  SERVICE_NAME,
  SERVICE_VERSION,
  getFreeDailyLimit,
} from "./constants.js";
import { ICON_SVG } from "./icon.js";
import { MCP_TOOLS, TOOL_HANDLERS, handleMcpJsonRpc } from "./mcp_rpc.js";
import { buildCorsHeaders, jsonResponse, logJson, readBoundedText } from "./security.js";

const REST_TOOL_ROUTES = Object.freeze({
  "/api/v1/classify": "classify_ai_system_risk",
  "/api/v1/art50": "generate_art50_disclosure",
  "/api/v1/annex4": "audit_annex4_readiness",
  "/api/v1/gpai": "check_gpai_obligations",
});

function buildServerJsonDocument(env) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    name: REGISTRY_NAME,
    title: "EU AI Act Risk Classifier & Annex IV Audit MCP",
    description:
      "EU AI Act 2024/1689 risk classifier, Art. 50 disclosure & Annex IV audit MCP (not legal advice).",
    websiteUrl: GATEWAY_METADATA.website_url,
    version: String(env?.SERVICE_VERSION || SERVICE_VERSION),
    icons: [
      {
        src: GATEWAY_METADATA.icon_url,
        mimeType: "image/svg+xml",
        sizes: ["512x512", "any"],
        theme: "dark",
      },
    ],
    remotes: [
      {
        type: "streamable-http",
        url: GATEWAY_METADATA.direct_mcp_url,
      },
    ],
    _meta: {
      metered_gateway_remote: {
        type: "streamable-http",
        url: GATEWAY_METADATA.metered_gateway_url,
        headers: [
          {
            name: "Authorization",
            description: "Optional Bearer API key for higher daily quota (50 req/day free without key).",
            isRequired: false,
            isSecret: true,
          },
        ],
      },
      x402: {
        version: 2,
        network: "eip155:8453",
        asset: "USDC",
        asset_contract: BASE_USDC_CONTRACT,
        price_usdc_units: String(env?.X402_PRICE_USDC_UNITS || DEFAULT_X402_PRICE_USDC_UNITS),
        status: isValidEvmAddress(String(env?.X402_PAY_TO || "")) ? "ACTIVE" : "READY_AWAITING_MERCHANT_WALLET",
      },
      regulation: REGULATION_REF,
      disclaimer: LEGAL_DISCLAIMER,
    },
  };
}

function buildPricingDocument(env) {
  const payTo = String(env?.X402_PAY_TO || "").trim();
  const x402Active = isValidEvmAddress(payTo);
  const rawUnits = String(env?.X402_PRICE_USDC_UNITS || DEFAULT_X402_PRICE_USDC_UNITS).trim();
  const units = /^\d+$/.test(rawUnits) && Number(rawUnits) > 0 ? rawUnits : DEFAULT_X402_PRICE_USDC_UNITS;
  return {
    service: SERVICE_NAME,
    version: String(env?.SERVICE_VERSION || SERVICE_VERSION),
    regulation: REGULATION_REF,
    tiers: {
      free: {
        price_eur: 0,
        daily_limit: getFreeDailyLimit(env),
        auth: "none (salted SHA-256 fingerprint, zero raw IP persistence)",
      },
      x402_pay_per_call: {
        protocol: "x402 v2 (HTTP 402 Payment Required)",
        status: x402Active ? "ACTIVE" : "READY_AWAITING_MERCHANT_WALLET",
        network: "eip155:8453",
        asset: "USDC",
        asset_contract: BASE_USDC_CONTRACT,
        price_usdc_units: units,
        price_usd: `$${(Number(units) / 1_000_000).toFixed(2)}/call`,
        header: "PAYMENT-SIGNATURE",
      },
      polar_pro_license: POLAR_CHECKOUTS.pro_license_19_eur,
      polar_compliance_kit: POLAR_CHECKOUTS.compliance_kit_39_eur,
      polar_rapid_audit: POLAR_CHECKOUTS.rapid_audit_79_eur,
      polar_dach_bfsg: POLAR_CHECKOUTS.dach_bfsg_149_eur,
    },
    portal_url: POLAR_CHECKOUTS.portal_url,
    disclaimer: LEGAL_DISCLAIMER,
  };
}

export async function handleRequest(request, env = {}, ctx = null, fetchImpl = fetch) {
  const reqId = crypto.randomUUID();
  const corsHeaders = buildCorsHeaders(request, env);
  const baseHeaders = { ...corsHeaders, "X-Request-Id": reqId };
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: baseHeaders });
  }

  try {
    if (method === "GET" && (pathname === "/" || pathname === "/health")) {
      return jsonResponse(
        {
          ok: true,
          service: SERVICE_NAME,
          registry_name: REGISTRY_NAME,
          version: String(env?.SERVICE_VERSION || SERVICE_VERSION),
          regulation: REGULATION_REF,
          eur_lex_url: EUR_LEX_URL,
          tools: MCP_TOOLS.map((t) => t.name),
          free_daily_limit: getFreeDailyLimit(env),
          x402_status: isValidEvmAddress(String(env?.X402_PAY_TO || ""))
            ? "ACTIVE"
            : "READY_AWAITING_MERCHANT_WALLET",
          endpoints: {
            mcp: "/mcp",
            server_json: "/.well-known/mcp/server.json",
            pricing: "/pricing",
            icon: "/assets/icon.svg",
            rest: Object.keys(REST_TOOL_ROUTES),
          },
          disclaimer: LEGAL_DISCLAIMER,
        },
        200,
        {},
        baseHeaders
      );
    }

    if (method === "GET" && (pathname === "/.well-known/mcp/server.json" || pathname === "/server.json")) {
      return jsonResponse(buildServerJsonDocument(env), 200, {}, baseHeaders);
    }

    if (method === "GET" && pathname === "/pricing") {
      return jsonResponse(buildPricingDocument(env), 200, {}, baseHeaders);
    }

    if (method === "GET" && pathname === "/assets/icon.svg") {
      return new Response(ICON_SVG, {
        status: 200,
        headers: {
          ...baseHeaders,
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    if (pathname === "/mcp") {
      if (method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Method Not Allowed. Use POST with JSON-RPC 2.0 payload." },
          405,
          { Allow: "POST, OPTIONS" },
          baseHeaders
        );
      }
      const body = await readBoundedText(request, MAX_REQUEST_BYTES);
      if (body.tooLarge) {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: `Request body exceeds ${MAX_REQUEST_BYTES} bytes.` },
          },
          413,
          {},
          baseHeaders
        );
      }
      let parsed;
      try {
        parsed = JSON.parse(body.text || "");
      } catch {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error: invalid JSON payload." },
          },
          400,
          {},
          baseHeaders
        );
      }
      logJson("info", reqId, "mcp_request", { rpc_method: typeof parsed?.method === "string" ? parsed.method : "invalid" });
      return handleMcpJsonRpc(parsed, request, env, baseHeaders, fetchImpl);
    }

    if (Object.prototype.hasOwnProperty.call(REST_TOOL_ROUTES, pathname)) {
      if (method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Method Not Allowed. Use POST with a JSON body." },
          405,
          { Allow: "POST, OPTIONS" },
          baseHeaders
        );
      }
      const body = await readBoundedText(request, MAX_REQUEST_BYTES);
      if (body.tooLarge) {
        return jsonResponse(
          { ok: false, error: `Request body exceeds ${MAX_REQUEST_BYTES} bytes.` },
          413,
          {},
          baseHeaders
        );
      }
      let parsed;
      try {
        parsed = body.text.trim() ? JSON.parse(body.text) : {};
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON request body." }, 400, {}, baseHeaders);
      }

      const auth = await authorizeToolCall(request, request.url, env, fetchImpl);
      if (!auth.authorized) {
        return jsonResponse(auth.paymentRequired, 402, auth.headers, baseHeaders);
      }

      const toolName = REST_TOOL_ROUTES[pathname];
      const result = TOOL_HANDLERS[toolName](parsed);
      const status = result?.ok === false ? 400 : 200;
      logJson("info", reqId, "rest_tool_call", { tool: toolName, tier: auth.tier, status });
      return jsonResponse(result, status, auth.headers, baseHeaders);
    }

    return jsonResponse(
      { ok: false, error: "Not Found", path: pathname },
      404,
      {},
      baseHeaders
    );
  } catch (err) {
    logJson("error", reqId, "unhandled_error", {
      message: err instanceof Error ? err.message : String(err),
    });
    return jsonResponse(
      { ok: false, error: "Internal Server Error", req_id: reqId },
      500,
      {},
      baseHeaders
    );
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx, fetch);
  },
};

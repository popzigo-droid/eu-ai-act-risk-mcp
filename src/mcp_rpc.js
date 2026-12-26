/**
 * Model Context Protocol (MCP) JSON-RPC 2.0 Handler for Streamable HTTP transport.
 * Supports: initialize, notifications/initialized, ping, tools/list, tools/call.
 * All 4 tools carry readOnly/idempotent annotations for MCP directory quality scoring.
 */

import { auditAnnex4Readiness } from "./annex4_checklist.js";
import { generateArt50Disclosure } from "./art50_disclosure.js";
import { authorizeToolCall } from "./billing.js";
import { classifyAiSystemRisk } from "./classifier.js";
import {
  GATEWAY_METADATA,
  LEGAL_DISCLAIMER,
  MCP_PROTOCOL_VERSION,
  SERVICE_NAME,
  SERVICE_VERSION,
  SUPPORTED_MCP_VERSIONS,
} from "./constants.js";
import { checkGpaiObligations } from "./gpai_checker.js";
import { jsonResponse } from "./security.js";

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "classify_ai_system_risk",
    title: "Classify AI System Risk (EU AI Act)",
    description:
      "Deterministically classify an AI system under Regulation (EU) 2024/1689: Prohibited (Art. 5), High-Risk (Art. 6 + Annex I / Annex III 8 domains), GPAI / Systemic Risk (Art. 51-55, >=10^25 FLOPs), Limited Risk (Art. 50), or Minimal Risk. Returns exact article citations, timelines, penalty references, and recommended follow-up tools. Automated technical checklist, not formal legal advice.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: true,
      properties: {
        system_name: { type: "string", description: "Display name of the AI system." },
        description: {
          type: "string",
          description: "Plain-English description of purpose, users, and context for signal detection.",
        },
        role: {
          type: "string",
          enum: ["provider", "deployer", "importer", "distributor", "product_manufacturer", "authorized_representative"],
          default: "provider",
        },
        eu_market_placed: { type: "boolean", default: true },
        prohibited_practices: {
          type: "array",
          items: {
            type: "string",
            enum: [
              "subliminal_manipulation",
              "vulnerability_exploitation",
              "social_scoring",
              "predictive_policing_profiling",
              "facial_image_scraping",
              "workplace_education_emotion_recognition",
              "biometric_categorisation_sensitive",
              "realtime_biometric_id_public",
            ],
          },
        },
        emotion_medical_or_safety_exception: { type: "boolean", default: false },
        annex_i_safety_component: { type: "boolean", default: false },
        annex_iii_domains: {
          type: "array",
          items: {
            type: "string",
            enum: [
              "biometrics",
              "critical_infrastructure",
              "education_vocational_training",
              "employment_workers_management",
              "essential_private_public_services",
              "law_enforcement",
              "migration_asylum_border",
              "administration_justice_democratic",
            ],
          },
        },
        art6_3_exception_claims: {
          type: "array",
          items: {
            type: "string",
            enum: [
              "narrow_procedural_task",
              "improve_human_activity",
              "detect_decision_patterns",
              "preparatory_task",
            ],
          },
        },
        profiling_natural_persons: { type: "boolean", default: false },
        gpai_model: { type: "boolean", default: false },
        training_compute_flops: {
          oneOf: [{ type: "number" }, { type: "string" }],
          description: 'Cumulative training compute in FLOPs, e.g. "2.5e25" or "10^25".',
        },
        open_source_gpai: { type: "boolean", default: false },
        designated_by_commission_systemic: { type: "boolean", default: false },
        transparency_triggers: {
          type: "array",
          items: {
            type: "string",
            enum: [
              "chatbot_human_interaction",
              "synthetic_content_audio_image_video_text",
              "emotion_recognition_or_biometric_categorisation",
              "deepfake_media",
              "public_interest_ai_text",
            ],
          },
        },
      },
    },
  },
  {
    name: "generate_art50_disclosure",
    title: "Generate Art. 50 Transparency Disclosure",
    description:
      "Generate human- and machine-readable EU AI Act Article 50 transparency notices in EN, DE, SK, or FR (escaped HTML, JSON, Markdown) with C2PA/IPTC/XMP provenance metadata guidance. Not formal legal advice.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["content_type"],
      properties: {
        content_type: {
          type: "string",
          enum: ["chatbot", "synthetic_media", "deepfake", "emotion_biometric", "public_interest_text"],
        },
        language: { type: "string", enum: ["en", "de", "sk", "fr"], default: "en" },
        format: { type: "string", enum: ["all", "html", "json", "markdown"], default: "all" },
        provider_name: { type: "string" },
        system_name: { type: "string" },
        model_name: { type: "string" },
        human_editorial_oversight: { type: "boolean", default: false },
        c2pa_signed: { type: "boolean", default: false },
        contact_email: { type: "string" },
        effective_date: { type: "string", description: "ISO date YYYY-MM-DD (default: 2026-08-02)." },
      },
    },
  },
  {
    name: "audit_annex4_readiness",
    title: "Audit Annex IV Technical Documentation",
    description:
      "Score technical documentation readiness across all 9 mandatory sections of EU AI Act Annex IV (0-100 score, A-F grade, missing deliverables, prioritised P0/P1/P2 action plan, Art. 18 10-year retention reminder). Not formal legal advice.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        system_name: { type: "string" },
        is_high_risk: { type: "boolean", default: true },
        sections: {
          type: "object",
          description:
            "Map of section_1_general_description .. section_9_post_market_monitoring (or shorthand 1..9) to boolean, status string ('complete'|'partial'|'missing'), or object { status, completion_pct, evidence_summary, artifacts, owner, updated_at }.",
          additionalProperties: true,
        },
      },
    },
  },
  {
    name: "check_gpai_obligations",
    title: "Check GPAI Model Obligations (Art. 51-55)",
    description:
      "Evaluate General-Purpose AI (GPAI) model obligations under Chapter V (Art. 53, open-source exemption Art. 53(2), non-EU authorised rep Art. 54, systemic risk >=10^25 FLOPs Art. 55, legacy grace period Art. 111(3)). Not formal legal advice.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        model_name: { type: "string" },
        provider_name: { type: "string" },
        training_compute_flops: {
          oneOf: [{ type: "number" }, { type: "string" }],
          description: 'Cumulative training compute in FLOPs, e.g. "1e25", "5e24", or "10^25".',
        },
        designated_by_commission_systemic: { type: "boolean", default: false },
        high_impact_capabilities_reported: { type: "boolean", default: false },
        open_source_license: { type: "boolean", default: false },
        weights_and_architecture_public: { type: "boolean", default: false },
        usage_info_public: { type: "boolean", default: false },
        placed_on_eu_market: { type: "boolean", default: true },
        provider_established_in_eu: { type: "boolean", default: true },
        placed_before_2025_08_02: { type: "boolean", default: false },
        has_technical_documentation: { type: "boolean", default: false },
        has_downstream_info_pack: { type: "boolean", default: false },
        has_copyright_policy: { type: "boolean", default: false },
        has_training_content_summary: { type: "boolean", default: false },
        has_eu_authorized_rep: { type: "boolean", default: false },
        has_model_evaluations_red_team: { type: "boolean", default: false },
        has_systemic_risk_mitigation: { type: "boolean", default: false },
        has_incident_reporting_process: { type: "boolean", default: false },
        has_cybersecurity_protection: { type: "boolean", default: false },
      },
    },
  },
]);

export const TOOL_HANDLERS = Object.freeze({
  classify_ai_system_risk: classifyAiSystemRisk,
  generate_art50_disclosure: generateArt50Disclosure,
  audit_annex4_readiness: auditAnnex4Readiness,
  check_gpai_obligations: checkGpaiObligations,
});

function rpcSuccess(id, result, extraHeaders, baseHeaders) {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, result }, 200, extraHeaders, baseHeaders);
}

function rpcError(id, code, message, data, httpStatus = 200, extraHeaders = {}, baseHeaders) {
  const errObj = { code, message };
  if (data !== undefined) errObj.data = data;
  return jsonResponse(
    { jsonrpc: "2.0", id: id ?? null, error: errObj },
    httpStatus,
    extraHeaders,
    baseHeaders
  );
}

export async function handleMcpJsonRpc(payload, request, env, corsHeaders, fetchImpl = fetch) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return rpcError(null, -32600, "Invalid Request: expected a single JSON-RPC 2.0 object.", undefined, 400, {}, corsHeaders);
  }
  const { jsonrpc, id, method, params } = payload;
  if (jsonrpc !== "2.0" || typeof method !== "string" || !method.trim()) {
    return rpcError(id ?? null, -32600, "Invalid Request: jsonrpc='2.0' and non-empty method are required.", undefined, 400, {}, corsHeaders);
  }

  // Notifications have no id field
  if (method.startsWith("notifications/")) {
    return new Response(null, { status: 202, headers: corsHeaders });
  }

  if (method === "initialize") {
    const requestedVersion = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
    const protocolVersion = SUPPORTED_MCP_VERSIONS.includes(requestedVersion)
      ? requestedVersion
      : MCP_PROTOCOL_VERSION;
    return rpcSuccess(
      id,
      {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: SERVICE_NAME,
          version: String(env?.SERVICE_VERSION || SERVICE_VERSION),
          title: "EU AI Act Risk Classifier & Annex IV Audit MCP",
          websiteUrl: GATEWAY_METADATA.website_url,
          icons: [
            {
              src: GATEWAY_METADATA.icon_url,
              mimeType: "image/svg+xml",
              sizes: ["512x512", "any"],
              theme: "dark",
            },
          ],
        },
        instructions: LEGAL_DISCLAIMER,
      },
      { "MCP-Protocol-Version": protocolVersion },
      corsHeaders
    );
  }

  if (method === "ping") {
    return rpcSuccess(id, {}, {}, corsHeaders);
  }

  if (method === "tools/list") {
    return rpcSuccess(id, { tools: MCP_TOOLS }, {}, corsHeaders);
  }

  if (method === "tools/call") {
    const toolName = typeof params?.name === "string" ? params.name.trim() : "";
    const args = params?.arguments === undefined ? {} : params.arguments;
    if (!toolName || !Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, toolName)) {
      return rpcError(
        id,
        -32602,
        `Unknown tool "${toolName}". Available tools: ${Object.keys(TOOL_HANDLERS).join(", ")}.`,
        undefined,
        200,
        {},
        corsHeaders
      );
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return rpcError(
        id,
        -32602,
        "Invalid params: tool arguments must be a JSON object.",
        undefined,
        200,
        {},
        corsHeaders
      );
    }

    const auth = await authorizeToolCall(request, request.url, env, fetchImpl);
    if (!auth.authorized) {
      return jsonResponse(
        {
          ...auth.paymentRequired,
          jsonrpc: "2.0",
          id: id ?? null,
          error: {
            code: -32002,
            message: auth.paymentRequired.error,
            data: auth.paymentRequired,
          },
        },
        402,
        auth.headers,
        corsHeaders
      );
    }

    const outcome = TOOL_HANDLERS[toolName](args);
    const isError = outcome?.ok === false;
    return rpcSuccess(
      id,
      {
        isError,
        content: [
          {
            type: "text",
            text: JSON.stringify(outcome, null, 2),
          },
        ],
        structuredContent: outcome,
      },
      auth.headers,
      corsHeaders
    );
  }

  return rpcError(id, -32601, `Method not found: ${method}`, undefined, 200, {}, corsHeaders);
}

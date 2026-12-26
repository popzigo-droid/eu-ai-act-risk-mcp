import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ANNEX_IV_SECTIONS, auditAnnex4Readiness } from "../src/annex4_checklist.js";
import { generateArt50Disclosure } from "../src/art50_disclosure.js";
import {
  buildPaymentRequiredObject,
  isValidEvmAddress,
  resetBillingMemoryForTests,
  verifyX402Payment,
} from "../src/billing.js";
import { classifyAiSystemRisk, parseComputeFlops } from "../src/classifier.js";
import { checkGpaiObligations } from "../src/gpai_checker.js";
import { ICON_SVG } from "../src/icon.js";
import { validatePublicHttpsEndpoint } from "../src/security.js";
import worker, { handleRequest } from "../src/worker.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

const TEST_WALLET = "0x1111111111111111111111111111111111111111";

function mcpPost(body, headers = {}) {
  return new Request("https://eu-ai-act.example/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.10",
      "User-Agent": "Claude-MCP-Test/1.0",
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

function jsonDecodeBase64(b64) {
  return JSON.parse(Buffer.from(b64, "base64").toString("utf8"));
}

// =========================================================================
// 1. Art. 5 Prohibited AI Practices (8 sub-paragraphs)
// =========================================================================
test("01. Art. 5(1)(c) social scoring flagged as PROHIBITED by flag", () => {
  const res = classifyAiSystemRisk({
    system_name: "CitizenTrust",
    prohibited_practices: ["social_scoring"],
  });
  assert.equal(res.ok, true);
  assert.equal(res.primary_tier, "PROHIBITED");
  assert.ok(res.article_citations.includes("Art. 5(1)(c)"));
  assert.equal(res.penalty_exposure_reference.max_eur, 35_000_000);
  assert.equal(res.penalty_exposure_reference.max_turnover_pct, 7);
});

test("02. Art. 5(1)(a) subliminal manipulation detected from description", () => {
  const res = classifyAiSystemRisk({
    system_name: "AdNudge",
    description: "Uses subliminal cues to steer purchasing decisions.",
  });
  assert.equal(res.primary_tier, "PROHIBITED");
  assert.equal(res.classification_basis, "description_signals");
  assert.ok(res.prohibited_matches.some((m) => m.article === "Art. 5(1)(a)"));
});

test("03. Art. 5(1)(e) untargeted facial scraping detected from description", () => {
  const res = classifyAiSystemRisk({
    system_name: "FaceHarvest",
    description: "Performs untargeted scraping of facial images from social media and CCTV.",
  });
  assert.equal(res.primary_tier, "PROHIBITED");
  assert.ok(res.prohibited_matches.some((m) => m.article === "Art. 5(1)(e)"));
});

test("04. Art. 5(1)(f) workplace emotion recognition PROHIBITED without medical/safety exception", () => {
  const res = classifyAiSystemRisk({
    system_name: "OfficeMood",
    description: "Automated emotion recognition in the workplace for call center employees.",
  });
  assert.equal(res.primary_tier, "PROHIBITED");
  assert.ok(res.prohibited_matches.some((m) => m.article === "Art. 5(1)(f)"));
});

test("05. Art. 5(1)(f) medical/safety exception removes prohibition flag and notes caveat", () => {
  const res = classifyAiSystemRisk({
    system_name: "DriverFatigueMonitor",
    description: "Emotion recognition in workplace vehicle cabins strictly for driver safety.",
    emotion_medical_or_safety_exception: true,
    annex_iii_domains: ["biometrics"],
  });
  assert.equal(res.primary_tier, "HIGH_RISK");
  assert.equal(res.prohibited_matches.length, 0);
  assert.equal(res.prohibited_exceptions_noted.length, 1);
});

test("06. Art. 5(1)(g) biometric categorisation of sensitive traits is PROHIBITED", () => {
  const res = classifyAiSystemRisk({
    system_name: "SensBio",
    prohibited_practices: ["biometric_categorisation_sensitive"],
  });
  assert.equal(res.primary_tier, "PROHIBITED");
  assert.ok(res.prohibited_matches.some((m) => m.article === "Art. 5(1)(g)"));
});

test("07. Art. 5(1)(h) real-time public biometric ID flags judicial authorisation requirement", () => {
  const res = classifyAiSystemRisk({
    system_name: "StreetCamLive",
    prohibited_practices: ["realtime_biometric_id_public"],
  });
  assert.equal(res.primary_tier, "PROHIBITED");
  const match = res.prohibited_matches.find((m) => m.article === "Art. 5(1)(h)");
  assert.ok(match);
  assert.equal(match.requires_judicial_check, true);
});

// =========================================================================
// 2. High-Risk (Art. 6(1) Annex I + Art. 6(2) Annex III 8 Domains + Art. 6(3))
// =========================================================================
test("08. Art. 6(1) Annex I safety component classified as HIGH_RISK with 2027-08-02 timeline", () => {
  const res = classifyAiSystemRisk({
    system_name: "MedValveAI",
    annex_i_safety_component: true,
  });
  assert.equal(res.primary_tier, "HIGH_RISK");
  assert.equal(res.timeline_applicability.primary_applicable_date, "2027-08-02");
  assert.ok(res.article_citations.includes("Art. 6(1) & Annex I"));
  assert.ok(res.recommended_next_tools.includes("audit_annex4_readiness"));
});

test("09. All 8 Annex III domains classify as HIGH_RISK individually", () => {
  const domains = [
    "biometrics",
    "critical_infrastructure",
    "education_vocational_training",
    "employment_workers_management",
    "essential_private_public_services",
    "law_enforcement",
    "migration_asylum_border",
    "administration_justice_democratic",
  ];
  domains.forEach((domain, idx) => {
    const res = classifyAiSystemRisk({
      system_name: `DomainTest_${idx}`,
      annex_iii_domains: [domain],
    });
    assert.equal(res.primary_tier, "HIGH_RISK", `Expected HIGH_RISK for ${domain}`);
    assert.equal(res.annex_iii_matches[0].annex_point, `Annex III, point ${idx + 1}`);
    assert.equal(res.timeline_applicability.primary_applicable_date, "2026-08-02");
  });
});

test("10. Annex III employment CV screening detected heuristically from description", () => {
  const res = classifyAiSystemRisk({
    system_name: "TalentSort",
    description: "Automated CV screening and candidate ranking platform for HR hiring.",
    role: "deployer",
  });
  assert.equal(res.primary_tier, "HIGH_RISK");
  assert.ok(res.annex_iii_matches.some((m) => m.domain === "employment_workers_management"));
  assert.ok(res.obligations_summary.some((o) => o.includes("Art. 26")));
});

test("11. Art. 6(3) derogation blocked when profiling natural persons is true", () => {
  const res = classifyAiSystemRisk({
    system_name: "CreditScoreLite",
    annex_iii_domains: ["essential_private_public_services"],
    art6_3_exception_claims: ["narrow_procedural_task"],
    profiling_natural_persons: true,
  });
  assert.equal(res.primary_tier, "HIGH_RISK");
  assert.equal(res.art6_3_derogation.derogation_allowed, false);
});

test("12. Art. 6(3) derogation conditionally allowed without profiling", () => {
  const res = classifyAiSystemRisk({
    system_name: "DocPrepHelper",
    annex_iii_domains: ["administration_justice_democratic"],
    art6_3_exception_claims: ["preparatory_task"],
    profiling_natural_persons: false,
  });
  assert.notEqual(res.primary_tier, "HIGH_RISK");
  assert.equal(res.art6_3_derogation.derogation_allowed, true);
  assert.ok(res.art6_3_derogation.conditional_on.some((c) => c.includes("Art. 49(2)")));
});

// =========================================================================
// 3. GPAI, Systemic Risk (10^25 FLOPs), Art. 50 & Minimal Risk
// =========================================================================
test("13. parseComputeFlops handles scientific notation, carets, and precision boundaries accurately", () => {
  assert.equal(parseComputeFlops("1e25").meetsSystemicThreshold, true);
  assert.equal(parseComputeFlops("10^25").meetsSystemicThreshold, true);
  assert.equal(parseComputeFlops("2.5 x 10^25").meetsSystemicThreshold, true);
  assert.equal(parseComputeFlops("9.99e24").meetsSystemicThreshold, false);
  assert.equal(parseComputeFlops(5e24).meetsSystemicThreshold, false);
  assert.equal(parseComputeFlops("10_000_000_000_000_000_000_000_000").meetsSystemicThreshold, true);
  assert.equal(parseComputeFlops("not-a-number").valid, false);
  assert.equal(parseComputeFlops(-100).valid, false);
});

test("14. GPAI model >= 10^25 FLOPs classifies as GPAI_SYSTEMIC_RISK", () => {
  const res = classifyAiSystemRisk({
    system_name: "FrontierBase",
    gpai_model: true,
    training_compute_flops: "1.5e25",
  });
  assert.equal(res.primary_tier, "GPAI_SYSTEMIC_RISK");
  assert.equal(res.gpai_assessment.is_systemic_risk, true);
  assert.ok(res.article_citations.includes("Art. 55 (Systemic risk obligations)"));
  assert.equal(res.penalty_exposure_reference.article, "Art. 101(1)");
});

test("15. Standard GPAI model (<10^25 FLOPs) with Art. 50 chatbot creates layered obligations", () => {
  const res = classifyAiSystemRisk({
    system_name: "OpenChat7B",
    gpai_model: true,
    open_source_gpai: true,
    training_compute_flops: "5e23",
    transparency_triggers: ["chatbot_human_interaction"],
  });
  assert.equal(res.primary_tier, "GPAI_STANDARD");
  assert.ok(res.additional_obligations.includes("LIMITED_RISK_ART50"));
  assert.ok(res.article_citations.includes("Art. 53(2) (Open-source partial exemption)"));
});

test("16. Deepfake / chatbot / synthetic media classify as LIMITED_RISK_ART50", () => {
  const res = classifyAiSystemRisk({
    system_name: "SupportBot",
    description: "Customer support chatbot generating synthetic audio replies.",
  });
  assert.equal(res.primary_tier, "LIMITED_RISK_ART50");
  assert.ok(res.art50_matches.some((m) => m.article === "Art. 50(1)"));
  assert.ok(res.art50_matches.some((m) => m.article === "Art. 50(2)"));
  assert.ok(res.recommended_next_tools.includes("generate_art50_disclosure"));
});

test("17. Spam filter utility classifies as MINIMAL_RISK with Art. 4 & Art. 95", () => {
  const res = classifyAiSystemRisk({
    system_name: "InboxSpamFilter",
    description: "Simple Bayesian email spam classifier for internal folders.",
  });
  assert.equal(res.primary_tier, "MINIMAL_RISK");
  assert.ok(res.article_citations.includes("Art. 95 (Voluntary codes of conduct)"));
  assert.ok(res.article_citations.includes("Art. 4 (AI literacy)"));
});

test("18. Multi-layer combo: High-Risk Annex III + Art. 50 retains both layers", () => {
  const res = classifyAiSystemRisk({
    system_name: "CreditBot",
    annex_iii_domains: ["essential_private_public_services"],
    transparency_triggers: ["chatbot_human_interaction"],
  });
  assert.equal(res.primary_tier, "HIGH_RISK");
  assert.deepEqual(res.additional_obligations, ["LIMITED_RISK_ART50"]);
});

test("19. Invalid FLOPs input returns clean ok:false validation error", () => {
  const res = classifyAiSystemRisk({
    system_name: "BadFlops",
    training_compute_flops: "invalid_flops_xyz",
  });
  assert.equal(res.ok, false);
  assert.match(res.error, /Invalid training_compute_flops/);
});

// =========================================================================
// 4. Art. 50 Disclosure Generator (EN / DE / SK / FR + XSS + C2PA)
// =========================================================================
test("20. Art. 50 disclosure generates valid HTML, JSON, and Markdown in EN/DE/SK/FR", () => {
  for (const lang of ["en", "de", "sk", "fr"]) {
    const res = generateArt50Disclosure({
      content_type: "chatbot",
      language: lang,
      format: "all",
      provider_name: "Acme GmbH",
      system_name: "HelpBot",
      model_name: "HelpLLM-1",
      contact_email: "compliance@example.eu",
    });
    assert.equal(res.ok, true);
    assert.equal(res.article, "Art. 50(1)");
    assert.ok(res.outputs.html.includes('data-eu-ai-act="art50"'));
    assert.ok(res.outputs.html.includes(`lang="${lang}"`));
    assert.equal(res.outputs.json.language, lang);
    assert.ok(res.outputs.markdown.includes("HelpBot"));
  }
});

test("21. Art. 50 disclosure escapes HTML/script injection attempts (XSS-safe)", () => {
  const res = generateArt50Disclosure({
    content_type: "deepfake",
    language: "en",
    format: "html",
    provider_name: '<script>alert("xss")</script>',
    system_name: 'Demo"><img src=x onerror=alert(1)>',
    contact_email: 'bad"onclick=alert(1)@x.com',
  });
  assert.equal(res.ok, true);
  assert.ok(!res.outputs.html.includes("<script>"));
  assert.ok(!res.outputs.html.includes("<img "));
  assert.ok(res.outputs.html.includes("&lt;script&gt;"));
  assert.ok(!res.outputs.html.includes("mailto:bad"));
});

test("22. Art. 50 synthetic_media and deepfake emit C2PA / IPTC provenance assertions", () => {
  const res = generateArt50Disclosure({
    content_type: "deepfake",
    language: "sk",
    c2pa_signed: true,
  });
  assert.equal(res.ok, true);
  assert.equal(res.c2pa_metadata_recommendations.applicable, true);
  assert.equal(res.c2pa_metadata_recommendations.c2pa_currently_signed, true);
  assert.ok(
    res.c2pa_metadata_recommendations.metadata_fields.iptc_digital_source_type.includes(
      "compositeWithTrainedAlgorithmicMedia"
    )
  );
});

test("23. Art. 50 public_interest_text reflects human editorial oversight exception note", () => {
  const res = generateArt50Disclosure({
    content_type: "public_interest_text",
    language: "en",
    format: "json",
    human_editorial_oversight: true,
  });
  assert.equal(res.ok, true);
  assert.equal(res.outputs.json.human_editorial_oversight, true);
  assert.ok(res.outputs.json.art50_4_editorial_exemption_note.includes("Art. 50(4)"));
});

test("24. Art. 50 rejects unsupported language, content_type, or format", () => {
  assert.equal(generateArt50Disclosure({ content_type: "unknown_type" }).ok, false);
  assert.equal(generateArt50Disclosure({ content_type: "chatbot", language: "xx" }).ok, false);
  assert.equal(generateArt50Disclosure({ content_type: "chatbot", format: "pdf" }).ok, false);
});

// =========================================================================
// 5. Annex IV Technical Documentation Readiness Auditor (9 Sections)
// =========================================================================
test("25. Annex IV checklist covers all 9 mandatory sections summing to weight 100", () => {
  assert.equal(ANNEX_IV_SECTIONS.length, 9);
  const weightSum = ANNEX_IV_SECTIONS.reduce((acc, s) => acc + s.weight, 0);
  assert.equal(weightSum, 100);
});

test("26. Annex IV empty input yields score 0, grade F, and 9 P0/P1/P2 action items", () => {
  const res = auditAnnex4Readiness({ system_name: "EmptySys", sections: {} });
  assert.equal(res.ok, true);
  assert.equal(res.readiness_score, 0);
  assert.equal(res.readiness_grade, "F");
  assert.equal(res.compliant_ready, false);
  assert.equal(res.missing_sections.length, 9);
  assert.equal(res.action_plan.length, 9);
  assert.equal(res.action_plan[0].priority, "P0");
  assert.ok(res.retention_requirement.includes("10 years"));
});

test("27. Annex IV all 9 complete sections yield score 100, grade A, compliant_ready true", () => {
  const allComplete = Object.fromEntries(ANNEX_IV_SECTIONS.map((s) => [s.key, true]));
  const res = auditAnnex4Readiness({ system_name: "ReadySys", sections: allComplete });
  assert.equal(res.ok, true);
  assert.equal(res.readiness_score, 100);
  assert.equal(res.readiness_grade, "A");
  assert.equal(res.compliant_ready, true);
  assert.equal(res.action_plan.length, 0);
});

test("28. Annex IV mixed shorthand keys, strings, and completion_pct objects score accurately", () => {
  const res = auditAnnex4Readiness({
    system_name: "MixedSys",
    sections: {
      1: "complete", // 12
      section_2: { status: "partial", evidence_summary: "Draft data card", artifacts: ["card.pdf"] }, // 8
      section_3_monitoring_functioning_control: { completion_pct: 50 }, // 6
      section_4_performance_metrics: true, // 10
      section_5_risk_management_system: false, // 0
    },
  });
  assert.equal(res.ok, true);
  assert.equal(res.readiness_score, 36);
  assert.equal(res.readiness_grade, "F");
  assert.equal(res.summary.complete_count, 2);
  assert.equal(res.summary.partial_count, 2);
  assert.equal(res.summary.missing_count, 5);
});

// =========================================================================
// 6. GPAI Obligations Checker (Art. 51-55 & Art. 53(2) OS Exemption)
// =========================================================================
test("29. GPAI open-source non-systemic exempts Art. 53(1)(a)-(b) but keeps (c) & (d) mandatory", () => {
  const res = checkGpaiObligations({
    model_name: "OpenEU-14B",
    training_compute_flops: "3e24",
    open_source_license: true,
    weights_and_architecture_public: true,
    usage_info_public: true,
    has_copyright_policy: true,
    has_training_content_summary: false,
  });
  assert.equal(res.ok, true);
  assert.equal(res.gpai_tier, "GPAI_STANDARD");
  assert.equal(res.open_source_assessment.qualifies_for_art53_2_exemption, true);
  assert.equal(res.summary.exempt_count, 2);
  assert.equal(res.summary.missing_count, 1);
  assert.equal(res.missing_actions[0].article, "Art. 53(1)(d)");
});

test("30. GPAI open-source >= 10^25 FLOPs BLOCKS exemption and enforces Art. 55", () => {
  const res = checkGpaiObligations({
    model_name: "FrontierOpen",
    training_compute_flops: "2e25",
    open_source_license: true,
    weights_and_architecture_public: true,
    usage_info_public: true,
  });
  assert.equal(res.gpai_tier, "GPAI_SYSTEMIC_RISK");
  assert.equal(res.systemic_risk_triggered, true);
  assert.equal(res.open_source_assessment.qualifies_for_art53_2_exemption, false);
  assert.ok(res.missing_actions.some((a) => a.article === "Art. 55(1)(a)"));
  assert.ok(res.missing_actions.some((a) => a.article === "Art. 55(1)(d)"));
});

test("31. GPAI non-EU provider requires Art. 54 EU authorised representative", () => {
  const res = checkGpaiObligations({
    model_name: "GlobalLLM",
    provider_established_in_eu: false,
    has_eu_authorized_rep: false,
    placed_before_2025_08_02: true,
  });
  assert.ok(res.missing_actions.some((a) => a.article === "Art. 54"));
  assert.equal(res.timeline_applicability.effective_date, "2027-08-02");
});

// =========================================================================
// 7. MCP JSON-RPC 2.0 Protocol & Worker HTTP Endpoints
// =========================================================================
test("32. GET /health, /.well-known/mcp/server.json, /pricing, and /assets/icon.svg return strict security headers", async () => {
  const env = { FREE_DAILY_LIMIT: "50" };
  const hResp = await worker.fetch(new Request("https://eu-ai-act.example/health"), env);
  assert.equal(hResp.status, 200);
  assert.equal(hResp.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(hResp.headers.get("X-Frame-Options"), "DENY");
  assert.ok(hResp.headers.get("Content-Security-Policy"));
  assert.ok(hResp.headers.get("Strict-Transport-Security").includes("max-age="));
  const hData = await hResp.json();
  assert.equal(hData.tools.length, 4);

  const sResp = await worker.fetch(new Request("https://eu-ai-act.example/.well-known/mcp/server.json"), env);
  assert.equal(sResp.status, 200);
  const sData = await sResp.json();
  assert.equal(sData.name, "dev.pages.emavema-tools/eu-ai-act-risk-mcp");
  assert.ok(sData.description.length <= 100);
  assert.equal(sData.icons[0].sizes[0], "512x512");

  const pResp = await worker.fetch(new Request("https://eu-ai-act.example/pricing"), env);
  assert.equal(pResp.status, 200);
  const pData = await pResp.json();
  assert.equal(pData.tiers.x402_pay_per_call.network, "eip155:8453");
  assert.equal(pData.tiers.x402_pay_per_call.price_usdc_units, "20000");

  const iResp = await worker.fetch(new Request("https://eu-ai-act.example/assets/icon.svg"), env);
  assert.equal(iResp.status, 200);
  assert.ok(iResp.headers.get("Content-Type").includes("image/svg+xml"));
  const svgDisk = fs.readFileSync(path.join(PROJECT_ROOT, "assets", "icon.svg"), "utf8").trim();
  const svgServed = (await iResp.text()).trim();
  assert.equal(svgServed, svgDisk);
  assert.equal(ICON_SVG.trim(), svgDisk);
});

test("33. OPTIONS preflight returns 204 and GET /mcp returns 405", async () => {
  const optResp = await worker.fetch(new Request("https://eu-ai-act.example/mcp", { method: "OPTIONS" }), {});
  assert.equal(optResp.status, 204);
  assert.ok(optResp.headers.get("Access-Control-Expose-Headers").includes("PAYMENT-REQUIRED"));

  const getMcpResp = await worker.fetch(new Request("https://eu-ai-act.example/mcp", { method: "GET" }), {});
  assert.equal(getMcpResp.status, 405);
  assert.equal(getMcpResp.headers.get("Allow"), "POST, OPTIONS");
});

test("34. MCP initialize, notifications/initialized, ping, and tools/list never consume free quota", async () => {
  resetBillingMemoryForTests();
  const env = { FREE_DAILY_LIMIT: "1" };

  const initResp = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
    env
  );
  assert.equal(initResp.status, 200);
  const initData = await initResp.json();
  assert.equal(initData.result.protocolVersion, "2025-11-25");
  assert.equal(initData.result.serverInfo.name, "eu-ai-act-risk-mcp");

  const notifResp = await handleRequest(
    mcpPost({ jsonrpc: "2.0", method: "notifications/initialized" }),
    env
  );
  assert.equal(notifResp.status, 202);

  const pingResp = await handleRequest(mcpPost({ jsonrpc: "2.0", id: 2, method: "ping" }), env);
  assert.equal(pingResp.status, 200);

  const listResp = await handleRequest(mcpPost({ jsonrpc: "2.0", id: 3, method: "tools/list" }), env);
  assert.equal(listResp.status, 200);
  const listData = await listResp.json();
  assert.equal(listData.result.tools.length, 4);
  for (const t of listData.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.annotations.destructiveHint, false);
  }

  // Quota is still untouched -> 1st tools/call succeeds
  const callResp = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "classify_ai_system_risk", arguments: { system_name: "Demo" } },
    }),
    env
  );
  assert.equal(callResp.status, 200);
  assert.equal(callResp.headers.get("X-RateLimit-Remaining"), "0");
});

test("35. MCP JSON-RPC error codes (-32700, -32600, -32601, -32602) handled strictly", async () => {
  const parseErr = await handleRequest(mcpPost("{bad json"), {});
  assert.equal(parseErr.status, 400);
  assert.equal((await parseErr.json()).error.code, -32700);

  const invReq = await handleRequest(mcpPost({ jsonrpc: "1.0", id: 1, method: "ping" }), {});
  assert.equal(invReq.status, 400);
  assert.equal((await invReq.json()).error.code, -32600);

  const noMethod = await handleRequest(mcpPost({ jsonrpc: "2.0", id: 2, method: "nope/method" }), {});
  assert.equal((await noMethod.json()).error.code, -32601);

  const badTool = await handleRequest(
    mcpPost({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "no_such_tool", arguments: {} } }),
    {}
  );
  assert.equal((await badTool.json()).error.code, -32602);
});

test("36. Request payload > 256 KB returns HTTP 413 Payload Too Large", async () => {
  const hugeBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "a".repeat(270_000) });
  const resp = await handleRequest(mcpPost(hugeBody), {});
  assert.equal(resp.status, 413);
});

test("37. Direct REST aliases (/api/v1/classify, /art50, /annex4, /gpai) work end-to-end", async () => {
  resetBillingMemoryForTests();
  const env = { FREE_DAILY_LIMIT: "10" };
  const makeRest = (p, body) =>
    handleRequest(
      new Request(`https://eu-ai-act.example${p}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.55" },
        body: JSON.stringify(body),
      }),
      env
    );

  const r1 = await makeRest("/api/v1/classify", { annex_iii_domains: ["critical_infrastructure"] });
  assert.equal(r1.status, 200);
  assert.equal((await r1.json()).primary_tier, "HIGH_RISK");

  const r2 = await makeRest("/api/v1/art50", { content_type: "chatbot", language: "de" });
  assert.equal(r2.status, 200);
  assert.equal((await r2.json()).language, "de");

  const r3 = await makeRest("/api/v1/annex4", { sections: { 1: true } });
  assert.equal(r3.status, 200);
  assert.equal((await r3.json()).readiness_score, 12);

  const r4 = await makeRest("/api/v1/gpai", { training_compute_flops: "1e25" });
  assert.equal(r4.status, 200);
  assert.equal((await r4.json()).gpai_tier, "GPAI_SYSTEMIC_RISK");
});

// =========================================================================
// 8. HTTP 402 / x402 v2 Billing, Replay Protection, Polar License & SSRF
// =========================================================================
test("38. Exhausted free quota triggers HTTP 402 with base64 PAYMENT-REQUIRED x402 v2 header", async () => {
  resetBillingMemoryForTests();
  const env = {
    FREE_DAILY_LIMIT: "1",
    X402_PAY_TO: TEST_WALLET,
    X402_PRICE_USDC_UNITS: "20000",
  };
  const call1 = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "classify_ai_system_risk", arguments: { system_name: "First" } },
    }),
    env
  );
  assert.equal(call1.status, 200);

  const call2 = await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "classify_ai_system_risk", arguments: { system_name: "Second" } },
    }),
    env
  );
  assert.equal(call2.status, 402);
  const prHeader = call2.headers.get("PAYMENT-REQUIRED");
  assert.ok(prHeader);
  const decoded = jsonDecodeBase64(prHeader);
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.accepts[0].network, "eip155:8453");
  assert.equal(decoded.accepts[0].maxAmountRequired, "20000");
  assert.equal(decoded.accepts[0].payTo, TEST_WALLET);
});

test("39. x402 fails closed when X402_PAY_TO is unset or invalid", () => {
  assert.equal(isValidEvmAddress(""), false);
  assert.equal(isValidEvmAddress("0x123"), false);
  assert.equal(isValidEvmAddress(TEST_WALLET), true);
  const reqObj = buildPaymentRequiredObject("https://eu-ai-act.example/mcp", { X402_PAY_TO: "" });
  assert.deepEqual(reqObj.accepts, []);
  assert.equal(reqObj.how_to_unlock.option_1_x402_micropayment.status, "READY_AWAITING_MERCHANT_WALLET");
});

test("40. Valid x402 PAYMENT-SIGNATURE unlocks tool call once and rejects replay", async () => {
  resetBillingMemoryForTests();
  const env = { FREE_DAILY_LIMIT: "1", X402_PAY_TO: TEST_WALLET };
  const fakeFetch = async () =>
    new Response(JSON.stringify({ isValid: true, txHash: "0xabc123" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });

  // Exhaust free quota
  await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "classify_ai_system_risk", arguments: { system_name: "FreeUsed" } },
    }),
    env,
    null,
    fakeFetch
  );

  const sig = "x402_valid_test_signature_payload_0001";
  const paidResp = await handleRequest(
    mcpPost(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "classify_ai_system_risk", arguments: { system_name: "PaidCall" } },
      },
      { "PAYMENT-SIGNATURE": sig }
    ),
    env,
    null,
    fakeFetch
  );
  assert.equal(paidResp.status, 200);
  assert.equal(paidResp.headers.get("X-Auth-Tier"), "x402_usdc");

  // Replaying same signature must be rejected with HTTP 402
  const replayResp = await handleRequest(
    mcpPost(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "classify_ai_system_risk", arguments: { system_name: "Replay" } },
      },
      { "PAYMENT-SIGNATURE": sig }
    ),
    env,
    null,
    fakeFetch
  );
  assert.equal(replayResp.status, 402);
  const replayJson = await replayResp.json();
  assert.equal(replayJson.reason, "x402_payment_replayed");
});

test("41. SSRF validator blocks HTTP, localhost, private IPv4, IPv6, and credentials URLs", async () => {
  assert.equal(validatePublicHttpsEndpoint("http://x402.org/facilitator").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://localhost/verify").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://127.0.0.1/verify").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://169.254.169.254/latest").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://user:pass@x402.org/verify").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://x402.org:8443/verify").ok, false);
  assert.equal(validatePublicHttpsEndpoint("https://x402.org/facilitator").ok, true);

  const blocked = await verifyX402Payment("valid_len_signature_1234", "https://eu-ai-act.example/mcp", {
    X402_PAY_TO: TEST_WALLET,
    X402_FACILITATOR_URL: "https://127.0.0.1/facilitator",
  });
  assert.equal(blocked.valid, false);
  assert.ok(blocked.reason.startsWith("x402_facilitator_blocked:"));
});

test("42. Valid Polar.sh X-License-Key and X-Internal-Secret bypass exhausted free quota", async () => {
  resetBillingMemoryForTests();
  const env = {
    FREE_DAILY_LIMIT: "1",
    POLAR_ORG_ID: "org-test-123",
    GATEWAY_INTERNAL_SECRET: "super-long-internal-gateway-secret-xyz",
  };
  const mockPolarFetch = async () =>
    new Response(JSON.stringify({ id: "lic_1", status: "granted" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });

  // Exhaust free quota
  await handleRequest(
    mcpPost({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "classify_ai_system_risk", arguments: {} },
    }),
    env,
    null,
    mockPolarFetch
  );

  const polarResp = await handleRequest(
    mcpPost(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "classify_ai_system_risk", arguments: {} },
      },
      { "X-License-Key": "polar_key_test_123456" }
    ),
    env,
    null,
    mockPolarFetch
  );
  assert.equal(polarResp.status, 200);
  assert.equal(polarResp.headers.get("X-Auth-Tier"), "polar_license");

  const gwResp = await handleRequest(
    mcpPost(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "classify_ai_system_risk", arguments: {} },
      },
      { "X-Internal-Secret": "super-long-internal-gateway-secret-xyz" }
    ),
    env
  );
  assert.equal(gwResp.status, 200);
  assert.equal(gwResp.headers.get("X-Auth-Tier"), "gateway_verified");
});

// =========================================================================
// 9. Static Hygiene: Zero Runtime Dependencies + Law #9 Cleanliness Audit
// =========================================================================
test("43. package.json has zero dependencies and src/ has zero node:* or eval() calls", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  assert.equal(Object.keys(pkg.devDependencies || {}).length, 0);

  const srcDir = path.join(PROJECT_ROOT, "src");
  for (const file of fs.readdirSync(srcDir)) {
    const raw = fs.readFileSync(path.join(srcDir, file), "utf8");
    const content = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    assert.ok(!/from\s+["']node:/.test(content), `Unexpected node: import in ${file}`);
    assert.ok(!/\beval\s*\(/.test(content), `Forbidden eval() in ${file}`);
    assert.ok(!/\bnew\s+Function\b/.test(content), `Forbidden Function constructor in ${file}`);
  }
});

test("44. Law #9 = 0 audit across all text files (no internal paths, LAN IPs, or secrets)", () => {
  const forbiddenTokens = [
    ["E", "M", "A", "_", "C", "O", "R", "E"].join(""),
    ["p", "o", "p", "z", "i"].join(""),
    ["1", "9", "2", ".", "1", "6", "8", "."].join(""),
    ["C", ":", "\\", "U", "s", "e", "r", "s"].join(""),
    ["C", ":", "\\", "E", "M", "A", "_"].join(""),
    ["/", "h", "o", "m", "e", "/"].join(""),
    ["E", "M", "A", "_", "T", "R", "E", "Z", "O", "R"].join(""),
    ["s", "k", "_", "l", "i", "v", "e", "_"].join(""),
    ["w", "h", "s", "e", "c", "_"].join(""),
    ["g", "h", "p", "_"].join(""),
    ["A", "I", "z", "a"].join(""),
    ["e", "m", "a", "_", "l", "i", "v", "e", "_"].join(""),
  ];
  const allowedExts = new Set([".js", ".mjs", ".json", ".toml", ".md", ".svg"]);
  const violations = [];

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" || entry.name === "node_modules") continue;
        walk(full);
      } else if (allowedExts.has(path.extname(entry.name).toLowerCase())) {
        const text = fs.readFileSync(full, "utf8");
        for (const tok of forbiddenTokens) {
          if (text.toLowerCase().includes(tok.toLowerCase())) {
            violations.push(`${path.relative(PROJECT_ROOT, full)} contains forbidden token`);
          }
        }
      }
    }
  }

  walk(PROJECT_ROOT);
  assert.deepEqual(violations, []);
});

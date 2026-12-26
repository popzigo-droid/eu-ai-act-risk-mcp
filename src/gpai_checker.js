/**
 * Deterministic GPAI (General-Purpose AI) Obligations Checker
 * Regulation (EU) 2024/1689 — Chapter V (Art. 51–55), Annex XI–XIII, Art. 101, Art. 111(3).
 */

import { parseComputeFlops } from "./classifier.js";
import {
  EUR_LEX_URL,
  LEGAL_DISCLAIMER,
  PENALTY_TIERS,
  REGULATION_REF,
  SYSTEMIC_RISK_FLOPS_LABEL,
  TIMELINE_MILESTONES,
} from "./constants.js";
import { sanitizePlainText } from "./security.js";

export function checkGpaiObligations(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Input must be a JSON object." };
  }

  const modelName = sanitizePlainText(input.model_name || "Unnamed GPAI Model", 120);
  const providerName = sanitizePlainText(input.provider_name || "Unspecified Provider", 120);
  const placedOnEuMarket = input.placed_on_eu_market !== false;
  const isNonEuProvider = input.provider_established_in_eu === false;
  const designatedSystemic = input.designated_by_commission_systemic === true;
  const highImpactCapabilities = input.high_impact_capabilities_reported === true;
  const legacyPreAug2025 = input.placed_before_2025_08_02 === true;

  const flopsResult = parseComputeFlops(input.training_compute_flops);
  if (input.training_compute_flops !== undefined && input.training_compute_flops !== null && input.training_compute_flops !== "" && !flopsResult.valid) {
    return {
      ok: false,
      error: `Invalid training_compute_flops value (${flopsResult.error}). Provide a number or string like "1e25", "5e24", or "10^25".`,
    };
  }

  const systemicByCompute = flopsResult.valid && flopsResult.meetsSystemicThreshold;
  const systemicRiskTriggered = Boolean(
    designatedSystemic || systemicByCompute || highImpactCapabilities
  );

  const openSourceLicense = input.open_source_license === true;
  const weightsPublic = input.weights_and_architecture_public === true;
  const usageInfoPublic = input.usage_info_public === true;
  const openSourceEligible = openSourceLicense && weightsPublic && usageInfoPublic;

  // Art. 53(2): Open-source exemption applies ONLY to non-systemic-risk GPAI models
  // and ONLY covers Art. 53(1)(a) & (b). Never exempts copyright policy (c) or training summary (d).
  const openSourceExemptionApplied = openSourceEligible && !systemicRiskTriggered;

  const obligations = [
    {
      id: "art_53_1_a_tech_docs",
      article: "Art. 53(1)(a) & Annex XI",
      title: "Draw up and maintain up-to-date technical documentation",
      status: openSourceExemptionApplied
        ? "EXEMPT"
        : input.has_technical_documentation === true
          ? "MET"
          : "MISSING",
      note: openSourceExemptionApplied
        ? "Exempt under Art. 53(2) for qualifying free and open-source non-systemic GPAI models."
        : "Must cover training/testing process, evaluation results, and Annex XI elements for AI Office & NCAs.",
    },
    {
      id: "art_53_1_b_downstream_info",
      article: "Art. 53(1)(b) & Annex XII",
      title: "Provide information and documentation to downstream AI system providers",
      status: openSourceExemptionApplied
        ? "EXEMPT"
        : input.has_downstream_info_pack === true
          ? "MET"
          : "MISSING",
      note: openSourceExemptionApplied
        ? "Exempt under Art. 53(2) because weights, architecture, and usage parameters are publicly accessible."
        : "Enable downstream integrators to understand capabilities/limitations and meet their own EU AI Act duties.",
    },
    {
      id: "art_53_1_c_copyright",
      article: "Art. 53(1)(c)",
      title: "Put in place a policy to comply with EU copyright law (incl. TDM opt-out)",
      status: input.has_copyright_policy === true ? "MET" : "MISSING",
      note: "Mandatory for ALL GPAI models placed on the EU market — NO open-source exemption (Directive (EU) 2019/790 Art. 4(3)).",
    },
    {
      id: "art_53_1_d_training_summary",
      article: "Art. 53(1)(d)",
      title: "Publish a sufficiently detailed summary of training content (AI Office template)",
      status: input.has_training_content_summary === true ? "MET" : "MISSING",
      note: "Mandatory for ALL GPAI models placed on the EU market — NO open-source exemption.",
    },
    {
      id: "art_54_eu_authorized_rep",
      article: "Art. 54",
      title: "Appoint an authorised representative established in the EU",
      status: !isNonEuProvider
        ? "NOT_APPLICABLE"
        : input.has_eu_authorized_rep === true
          ? "MET"
          : "MISSING",
      note: isNonEuProvider
        ? "Required for providers established in third countries prior to placing a GPAI model on the EU market (note Art. 54(6) open-source nuance)."
        : "Not required when the provider is established within the EU.",
    },
    {
      id: "art_55_1_a_evaluations",
      article: "Art. 55(1)(a)",
      title: "Model evaluations & adversarial testing (red-teaming)",
      status: !systemicRiskTriggered
        ? "NOT_APPLICABLE"
        : input.has_model_evaluations_red_team === true
          ? "MET"
          : "MISSING",
      note: systemicRiskTriggered
        ? "Mandatory for GPAI with systemic risk using state-of-the-art evaluation protocols."
        : "Applies only to GPAI models with systemic risk.",
    },
    {
      id: "art_55_1_b_risk_mitigation",
      article: "Art. 55(1)(b)",
      title: "Assess and mitigate possible systemic risks at Union level",
      status: !systemicRiskTriggered
        ? "NOT_APPLICABLE"
        : input.has_systemic_risk_mitigation === true
          ? "MET"
          : "MISSING",
      note: systemicRiskTriggered
        ? "Document sources of systemic risk, mitigation safeguards, and ongoing monitoring."
        : "Applies only to GPAI models with systemic risk.",
    },
    {
      id: "art_55_1_c_incident_reporting",
      article: "Art. 55(1)(c)",
      title: "Track, document, and report serious incidents to the AI Office",
      status: !systemicRiskTriggered
        ? "NOT_APPLICABLE"
        : input.has_incident_reporting_process === true
          ? "MET"
          : "MISSING",
      note: systemicRiskTriggered
        ? "Report serious incidents and corrective measures without undue delay to the AI Office and national authorities."
        : "Applies only to GPAI models with systemic risk.",
    },
    {
      id: "art_55_1_d_cybersecurity",
      article: "Art. 55(1)(d)",
      title: "Adequate cybersecurity protection for the model and physical infrastructure",
      status: !systemicRiskTriggered
        ? "NOT_APPLICABLE"
        : input.has_cybersecurity_protection === true
          ? "MET"
          : "MISSING",
      note: systemicRiskTriggered
        ? "Protect model weights, training pipelines, and serving infrastructure against exfiltration and tampering."
        : "Applies only to GPAI models with systemic risk.",
    },
  ];

  // If not placed on EU market, mark obligation statuses with clear contextual warning
  const applicable = obligations.filter((o) => o.status === "MET" || o.status === "MISSING");
  const metCount = applicable.filter((o) => o.status === "MET").length;
  const missingList = applicable.filter((o) => o.status === "MISSING");
  const complianceScorePct =
    applicable.length > 0 ? Math.round((metCount / applicable.length) * 100) : 100;

  const triggerReasons = [];
  if (systemicByCompute) triggerReasons.push(`Training compute ${flopsResult.normalized} FLOPs >= ${SYSTEMIC_RISK_FLOPS_LABEL} FLOPs (Art. 51(2)).`);
  if (designatedSystemic) triggerReasons.push("Commission designation as having systemic risk (Art. 51(1)(b) / Annex XIII).");
  if (highImpactCapabilities) triggerReasons.push("High-impact capabilities reported equivalent to systemic risk threshold (Art. 51(1)(a)).");

  return {
    ok: true,
    regulation: REGULATION_REF,
    eur_lex_url: EUR_LEX_URL,
    model_name: modelName,
    provider_name: providerName,
    placed_on_eu_market: placedOnEuMarket,
    gpai_tier: systemicRiskTriggered ? "GPAI_SYSTEMIC_RISK" : "GPAI_STANDARD",
    systemic_risk_triggered: systemicRiskTriggered,
    systemic_risk_triggers: triggerReasons,
    training_compute_flops: {
      parsed: flopsResult.valid ? flopsResult.normalized : null,
      threshold: SYSTEMIC_RISK_FLOPS_LABEL,
      meets_or_exceeds_threshold: systemicByCompute,
    },
    open_source_assessment: {
      license_open_source: openSourceLicense,
      weights_and_architecture_public: weightsPublic,
      usage_info_public: usageInfoPublic,
      qualifies_for_art53_2_exemption: openSourceExemptionApplied,
      exemption_scope: openSourceExemptionApplied
        ? "Exempt ONLY from Art. 53(1)(a) Annex XI technical documentation and Art. 53(1)(b) downstream info pack. NOT exempt from Art. 53(1)(c) copyright policy or Art. 53(1)(d) training content summary."
        : systemicRiskTriggered && openSourceEligible
          ? "Open-source exemption BLOCKED because systemic risk is triggered (Art. 53(2))."
          : "Exemption not applied (requires free & open-source licence, public weights/architecture/usage info, and non-systemic risk).",
    },
    obligations,
    summary: {
      applicable_count: applicable.length,
      met_count: metCount,
      missing_count: missingList.length,
      exempt_count: obligations.filter((o) => o.status === "EXEMPT").length,
      compliance_score_pct: complianceScorePct,
      ready_for_eu_market: missingList.length === 0,
    },
    missing_actions: missingList.map((m) => ({
      priority: m.article.startsWith("Art. 55") ? "P0" : "P1",
      article: m.article,
      action: m.title,
      detail: m.note,
    })),
    timeline_applicability: {
      effective_date: legacyPreAug2025
        ? TIMELINE_MILESTONES.legacy_gpai_compliance
        : TIMELINE_MILESTONES.gpai_governance_penalties,
      note: legacyPreAug2025
        ? "Grace period under Art. 111(3): GPAI models placed on the EU market before 2 August 2025 must comply by 2 August 2027."
        : "Standard Chapter V applicability: 2 August 2025 for new GPAI models (with AI Office notification duty under Art. 52(1) when reaching systemic threshold).",
    },
    penalty_exposure_reference: PENALTY_TIERS.GPAI_MODELS,
    disclaimer: LEGAL_DISCLAIMER,
  };
}

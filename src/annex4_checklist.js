/**
 * Deterministic EU AI Act Annex IV Technical Documentation Readiness Auditor.
 * Covers all 9 mandatory sections of Annex IV (Regulation (EU) 2024/1689, Art. 11 & Art. 18).
 * Produces a weighted 0-100 readiness score, letter grade, gap list, and prioritised action plan.
 */

import { EUR_LEX_URL, LEGAL_DISCLAIMER, REGULATION_REF, TIMELINE_MILESTONES } from "./constants.js";
import { sanitizePlainText } from "./security.js";

export const ANNEX_IV_SECTIONS = Object.freeze([
  {
    key: "section_1_general_description",
    number: 1,
    annex_ref: "Annex IV, 1(a)-(h)",
    related_articles: ["Art. 11", "Art. 13"],
    title: "General description of the AI system",
    weight: 12,
    priority_if_missing: "P0",
    required_elements: [
      "Intended purpose, provider identity, and version history",
      "Interaction with external hardware/software and AI components",
      "User interface description and deployment environments",
      "Instructions for use for deployers (Art. 13)",
    ],
  },
  {
    key: "section_2_elements_and_development",
    number: 2,
    annex_ref: "Annex IV, 2(a)-(h)",
    related_articles: ["Art. 10", "Art. 11"],
    title: "Detailed description of elements & development process",
    weight: 16,
    priority_if_missing: "P0",
    required_elements: [
      "Design specifications, system architecture, and computational resources",
      "Training, validation, and testing data provenance, relevance & bias mitigation",
      "Key design choices, assumptions, and trade-offs",
      "Pre-trained models / third-party components integration details",
    ],
  },
  {
    key: "section_3_monitoring_functioning_control",
    number: 3,
    annex_ref: "Annex IV, 3",
    related_articles: ["Art. 14", "Art. 12"],
    title: "Monitoring, functioning, and control (incl. human oversight)",
    weight: 12,
    priority_if_missing: "P0",
    required_elements: [
      "Capabilities, limitations, and foreseeable unintended outcomes",
      "Human oversight measures and override/stop mechanisms (Art. 14)",
      "Input data specifications and expected degrees of accuracy",
    ],
  },
  {
    key: "section_4_performance_metrics",
    number: 4,
    annex_ref: "Annex IV, 4",
    related_articles: ["Art. 15"],
    title: "Appropriateness of performance metrics",
    weight: 10,
    priority_if_missing: "P1",
    required_elements: [
      "Justification for selected accuracy, robustness, and cybersecurity metrics",
      "Subgroup / demographic error analysis relevant to intended purpose",
      "Validation benchmark results and test protocols",
    ],
  },
  {
    key: "section_5_risk_management_system",
    number: 5,
    annex_ref: "Annex IV, 5",
    related_articles: ["Art. 9"],
    title: "Risk management system (RMS) description",
    weight: 16,
    priority_if_missing: "P0",
    required_elements: [
      "Continuous iterative lifecycle risk identification and estimation",
      "Evaluation of known/foreseeable risks to health, safety & fundamental rights",
      "Testing results, mitigation measures, and residual risk acceptance",
    ],
  },
  {
    key: "section_6_lifecycle_changes",
    number: 6,
    annex_ref: "Annex IV, 6",
    related_articles: ["Art. 11", "Art. 12", "Art. 17"],
    title: "Description of relevant lifecycle changes",
    weight: 8,
    priority_if_missing: "P2",
    required_elements: [
      "Change-management log covering model retraining and updates",
      "Trigger thresholds for substantial modification re-assessment",
    ],
  },
  {
    key: "section_7_harmonised_standards",
    number: 7,
    annex_ref: "Annex IV, 7",
    related_articles: ["Art. 40", "Art. 41"],
    title: "Applied harmonised standards or common specifications",
    weight: 8,
    priority_if_missing: "P2",
    required_elements: [
      "List of applied EU harmonised standards (e.g. CEN/CENELEC) in full or in part",
      "Alternative technical solutions demonstrating equivalent compliance if standards absent",
    ],
  },
  {
    key: "section_8_eu_declaration_of_conformity",
    number: 8,
    annex_ref: "Annex IV, 8",
    related_articles: ["Art. 47", "Annex V", "Art. 48"],
    title: "Copy of EU Declaration of Conformity",
    weight: 9,
    priority_if_missing: "P1",
    required_elements: [
      "Signed EU Declaration of Conformity containing Annex V elements",
      "CE marking conformity statement and legal entity signature",
    ],
  },
  {
    key: "section_9_post_market_monitoring",
    number: 9,
    annex_ref: "Annex IV, 9",
    related_articles: ["Art. 72", "Art. 73"],
    title: "Post-market monitoring plan & incident reporting system",
    weight: 9,
    priority_if_missing: "P1",
    required_elements: [
      "Systematic post-market data collection and performance drift analysis plan",
      "Serious incident reporting workflow and authority notification timelines (Art. 73)",
    ],
  },
]);

function normalizeSectionEntry(rawValue) {
  if (rawValue === true) {
    return { status: "complete", ratio: 1, evidence_summary: "Self-attested complete.", artifacts: [], owner: null, updated_at: null };
  }
  if (rawValue === false || rawValue === undefined || rawValue === null) {
    return { status: "missing", ratio: 0, evidence_summary: "", artifacts: [], owner: null, updated_at: null };
  }
  if (typeof rawValue === "string") {
    const s = rawValue.trim().toLowerCase();
    if (s === "complete" || s === "done" || s === "pass" || s === "met" || s === "ready") {
      return { status: "complete", ratio: 1, evidence_summary: "", artifacts: [], owner: null, updated_at: null };
    }
    if (s === "partial" || s === "in_progress" || s === "draft" || s === "wip") {
      return { status: "partial", ratio: 0.5, evidence_summary: "", artifacts: [], owner: null, updated_at: null };
    }
    return { status: "missing", ratio: 0, evidence_summary: "", artifacts: [], owner: null, updated_at: null };
  }
  if (typeof rawValue === "object" && !Array.isArray(rawValue)) {
    const statusRaw = sanitizePlainText(rawValue.status || "", 30).toLowerCase();
    let ratio = 0;
    let status = "missing";
    if (typeof rawValue.completion_pct === "number" && Number.isFinite(rawValue.completion_pct)) {
      const clamped = Math.max(0, Math.min(100, rawValue.completion_pct));
      ratio = clamped / 100;
      status = clamped >= 100 ? "complete" : clamped > 0 ? "partial" : "missing";
    } else if (statusRaw === "complete" || statusRaw === "done" || statusRaw === "pass" || statusRaw === "met" || statusRaw === "ready") {
      ratio = 1;
      status = "complete";
    } else if (statusRaw === "partial" || statusRaw === "in_progress" || statusRaw === "draft" || statusRaw === "wip") {
      ratio = 0.5;
      status = "partial";
    } else if (rawValue.complete === true) {
      ratio = 1;
      status = "complete";
    }
    const artifacts = Array.isArray(rawValue.artifacts)
      ? rawValue.artifacts.map((a) => sanitizePlainText(a, 140)).filter(Boolean).slice(0, 20)
      : [];
    return {
      status,
      ratio,
      evidence_summary: sanitizePlainText(rawValue.evidence_summary || "", 400),
      artifacts,
      owner: rawValue.owner ? sanitizePlainText(rawValue.owner, 80) : null,
      updated_at: rawValue.updated_at ? sanitizePlainText(rawValue.updated_at, 32) : null,
    };
  }
  return { status: "missing", ratio: 0, evidence_summary: "", artifacts: [], owner: null, updated_at: null };
}

function scoreToGrade(score) {
  if (score >= 95) return "A";
  if (score >= 85) return "B";
  if (score >= 70) return "C";
  if (score >= 50) return "D";
  return "F";
}

const PRIORITY_ORDER = { P0: 0, P1: 1, P2: 2 };

export function auditAnnex4Readiness(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Input must be a JSON object." };
  }

  const systemName = sanitizePlainText(input.system_name || "Unnamed High-Risk AI System", 120);
  const isHighRisk = input.is_high_risk !== false;
  const sectionsInput =
    input.sections && typeof input.sections === "object" && !Array.isArray(input.sections)
      ? input.sections
      : {};

  let totalWeight = 0;
  let weightedSum = 0;
  const sectionResults = [];
  const missingSections = [];
  const partialSections = [];
  const actionPlan = [];

  for (const def of ANNEX_IV_SECTIONS) {
    totalWeight += def.weight;
    const altKey = `section_${def.number}`;
    const rawVal = Object.prototype.hasOwnProperty.call(sectionsInput, def.key)
      ? sectionsInput[def.key]
      : Object.prototype.hasOwnProperty.call(sectionsInput, altKey)
        ? sectionsInput[altKey]
        : Object.prototype.hasOwnProperty.call(sectionsInput, String(def.number))
          ? sectionsInput[String(def.number)]
          : undefined;

    const normalized = normalizeSectionEntry(rawVal);
    const earnedPoints = Number((def.weight * normalized.ratio).toFixed(2));
    weightedSum += earnedPoints;

    const result = {
      key: def.key,
      number: def.number,
      annex_ref: def.annex_ref,
      related_articles: def.related_articles,
      title: def.title,
      weight: def.weight,
      earned_points: earnedPoints,
      status: normalized.status,
      evidence_summary: normalized.evidence_summary || null,
      artifacts_count: normalized.artifacts.length,
      owner: normalized.owner,
      updated_at: normalized.updated_at,
      missing_elements:
        normalized.status === "complete"
          ? []
          : normalized.status === "partial"
            ? def.required_elements.slice(Math.ceil(def.required_elements.length / 2))
            : def.required_elements,
    };
    sectionResults.push(result);

    if (normalized.status === "missing") {
      missingSections.push(def.key);
      actionPlan.push({
        priority: def.priority_if_missing,
        section: def.number,
        key: def.key,
        annex_ref: def.annex_ref,
        related_articles: def.related_articles,
        action: `Create mandatory documentation for ${def.title} (${def.annex_ref}).`,
        deliverables: def.required_elements,
      });
    } else if (normalized.status === "partial") {
      partialSections.push(def.key);
      actionPlan.push({
        priority: def.priority_if_missing === "P0" ? "P1" : "P2",
        section: def.number,
        key: def.key,
        annex_ref: def.annex_ref,
        related_articles: def.related_articles,
        action: `Complete remaining evidence for ${def.title} (${def.annex_ref}).`,
        deliverables: result.missing_elements,
      });
    }
  }

  actionPlan.sort((a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority] || a.section - b.section);

  const readinessScore = Math.round((weightedSum / totalWeight) * 100);
  const completeCount = sectionResults.filter((s) => s.status === "complete").length;
  const compliantReady = readinessScore === 100 && missingSections.length === 0 && partialSections.length === 0;

  return {
    ok: true,
    regulation: REGULATION_REF,
    eur_lex_url: EUR_LEX_URL,
    system_name: systemName,
    is_high_risk: isHighRisk,
    readiness_score: readinessScore,
    readiness_grade: scoreToGrade(readinessScore),
    compliant_ready: compliantReady,
    summary: {
      total_sections: ANNEX_IV_SECTIONS.length,
      complete_count: completeCount,
      partial_count: partialSections.length,
      missing_count: missingSections.length,
      applicability_date: TIMELINE_MILESTONES.general_application_annex_iii_art50,
    },
    missing_sections: missingSections,
    partial_sections: partialSections,
    sections: sectionResults,
    action_plan: actionPlan,
    retention_requirement:
      "Keep Annex IV technical documentation at the disposal of national competent authorities for 10 years after the AI system has been placed on the market or put into service (Art. 18(1)).",
    disclaimer: LEGAL_DISCLAIMER,
  };
}

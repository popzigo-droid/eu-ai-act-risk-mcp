/**
 * Deterministic EU AI Act Risk Classifier (Regulation (EU) 2024/1689).
 * Covers:
 *   - Art. 5 (Prohibited AI practices, all 8 sub-paragraphs (a)-(h))
 *   - Art. 6(1) + Annex I (Product safety components)
 *   - Art. 6(2) + Annex III (All 8 high-risk domains)
 *   - Art. 6(3) & Art. 6(4) (Derogation check + mandatory profiling override)
 *   - Art. 51-55 (GPAI models & >= 10^25 FLOPs systemic risk threshold)
 *   - Art. 50 (Limited risk transparency obligations)
 *   - Minimal Risk (Art. 95 voluntary codes + Art. 4 AI literacy)
 *
 * Pure deterministic logic — zero network calls, zero external dependencies.
 */

import {
  EUR_LEX_URL,
  LEGAL_DISCLAIMER,
  PENALTY_TIERS,
  REGULATION_REF,
  SYSTEMIC_RISK_FLOPS_EXPONENT,
  SYSTEMIC_RISK_FLOPS_LABEL,
  TIMELINE_MILESTONES,
} from "./constants.js";
import { sanitizePlainText } from "./security.js";

export const PROHIBITED_PRACTICE_DEFS = Object.freeze({
  subliminal_manipulation: {
    article: "Art. 5(1)(a)",
    title: "Subliminal, purposefully manipulative, or deceptive techniques",
    summary: "Distorting behaviour to impair informed decision-making and cause significant harm.",
    patterns: [
      /\bsubliminal\b/i,
      /\bmanipulat(?:e|ive|ion)\b.*\b(?:behavio(?:u)?r|decision|harm)\b/i,
      /\bdeceptive\s+ai\b/i,
      /\bdark\s+pattern(?:s)?\b/i,
    ],
  },
  vulnerability_exploitation: {
    article: "Art. 5(1)(b)",
    title: "Exploitation of vulnerabilities",
    summary: "Exploiting vulnerabilities due to age, disability, or specific social/economic situation to materially distort behaviour.",
    patterns: [
      /\bexploit(?:s|ing|ation)?\b.*\b(?:children|elderly|disabilit|vulnerab|poverty|low[- ]income)\b/i,
    ],
  },
  social_scoring: {
    article: "Art. 5(1)(c)",
    title: "Social scoring",
    summary: "Evaluating or classifying natural persons based on social behaviour or personality traits leading to detrimental or disproportionate treatment.",
    patterns: [
      /\bsocial\s+scor(?:e|ing)\b/i,
      /\bcitizen\s+scor(?:e|ing)\b/i,
      /\btrustworthiness\s+scor(?:e|ing)\b/i,
    ],
  },
  predictive_policing_profiling: {
    article: "Art. 5(1)(d)",
    title: "Criminal risk assessment solely on profiling or personality traits",
    summary: "Predicting the risk of a natural person committing a criminal offence based solely on profiling or assessing personality traits.",
    patterns: [
      /\bpredict(?:ive|ing)?\s+(?:policing|crime|criminal)\b.*\b(?:profil|personalit)\b/i,
      /\bcrime\s+risk\b.*\bsolely\b.*\bprofil/i,
    ],
  },
  facial_image_scraping: {
    article: "Art. 5(1)(e)",
    title: "Untargeted scraping of facial images",
    summary: "Creating or expanding facial recognition databases through untargeted scraping from the internet or CCTV footage.",
    patterns: [
      /\buntargeted\s+scraping\b.*\bfac(?:e|es|ial)\b/i,
      /\bscrap(?:e|ing)\b.*\b(?:facial|face)\s+(?:image|recognition|database|cctv)\b/i,
    ],
  },
  workplace_education_emotion_recognition: {
    article: "Art. 5(1)(f)",
    title: "Emotion recognition in workplace or educational institutions",
    summary: "Inferring emotions in workplace or education settings (unless explicitly strictly for medical or safety reasons).",
    patterns: [
      /\bemotion(?:al)?\s+(?:recognition|detection|inference)\b.*\b(?:workplace|employee|office|worker|school|classroom|student|education)\b/i,
      /\b(?:workplace|employee|school|student)\b.*\bemotion(?:al)?\s+(?:recognition|detection|monitoring)\b/i,
    ],
  },
  biometric_categorisation_sensitive: {
    article: "Art. 5(1)(g)",
    title: "Biometric categorisation of sensitive attributes",
    summary: "Deducing or inferring race, political opinions, trade union membership, religious/philosophical beliefs, sex life, or sexual orientation from biometric data.",
    patterns: [
      /\bbiometric\s+categori[sz]ation\b.*\b(?:race|ethnic|political|religion|religious|trade\s+union|sexual\s+orientation|sex\s+life)\b/i,
      /\binfer(?:ring)?\s+(?:race|political|religion|sexual\s+orientation)\b.*\bbiometric/i,
    ],
  },
  realtime_biometric_id_public: {
    article: "Art. 5(1)(h)",
    title: "Real-time remote biometric identification in publicly accessible spaces for law enforcement",
    summary: "Prohibited for law enforcement in public spaces except under strictly narrow statutory exceptions with prior judicial authorisation.",
    patterns: [
      /\breal[- ]?time\s+(?:remote\s+)?biometric\s+identification\b.*\bpublic(?:ly)?\b/i,
      /\blive\s+facial\s+recognition\b.*\b(?:street|public\s+space|law\s+enforcement|police)\b/i,
    ],
  },
});

export const ANNEX_III_DOMAINS = Object.freeze({
  biometrics: {
    annex_point: "Annex III, point 1",
    title: "Biometrics",
    summary: "Remote biometric identification, biometric categorisation (non-prohibited attributes), and emotion recognition systems.",
    patterns: [
      /\bbiometric\s+(?:identification|verification|categorisation|categorization)\b/i,
      /\bemotion\s+recognition\b/i,
      /\bfacial\s+recognition\b/i,
    ],
  },
  critical_infrastructure: {
    annex_point: "Annex III, point 2",
    title: "Critical infrastructure",
    summary: "Safety components in critical digital infrastructure, road traffic, or supply of water, gas, heating, or electricity.",
    patterns: [
      /\bcritical\s+infrastructure\b/i,
      /\b(?:power|electricity|energy)\s+grid\b.*\bsafety\b/i,
      /\b(?:water|gas|heating)\s+supply\b.*\b(?:control|safety)\b/i,
      /\broad\s+traffic\s+(?:control|management)\b/i,
    ],
  },
  education_vocational_training: {
    annex_point: "Annex III, point 3",
    title: "Education and vocational training",
    summary: "Determining access/admission, evaluating learning outcomes/grading, assessing education level, or monitoring prohibited student behaviour during tests.",
    patterns: [
      /\b(?:admission|admissions|enrolment|enrollment)\b.*\b(?:school|university|education|student|vocational)\b/i,
      /\b(?:automated|ai)\s+(?:exam\s+)?(?:grading|scoring|proctoring)\b/i,
      /\b(?:cheating|proctor(?:ing)?)\b.*\b(?:exam|test|student)\b/i,
      /\bevaluat(?:e|ing)\s+learning\s+outcomes\b/i,
    ],
  },
  employment_workers_management: {
    annex_point: "Annex III, point 4",
    title: "Employment, workers management, and access to self-employment",
    summary: "Recruitment/CV screening, targeted job ads, promotion/termination decisions, task allocation based on behaviour/traits, and performance monitoring.",
    patterns: [
      /\b(?:cv|resume)\s+(?:screening|ranking|filtering|sorting)\b/i,
      /\b(?:hiring|recruitment|recruiting)\s+(?:ai|system|tool|model|algorithm)\b/i,
      /\b(?:candidate|applicant)\s+(?:screening|ranking|evaluation|scoring)\b/i,
      /\b(?:employee|worker)\s+(?:monitoring|evaluation|termination|promotion|performance)\b/i,
      /\bhr\s+screening\b/i,
    ],
  },
  essential_private_public_services: {
    annex_point: "Annex III, point 5",
    title: "Access to and enjoyment of essential private services and public benefits",
    summary: "Eligibility for public assistance/benefits, creditworthiness/credit scoring, risk assessment/pricing in life and health insurance, and emergency call dispatch.",
    patterns: [
      /\bcredit\s+(?:scoring|score|worthiness|decision)\b/i,
      /\bcreditworthiness\b/i,
      /\b(?:health|life)\s+insurance\b.*\b(?:risk|pricing|underwriting)\b/i,
      /\bpublic\s+(?:assistance|benefits|welfare)\b.*\b(?:eligibilit|grant|revok|reclaim)\b/i,
      /\bemergency\s+(?:call|dispatch|triage)\b/i,
    ],
  },
  law_enforcement: {
    annex_point: "Annex III, point 6",
    title: "Law enforcement",
    summary: "Victim risk assessment, polygraphs, evidence reliability evaluation, offending/re-offending risk (where permitted), and profiling in criminal investigations.",
    patterns: [
      /\blaw\s+enforcement\b/i,
      /\bpolygraph\b/i,
      /\bre-?offending\s+risk\b/i,
      /\bevidence\s+reliability\b/i,
      /\bcriminal\s+investigation\b.*\bprofil/i,
    ],
  },
  migration_asylum_border: {
    annex_point: "Annex III, point 7",
    title: "Migration, asylum, and border control management",
    summary: "Risk assessment for security/irregular migration/health, examination of asylum/visa/residence applications, and border surveillance identification.",
    patterns: [
      /\b(?:asylum|visa|residence\s+permit)\s+(?:application|examination|assessment|decision)\b/i,
      /\bborder\s+(?:control|surveillance|crossing)\b/i,
      /\bmigration\s+risk\b/i,
    ],
  },
  administration_justice_democratic: {
    annex_point: "Annex III, point 8",
    title: "Administration of justice and democratic processes",
    summary: "Assisting judicial authorities in researching/interpreting facts and law, or influencing the outcome of an election/referendum or voting behaviour.",
    patterns: [
      /\b(?:judicial|court|judge)\b.*\b(?:decision|sentenc|ruling|case\s+research)\b/i,
      /\b(?:election|referendum|voting)\b.*\b(?:influenc|target|outcome|behavio(?:u)?r)\b/i,
      /\balternative\s+dispute\s+resolution\b/i,
    ],
  },
});

export const ART50_TRIGGER_DEFS = Object.freeze({
  chatbot_human_interaction: {
    article: "Art. 50(1)",
    title: "Direct interaction with natural persons (chatbots / virtual assistants)",
    patterns: [
      /\bchatbot\b/i,
      /\bvirtual\s+assistant\b/i,
      /\bconversational\s+ai\b/i,
      /\bcustomer\s+support\s+bot\b/i,
      /\bvoice\s+bot\b/i,
    ],
  },
  synthetic_content_audio_image_video_text: {
    article: "Art. 50(2)",
    title: "Generative AI producing synthetic audio, image, video, or text",
    patterns: [
      /\bsynthetic\s+(?:audio|image|images|video|media|content|voice)\b/i,
      /\bgenerative\s+(?:ai|image|video|audio|text)\b/i,
      /\bai[- ]generated\b/i,
      /\btext[- ]to[- ](?:image|video|speech|audio)\b/i,
    ],
  },
  emotion_recognition_or_biometric_categorisation: {
    article: "Art. 50(3)",
    title: "Notice duty for emotion recognition or biometric categorisation systems",
    patterns: [
      /\bemotion\s+recognition\b/i,
      /\bbiometric\s+categori[sz]ation\b/i,
    ],
  },
  deepfake_media: {
    article: "Art. 50(4)",
    title: "Deepfake generation or manipulation of image, audio, or video",
    patterns: [
      /\bdeepfake(?:s)?\b/i,
      /\bface[- ]swap\b/i,
      /\bvoice\s+clon(?:e|ing)\b/i,
      /\bdigital\s+twin\s+avatar\b/i,
    ],
  },
  public_interest_ai_text: {
    article: "Art. 50(4)",
    title: "AI-generated or manipulated text informing the public on matters of public interest",
    patterns: [
      /\bpublic\s+interest\s+(?:text|article|news)\b/i,
      /\bai[- ]written\s+(?:news|journalism|press\s+release)\b/i,
    ],
  },
});

const VALID_ART6_3_EXCEPTIONS = new Set([
  "narrow_procedural_task",
  "improve_human_activity",
  "detect_decision_patterns",
  "preparatory_task",
]);

const VALID_ROLES = new Set([
  "provider",
  "deployer",
  "importer",
  "distributor",
  "product_manufacturer",
  "authorized_representative",
]);

/**
 * Safely parse compute FLOPs without dynamic code execution and compare accurately against 10^25.
 * Accepts numbers (e.g. 2.5e25) or strings ("1e25", "10^25", "3 x 10^25", "10_000...").
 * Returns { valid, raw, normalized, exponent10, meetsSystemicThreshold, error? }.
 */
export function parseComputeFlops(input) {
  if (input === undefined || input === null || input === "") {
    return { valid: false, raw: null, normalized: null, exponent10: null, meetsSystemicThreshold: false };
  }

  let s;
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input < 0) {
      return { valid: false, raw: input, error: "flops_must_be_finite_non_negative" };
    }
    if (input === 0) {
      return { valid: true, raw: input, normalized: "0", exponent10: -Infinity, meetsSystemicThreshold: false };
    }
    s = input.toExponential();
  } else if (typeof input === "string") {
    s = input.trim().replace(/[_\s,]+/g, "").replace(/[×xX]\s*10\^/g, "e").replace(/^10\^/g, "1e");
  } else {
    return { valid: false, raw: input, error: "flops_invalid_type" };
  }

  // Handle patterns like "2.5*10^25"
  s = s.replace(/\*10\^/g, "e").toLowerCase();

  let mantissa = 0;
  let exponent = 0;

  const sciMatch = /^(\d+(?:\.\d+)?)e([+-]?\d+)$/.exec(s);
  const intMatch = /^(\d+)(?:\.(\d+))?$/.exec(s);

  if (sciMatch) {
    mantissa = Number(sciMatch[1]);
    exponent = Number(sciMatch[2]);
  } else if (intMatch) {
    const intPart = intMatch[1].replace(/^0+/, "") || "0";
    if (intPart === "0") {
      const fracPart = intMatch[2] || "";
      const nonZeroIdx = fracPart.search(/[1-9]/);
      if (nonZeroIdx === -1) {
        return { valid: true, raw: input, normalized: "0", exponent10: -Infinity, meetsSystemicThreshold: false };
      }
      exponent = -(nonZeroIdx + 1);
      mantissa = Number(`${fracPart[nonZeroIdx]}.${fracPart.slice(nonZeroIdx + 1, nonZeroIdx + 10) || "0"}`);
    } else {
      exponent = intPart.length - 1;
      const sigDigits = `${intPart[0]}.${intPart.slice(1, 10)}${(intMatch[2] || "").slice(0, 4)}`;
      mantissa = Number(sigDigits);
    }
  } else {
    return { valid: false, raw: input, error: "flops_unrecognized_format" };
  }

  if (!Number.isFinite(mantissa) || mantissa <= 0 || !Number.isInteger(exponent) || Math.abs(exponent) > 1000) {
    return { valid: false, raw: input, error: "flops_out_of_range" };
  }

  // Normalize mantissa into [1, 10)
  while (mantissa >= 10) {
    mantissa /= 10;
    exponent += 1;
  }
  while (mantissa < 1) {
    mantissa *= 10;
    exponent -= 1;
  }

  // Strictly compare >= 1 * 10^25 (using mantissa/exponent avoids floating precision loss)
  const meetsThreshold =
    exponent > SYSTEMIC_RISK_FLOPS_EXPONENT ||
    (exponent === SYSTEMIC_RISK_FLOPS_EXPONENT && mantissa >= 1.0);

  const normalizedMantissa = Number(mantissa.toPrecision(4)).toString();
  const normalized = `${normalizedMantissa}e${exponent}`;

  return {
    valid: true,
    raw: input,
    normalized,
    mantissa: Number(normalizedMantissa),
    exponent10: exponent,
    meetsSystemicThreshold: meetsThreshold,
  };
}

function normalizeStringArray(val) {
  if (!Array.isArray(val)) return [];
  return val
    .map((item) => sanitizePlainText(item, 80).toLowerCase().replace(/[\s-]+/g, "_"))
    .filter(Boolean);
}

/**
 * Deterministic risk classification per Regulation (EU) 2024/1689.
 */
export function classifyAiSystemRisk(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Input must be a JSON object." };
  }

  const systemName = sanitizePlainText(input.system_name || "Unnamed AI System", 120);
  const description = sanitizePlainText(input.description || "", 4000);
  const roleRaw = sanitizePlainText(input.role || "provider", 40).toLowerCase();
  const role = VALID_ROLES.has(roleRaw) ? roleRaw : "provider";
  const euMarketPlaced = input.eu_market_placed !== false;
  const annexISafetyComponent = input.annex_i_safety_component === true;
  const profilingNaturalPersons = input.profiling_natural_persons === true;
  const emotionMedicalOrSafetyException = input.emotion_medical_or_safety_exception === true;
  const gpaiFlag = input.gpai_model === true;
  const openSourceGpai = input.open_source_gpai === true;
  const designatedSystemic = input.designated_by_commission_systemic === true;

  const explicitProhibited = new Set(normalizeStringArray(input.prohibited_practices));
  const explicitAnnexIII = new Set(normalizeStringArray(input.annex_iii_domains));
  const explicitArt50 = new Set(normalizeStringArray(input.transparency_triggers));
  const art63Claims = normalizeStringArray(input.art6_3_exception_claims).filter((c) =>
    VALID_ART6_3_EXCEPTIONS.has(c)
  );

  const flopsInfo = parseComputeFlops(input.training_compute_flops);
  if (input.training_compute_flops !== undefined && input.training_compute_flops !== null && input.training_compute_flops !== "" && !flopsInfo.valid) {
    return {
      ok: false,
      error: `Invalid training_compute_flops format (${flopsInfo.error}). Example: "1e25", "2.5e25", or "10^25".`,
    };
  }

  let usedExplicit =
    explicitProhibited.size > 0 ||
    explicitAnnexIII.size > 0 ||
    explicitArt50.size > 0 ||
    annexISafetyComponent ||
    gpaiFlag ||
    flopsInfo.valid ||
    designatedSystemic;
  let usedHeuristic = false;

  const prohibitedMatches = [];
  const prohibitedExceptionsNoted = [];
  for (const [key, def] of Object.entries(PROHIBITED_PRACTICE_DEFS)) {
    const byFlag = explicitProhibited.has(key);
    const byText = description ? def.patterns.some((re) => re.test(description)) : false;
    if (byFlag || byText) {
      if (byText && !byFlag) usedHeuristic = true;
      if (key === "workplace_education_emotion_recognition" && emotionMedicalOrSafetyException) {
        prohibitedExceptionsNoted.push({
          practice: key,
          article: def.article,
          note: "Medical or safety exception claimed (Art. 5(1)(f)); remains subject to Annex III High-Risk / Art. 50(3) and GDPR review.",
        });
        continue;
      }
      prohibitedMatches.push({
        practice: key,
        article: def.article,
        title: def.title,
        summary: def.summary,
        matched_by: byFlag && byText ? "both" : byFlag ? "explicit_flag" : "description_signal",
        requires_judicial_check: key === "realtime_biometric_id_public",
      });
    }
  }

  const annexIIIMatches = [];
  for (const [key, def] of Object.entries(ANNEX_III_DOMAINS)) {
    const byFlag = explicitAnnexIII.has(key);
    const byText = description ? def.patterns.some((re) => re.test(description)) : false;
    if (byFlag || byText) {
      if (byText && !byFlag) usedHeuristic = true;
      annexIIIMatches.push({
        domain: key,
        annex_point: def.annex_point,
        article: "Art. 6(2)",
        title: def.title,
        summary: def.summary,
        matched_by: byFlag && byText ? "both" : byFlag ? "explicit_flag" : "description_signal",
      });
    }
  }

  // Evaluate Art. 6(3) non-high-risk derogation claims
  let art63Assessment = null;
  let highRiskByAnnexIII = annexIIIMatches.length > 0;
  if (annexIIIMatches.length > 0 && art63Claims.length > 0) {
    if (profilingNaturalPersons) {
      art63Assessment = {
        derogation_requested: art63Claims,
        derogation_allowed: false,
        article: "Art. 6(3), final subparagraph",
        reason: "Profiling of natural persons automatically overrides Art. 6(3) derogations. The system remains HIGH_RISK.",
      };
    } else {
      art63Assessment = {
        derogation_requested: art63Claims,
        derogation_allowed: true,
        conditional_on: [
          "System does not pose a significant risk of harm to health, safety, or fundamental rights (Art. 6(3)).",
          "Provider documents the written assessment before market placement (Art. 6(4)).",
          "Provider registers the non-high-risk assessment in the EU database (Art. 49(2)).",
        ],
        article: "Art. 6(3) & Art. 6(4)",
        reason: "Claimed derogation is potentially available ONLY if no profiling occurs and written documentation is completed prior to deployment.",
      };
      highRiskByAnnexIII = false;
    }
  }

  const art50Matches = [];
  for (const [key, def] of Object.entries(ART50_TRIGGER_DEFS)) {
    const byFlag = explicitArt50.has(key);
    const byText = description ? def.patterns.some((re) => re.test(description)) : false;
    if (byFlag || byText) {
      if (byText && !byFlag) usedHeuristic = true;
      art50Matches.push({
        trigger: key,
        article: def.article,
        title: def.title,
        matched_by: byFlag && byText ? "both" : byFlag ? "explicit_flag" : "description_signal",
      });
    }
  }

  const gpaiMentionedByText =
    /\b(?:general[- ]purpose\s+ai|foundation\s+model|gpai|frontier\s+llm)\b/i.test(description);
  if (gpaiMentionedByText && !gpaiFlag) usedHeuristic = true;
  const isGpai = gpaiFlag || gpaiMentionedByText || flopsInfo.valid || designatedSystemic;
  const isGpaiSystemic =
    isGpai && (designatedSystemic || (flopsInfo.valid && flopsInfo.meetsSystemicThreshold));

  // Determine primary tier and layered additional tiers
  const detectedLayers = [];
  if (prohibitedMatches.length > 0) detectedLayers.push("PROHIBITED");
  if (annexISafetyComponent || highRiskByAnnexIII) detectedLayers.push("HIGH_RISK");
  if (isGpaiSystemic) detectedLayers.push("GPAI_SYSTEMIC_RISK");
  else if (isGpai) detectedLayers.push("GPAI_STANDARD");
  if (art50Matches.length > 0) detectedLayers.push("LIMITED_RISK_ART50");
  if (detectedLayers.length === 0) detectedLayers.push("MINIMAL_RISK");

  const primaryTier = detectedLayers[0];
  const additionalObligations = detectedLayers.slice(1);

  const citations = new Set(["Art. 4 (AI literacy)"]);
  const obligations = [
    "Ensure sufficient AI literacy among staff and operators involved in operation and use (Art. 4).",
  ];

  let penaltyTier = PENALTY_TIERS.NONE;
  let primaryTimeline = TIMELINE_MILESTONES.general_application_annex_iii_art50;
  const recommendedNextTools = [];

  if (prohibitedMatches.length > 0) {
    prohibitedMatches.forEach((m) => citations.add(m.article));
    citations.add("Art. 99(3)");
    obligations.push(
      "STOP EU placement/deployment immediately unless a strict statutory exception (e.g. judicial authorisation for Art. 5(1)(h)) is verified by qualified legal counsel."
    );
    penaltyTier = PENALTY_TIERS.PROHIBITED_ART5;
    primaryTimeline = TIMELINE_MILESTONES.prohibited_and_ai_literacy;
  }

  if (annexISafetyComponent || highRiskByAnnexIII) {
    if (annexISafetyComponent) citations.add("Art. 6(1) & Annex I");
    annexIIIMatches.forEach((m) => citations.add(`${m.article} (${m.annex_point})`));
    citations.add("Art. 9 (Risk management)");
    citations.add("Art. 10 (Data governance)");
    citations.add("Art. 11 & Annex IV (Technical documentation)");
    citations.add("Art. 12 (Record-keeping / logging)");
    citations.add("Art. 13 (Instructions for use)");
    citations.add("Art. 14 (Human oversight)");
    citations.add("Art. 15 (Accuracy, robustness, cybersecurity)");
    citations.add("Art. 17 (Quality management system)");
    citations.add("Art. 43 (Conformity assessment)");
    citations.add("Art. 47 & Annex V (EU Declaration of Conformity)");
    citations.add("Art. 49 (EU database registration)");
    citations.add("Art. 72 (Post-market monitoring)");
    obligations.push(
      role === "deployer"
        ? "Deployer duties (Art. 26): follow instructions for use, assign human oversight, monitor operation, retain logs >= 6 months, and perform Fundamental Rights Impact Assessment (Art. 27) if public body or essential service."
        : "Provider duties (Art. 16): complete Risk Management System (Art. 9), Annex IV technical documentation (Art. 11), QMS (Art. 17), conformity assessment (Art. 43), CE marking (Art. 48), and EU database registration (Art. 49)."
    );
    if (primaryTier === "HIGH_RISK") {
      penaltyTier = PENALTY_TIERS.CORE_OBLIGATIONS;
      primaryTimeline =
        annexISafetyComponent && !highRiskByAnnexIII
          ? TIMELINE_MILESTONES.annex_i_safety_components
          : TIMELINE_MILESTONES.general_application_annex_iii_art50;
    }
    recommendedNextTools.push("audit_annex4_readiness");
  }

  if (isGpai) {
    citations.add("Art. 51–53 (GPAI model obligations)");
    citations.add("Annex XI (GPAI technical documentation)");
    citations.add("Annex XII (Downstream provider info)");
    if (isGpaiSystemic) {
      citations.add("Art. 55 (Systemic risk obligations)");
      citations.add("Annex XIII (Systemic risk criteria)");
      obligations.push(
        `GPAI with systemic risk (>= ${SYSTEMIC_RISK_FLOPS_LABEL} FLOPs or Commission designation): conduct adversarial evaluations/red-teaming, mitigate systemic risks, report serious incidents to AI Office, and maintain adequate cybersecurity (Art. 55).`
      );
    } else if (openSourceGpai) {
      citations.add("Art. 53(2) (Open-source partial exemption)");
      obligations.push(
        "GPAI open-source model: partially exempt from Art. 53(1)(a)-(b), BUT EU copyright policy (Art. 53(1)(c)) and training content summary (Art. 53(1)(d)) remain mandatory."
      );
    } else {
      obligations.push(
        "GPAI model provider duties: maintain Annex XI technical documentation, provide downstream provider info (Annex XII), publish copyright policy (Art. 53(1)(c)), and release training content summary (Art. 53(1)(d))."
      );
    }
    if (primaryTier === "GPAI_SYSTEMIC_RISK" || primaryTier === "GPAI_STANDARD") {
      penaltyTier = PENALTY_TIERS.GPAI_MODELS;
      primaryTimeline = TIMELINE_MILESTONES.gpai_governance_penalties;
    }
    recommendedNextTools.push("check_gpai_obligations");
  }

  if (art50Matches.length > 0) {
    art50Matches.forEach((m) => citations.add(m.article));
    obligations.push(
      "Implement EU AI Act Art. 50 transparency notices: clear user disclosure and/or machine-readable marking (e.g. C2PA/IPTC metadata) for synthetic/deepfake outputs."
    );
    if (primaryTier === "LIMITED_RISK_ART50") {
      penaltyTier = PENALTY_TIERS.CORE_OBLIGATIONS;
      primaryTimeline = TIMELINE_MILESTONES.general_application_annex_iii_art50;
    }
    recommendedNextTools.push("generate_art50_disclosure");
  }

  if (primaryTier === "MINIMAL_RISK") {
    citations.add("Art. 95 (Voluntary codes of conduct)");
    obligations.push(
      "Minimal risk under Regulation (EU) 2024/1689: consider voluntary codes of conduct (Art. 95), keep AI literacy records (Art. 4), and re-classify whenever purpose or capabilities change."
    );
  }

  const classificationBasis =
    usedExplicit && usedHeuristic ? "both" : usedExplicit ? "explicit_flags" : usedHeuristic ? "description_signals" : "default_minimal";

  return {
    ok: true,
    regulation: REGULATION_REF,
    eur_lex_url: EUR_LEX_URL,
    system_name: systemName,
    role,
    eu_market_placed: euMarketPlaced,
    in_scope_warning: euMarketPlaced
      ? "In scope of EU AI Act market placement / output-used-in-EU rules (Art. 2)."
      : "Flagged as not placed on the EU market — confirm whether outputs are used inside the EU (Art. 2(1)(c)) before assuming out-of-scope.",
    primary_tier: primaryTier,
    additional_obligations: additionalObligations,
    classification_basis: classificationBasis,
    prohibited_matches: prohibitedMatches,
    prohibited_exceptions_noted: prohibitedExceptionsNoted,
    annex_i_safety_component: annexISafetyComponent,
    annex_iii_matches: annexIIIMatches,
    art6_3_derogation: art63Assessment,
    gpai_assessment: {
      is_gpai: isGpai,
      is_systemic_risk: isGpaiSystemic,
      threshold_flops: SYSTEMIC_RISK_FLOPS_LABEL,
      training_compute_flops: flopsInfo.valid ? flopsInfo.normalized : null,
      open_source_gpai: openSourceGpai,
      designated_by_commission_systemic: designatedSystemic,
    },
    art50_matches: art50Matches,
    article_citations: Array.from(citations),
    obligations_summary: obligations,
    timeline_applicability: {
      primary_applicable_date: primaryTimeline,
      milestones: TIMELINE_MILESTONES,
    },
    penalty_exposure_reference: penaltyTier,
    recommended_next_tools: recommendedNextTools,
    disclaimer: LEGAL_DISCLAIMER,
  };
}

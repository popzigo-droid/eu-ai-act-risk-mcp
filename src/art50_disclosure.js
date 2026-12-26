/**
 * Deterministic EU AI Act Article 50 Transparency Disclosure Generator.
 * Supports EN, DE, SK, FR and outputs safely escaped HTML, machine-readable JSON,
 * Markdown, and C2PA / IPTC / XMP provenance metadata recommendations.
 */

import { EUR_LEX_URL, LEGAL_DISCLAIMER, REGULATION_REF, TIMELINE_MILESTONES } from "./constants.js";
import { escapeHtml, sanitizePlainText } from "./security.js";

const VALID_TYPES = new Set([
  "chatbot",
  "synthetic_media",
  "deepfake",
  "emotion_biometric",
  "public_interest_text",
]);

const VALID_LANGS = new Set(["en", "de", "sk", "fr"]);
const VALID_FORMATS = new Set(["all", "html", "json", "markdown"]);

const ARTICLE_MAP = Object.freeze({
  chatbot: "Art. 50(1)",
  synthetic_media: "Art. 50(2)",
  deepfake: "Art. 50(4)",
  emotion_biometric: "Art. 50(3)",
  public_interest_text: "Art. 50(4)",
});

const COPY = Object.freeze({
  en: {
    heading: "AI Transparency Notice (EU AI Act)",
    refLabel: "Regulatory basis",
    providerLabel: "Provider / Operator",
    contactLabel: "Contact",
    effectiveLabel: "Effective date",
    messages: {
      chatbot: (sys, model) =>
        `You are interacting with ${sys}, an automated artificial intelligence system${model ? ` (model: ${model})` : ""}, not a human representative.`,
      synthetic_media: (sys, model) =>
        `This content was generated or substantially manipulated using ${sys}${model ? ` (${model})` : ""} and is marked as synthetic AI output in a machine-readable format.`,
      deepfake: (sys, model) =>
        `Disclosure: This image, audio, or video content is a synthetic or manipulated representation (deepfake) created with ${sys}${model ? ` (${model})` : ""}.`,
      emotion_biometric: (sys, model) =>
        `Notice: This space or service operates ${sys}${model ? ` (${model})` : ""}, an emotion recognition or biometric categorisation system. Processing is subject to GDPR and EU AI Act Art. 50(3).`,
      public_interest_text: (sys, model, editorial) =>
        editorial
          ? `This text on a matter of public interest was assisted by ${sys}${model ? ` (${model})` : ""}, reviewed by a human, and published under named editorial responsibility.`
          : `Disclosure: This text addressing a matter of public interest was generated or manipulated by ${sys}${model ? ` (${model})` : ""} without certified human editorial review.`,
    },
    caveat:
      "Automated technical disclosure template — not formal legal advice.",
  },
  de: {
    heading: "KI-Transparenzhinweis (EU AI Act)",
    refLabel: "Rechtsgrundlage",
    providerLabel: "Anbieter / Betreiber",
    contactLabel: "Kontakt",
    effectiveLabel: "Gültig ab",
    messages: {
      chatbot: (sys, model) =>
        `Sie interagieren mit ${sys}, einem automatisierten KI-System${model ? ` (Modell: ${model})` : ""}, und nicht mit einem Menschen.`,
      synthetic_media: (sys, model) =>
        `Dieser Inhalt wurde mithilfe von ${sys}${model ? ` (${model})` : ""} erzeugt oder wesentlich verändert und ist maschinenlesbar als synthetischer KI-Inhalt gekennzeichnet.`,
      deepfake: (sys, model) =>
        `Hinweis: Dieser Bild-, Audio- oder Videoinhalt ist eine künstlich erzeugte oder manipulierte Darstellung (Deepfake), erstellt mit ${sys}${model ? ` (${model})` : ""}.`,
      emotion_biometric: (sys, model) =>
        `Hinweis: In diesem Bereich wird ${sys}${model ? ` (${model})` : ""} zur Emotionserkennung oder biometrischen Kategorisierung eingesetzt. Die Verarbeitung unterliegt der DSGVO und Art. 50 Abs. 3 EU AI Act.`,
      public_interest_text: (sys, model, editorial) =>
        editorial
          ? `Dieser Text von öffentlichem Interesse wurde mithilfe von ${sys}${model ? ` (${model})` : ""} erstellt, menschlich überprüft und unter redaktioneller Verantwortung veröffentlicht.`
          : `Hinweis: Dieser Text zu einer Angelegenheit von öffentlichem Interesse wurde durch ${sys}${model ? ` (${model})` : ""} ohne bestätigte menschliche Endredaktion erzeugt oder verändert.`,
    },
    caveat:
      "Automatisierte technische Hinweisvorlage — keine formelle Rechtsberatung.",
  },
  sk: {
    heading: "Oznámenie o transparentnosti AI (Akt o AI EÚ)",
    refLabel: "Právny základ",
    providerLabel: "Poskytovateľ / Prevádzkovateľ",
    contactLabel: "Kontakt",
    effectiveLabel: "Účinnosť od",
    messages: {
      chatbot: (sys, model) =>
        `Komunikujete s ${sys}, automatizovaným systémom umelej inteligencie${model ? ` (model: ${model})` : ""}, nie so živou osobou.`,
      synthetic_media: (sys, model) =>
        `Tento obsah bol vygenerovaný alebo podstatne upravený pomocou ${sys}${model ? ` (${model})` : ""} a je strojovo čitateľne označený ako syntetický výstup AI.`,
      deepfake: (sys, model) =>
        `Upozornenie: Tento obrazový, zvukový alebo video obsah je syntetickou alebo zmanipulovanou reprezentáciou (deepfake) vytvorenou pomocou ${sys}${model ? ` (${model})` : ""}.`,
      emotion_biometric: (sys, model) =>
        `Oznámenie: Táto služba používa ${sys}${model ? ` (${model})` : ""}, systém rozpoznávania emócií alebo biometrickej kategorizácie. Spracovanie podlieha GDPR a čl. 50 ods. 3 Aktu o AI.`,
      public_interest_text: (sys, model, editorial) =>
        editorial
          ? `Tento text vo veci verejného záujmu bol pripravený s podporou ${sys}${model ? ` (${model})` : ""}, prešiel ľudskou kontrolou a bol publikovaný pod redakčnou zodpovednosťou.`
          : `Upozornenie: Tento text vo veci verejného záujmu bol vygenerovaný alebo upravený systémom ${sys}${model ? ` (${model})` : ""} bez overenej ľudskej redakčnej kontroly.`,
    },
    caveat:
      "Automatizovaná technická šablóna oznámenia — nepredstavuje formálne právne poradenstvo.",
  },
  fr: {
    heading: "Notice de transparence IA (Règlement européen sur l'IA)",
    refLabel: "Base réglementaire",
    providerLabel: "Fournisseur / Déployeur",
    contactLabel: "Contact",
    effectiveLabel: "Date d'effet",
    messages: {
      chatbot: (sys, model) =>
        `Vous interagissez avec ${sys}, un système automatisé d'intelligence artificielle${model ? ` (modèle : ${model})` : ""}, et non avec un représentant humain.`,
      synthetic_media: (sys, model) =>
        `Ce contenu a été généré ou substantiellement manipulé à l'aide de ${sys}${model ? ` (${model})` : ""} et est marqué dans un format lisible par machine comme contenu synthétique IA.`,
      deepfake: (sys, model) =>
        `Mention : Ce contenu image, audio ou vidéo constitue une représentation synthétique ou manipulée (deepfake) créée avec ${sys}${model ? ` (${model})` : ""}.`,
      emotion_biometric: (sys, model) =>
        `Avis : Ce service exploite ${sys}${model ? ` (${model})` : ""}, un système de reconnaissance des émotions ou de catégorisation biométrique, soumis au RGPD et à l'art. 50(3) du Règlement IA.`,
      public_interest_text: (sys, model, editorial) =>
        editorial
          ? `Ce texte d'intérêt public a été assisté par ${sys}${model ? ` (${model})` : ""}, relu par un humain et publié sous responsabilité éditoriale identifiée.`
          : `Mention : Ce texte portant sur un sujet d'intérêt public a été généré ou manipulé par ${sys}${model ? ` (${model})` : ""} sans relecture éditoriale humaine attestée.`,
    },
    caveat:
      "Modèle technique automatisé de notice — ne constitue pas un avis juridique formel.",
  },
});

function sanitizeEmail(email) {
  const clean = sanitizePlainText(email, 120);
  if (!clean) return "";
  return /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(clean) ? clean : "";
}

function sanitizeIsoDate(dateStr) {
  const clean = sanitizePlainText(dateStr, 20);
  if (/^\d{4}-\d{2}-\d{2}$/.test(clean)) return clean;
  return TIMELINE_MILESTONES.general_application_annex_iii_art50;
}

function buildC2paRecommendations(contentType, c2paSigned) {
  const isMedia = contentType === "synthetic_media" || contentType === "deepfake";
  const digitalSourceType =
    contentType === "deepfake"
      ? "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia"
      : "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia";

  return {
    applicable: isMedia || contentType === "public_interest_text",
    c2pa_currently_signed: c2paSigned,
    manifest_spec: "C2PA v2.1+ Content Credentials",
    recommended_assertions: isMedia
      ? [
          {
            label: "c2pa.actions",
            action: contentType === "deepfake" ? "c2pa.edited" : "c2pa.created",
            digitalSourceType,
          },
          {
            label: "c2pa.hash.data",
            purpose: "Tamper-evident binding between asset bytes and provenance manifest.",
          },
        ]
      : [
          {
            label: "schema.org/creativeWorkStatus",
            value: "AI-Assisted",
          },
        ],
    metadata_fields: {
      iptc_digital_source_type: isMedia ? digitalSourceType : null,
      xmp_tag: isMedia ? "Iptc4xmpExt:DigitalSourceType" : "dc:description",
      http_header_hint: "X-AI-Generated: true; policy=eu-ai-act-art50",
      html_meta_hint: `<meta name="ai-disclosure" content="eu-ai-act-${ARTICLE_MAP[contentType].toLowerCase().replace(/[^a-z0-9]+/g, "-")}">`,
    },
    watermark_guidance: isMedia
      ? "Combine signed C2PA manifests with robust, imperceptible pixel/audio watermarks where technically feasible so provenance survives social platform metadata stripping (Art. 50(2))."
      : "Provide visible text disclosure at the first point of interaction or publication (Art. 50(1) / Art. 50(4)).",
  };
}

export function generateArt50Disclosure(input = {}) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "Input must be a JSON object." };
  }

  const contentType = sanitizePlainText(input.content_type || "chatbot", 40).toLowerCase();
  if (!VALID_TYPES.has(contentType)) {
    return {
      ok: false,
      error: `Invalid content_type "${contentType}". Allowed: ${Array.from(VALID_TYPES).join(", ")}.`,
    };
  }

  const language = sanitizePlainText(input.language || "en", 10).toLowerCase();
  if (!VALID_LANGS.has(language)) {
    return {
      ok: false,
      error: `Invalid language "${language}". Allowed: ${Array.from(VALID_LANGS).join(", ")}.`,
    };
  }

  const format = sanitizePlainText(input.format || "all", 20).toLowerCase();
  if (!VALID_FORMATS.has(format)) {
    return {
      ok: false,
      error: `Invalid format "${format}". Allowed: ${Array.from(VALID_FORMATS).join(", ")}.`,
    };
  }

  const providerName = sanitizePlainText(input.provider_name || "Service Provider", 120);
  const systemName = sanitizePlainText(input.system_name || "AI Assistant", 120);
  const modelName = sanitizePlainText(input.model_name || "", 80);
  const humanEditorialOversight = input.human_editorial_oversight === true;
  const c2paSigned = input.c2pa_signed === true;
  const contactEmail = sanitizeEmail(input.contact_email || "");
  const effectiveDate = sanitizeIsoDate(input.effective_date || "");

  const article = ARTICLE_MAP[contentType];
  const locale = COPY[language];
  const statement = locale.messages[contentType](systemName, modelName, humanEditorialOversight);

  const jsonPayload = {
    schema: "eu-ai-act-art50-disclosure/v1",
    regulation: REGULATION_REF,
    article,
    language,
    content_type: contentType,
    provider_name: providerName,
    system_name: systemName,
    model_name: modelName || null,
    human_editorial_oversight: contentType === "public_interest_text" ? humanEditorialOversight : null,
    art50_4_editorial_exemption_note:
      contentType === "public_interest_text" && humanEditorialOversight
        ? "Public-interest text reviewed by a human under natural/legal editorial responsibility may benefit from the Art. 50(4) disclosure exception."
        : null,
    c2pa_signed: c2paSigned,
    contact_email: contactEmail || null,
    effective_date: effectiveDate,
    disclosure_text: statement,
    legal_disclaimer: locale.caveat,
  };

  const escHeading = escapeHtml(locale.heading);
  const escStatement = escapeHtml(statement);
  const escProvider = escapeHtml(providerName);
  const escArticle = escapeHtml(article);
  const escDate = escapeHtml(effectiveDate);
  const escEmail = escapeHtml(contactEmail);
  const escCaveat = escapeHtml(locale.caveat);
  const emailHtml = contactEmail
    ? ` &middot; ${escapeHtml(locale.contactLabel)}: <a href="mailto:${escEmail}">${escEmail}</a>`
    : "";

  const htmlSnippet = [
    `<aside role="note" aria-label="${escHeading}" data-eu-ai-act="art50" data-content-type="${escapeHtml(contentType)}" lang="${escapeHtml(language)}" style="font-family:system-ui,-apple-system,sans-serif;font-size:0.875rem;line-height:1.5;padding:0.75rem 1rem;border:1px solid #cbd5e1;border-left:4px solid #0284c7;border-radius:6px;background:#f8fafc;color:#0f172a;">`,
    `  <strong>${escHeading}</strong> &mdash; <span>${escStatement}</span>`,
    `  <div style="margin-top:0.35rem;font-size:0.75rem;color:#475569;">${escapeHtml(locale.refLabel)}: ${REGULATION_REF} (${escArticle}) &middot; ${escapeHtml(locale.providerLabel)}: ${escProvider} &middot; ${escapeHtml(locale.effectiveLabel)}: ${escDate}${emailHtml}</div>`,
    `  <div style="margin-top:0.25rem;font-size:0.7rem;color:#64748b;">${escCaveat}</div>`,
    `</aside>`,
  ].join("\n");

  const markdownSnippet = [
    `> **${locale.heading}**`,
    `>`,
    `> ${statement}`,
    `>`,
    `> - **${locale.refLabel}:** ${REGULATION_REF} (${article})`,
    `> - **${locale.providerLabel}:** ${providerName}`,
    `> - **${locale.effectiveLabel}:** ${effectiveDate}`,
    ...(contactEmail ? [`> - **${locale.contactLabel}:** ${contactEmail}`] : []),
    `> - *${locale.caveat}*`,
  ].join("\n");

  const c2paRecommendations = buildC2paRecommendations(contentType, c2paSigned);

  const outputs = {};
  if (format === "all" || format === "html") outputs.html = htmlSnippet;
  if (format === "all" || format === "json") outputs.json = jsonPayload;
  if (format === "all" || format === "markdown") outputs.markdown = markdownSnippet;

  return {
    ok: true,
    regulation: REGULATION_REF,
    eur_lex_url: EUR_LEX_URL,
    article,
    language,
    content_type: contentType,
    format,
    disclosure_text: statement,
    outputs,
    c2pa_metadata_recommendations: c2paRecommendations,
    applicability_date: TIMELINE_MILESTONES.general_application_annex_iii_art50,
    disclaimer: LEGAL_DISCLAIMER,
  };
}

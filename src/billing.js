/**
 * Dual Monetization & Free Daily Quota Layer:
 *   1) Free tier: 50 calls/day per salted SHA-256 client fingerprint (zero raw IP storage).
 *      Uses optional Cloudflare KV binding `RATE_LIMIT_KV` or bounded in-memory isolate fallback.
 *   2) Trusted Billing Gateway Bearer passthrough (`X-Internal-Secret` constant-time check).
 *   3) Polar.sh License Key validation (`X-License-Key` / `X-Polar-License-Key`).
 *   4) x402 v2 Protocol (HTTP 402 Payment Required — Base USDC $0.02/call, fail-closed if X402_PAY_TO unset).
 */

import {
  BASE_USDC_CONTRACT,
  DEFAULT_POLAR_ORG_ID,
  DEFAULT_X402_FACILITATOR_URL,
  DEFAULT_X402_PRICE_USDC_UNITS,
  EXTERNAL_API_TIMEOUT_MS,
  LEGAL_DISCLAIMER,
  POLAR_CHECKOUTS,
  getFreeDailyLimit,
} from "./constants.js";
import {
  buildRateLimitHeaders,
  computeFreeSubjectHash,
  encodeBase64Utf8,
  getUtcDayAndReset,
  sha256Hex,
  timingSafeEqualStrings,
  validatePublicHttpsEndpoint,
} from "./security.js";

const MAX_MEMORY_ENTRIES = 10_000;
const memoryQuotaStore = new Map();
const memoryReplaySet = new Map();

export function resetBillingMemoryForTests() {
  memoryQuotaStore.clear();
  memoryReplaySet.clear();
}

function pruneMapIfFull(map) {
  if (map.size < MAX_MEMORY_ENTRIES) return;
  const firstKey = map.keys().next().value;
  if (firstKey !== undefined) map.delete(firstKey);
}

export function isValidEvmAddress(addr) {
  return typeof addr === "string" && /^0x[a-fA-F0-9]{40}$/.test(addr.trim());
}

export function buildPaymentRequiredObject(resourceUrl, env, reason = "free_daily_quota_exceeded") {
  const payTo = String(env?.X402_PAY_TO || "").trim();
  const x402Active = isValidEvmAddress(payTo);
  const rawUnits = String(env?.X402_PRICE_USDC_UNITS || DEFAULT_X402_PRICE_USDC_UNITS).trim();
  const priceUsdcUnits =
    /^\d+$/.test(rawUnits) && Number(rawUnits) > 0 ? rawUnits : DEFAULT_X402_PRICE_USDC_UNITS;
  const priceUsd = (Number(priceUsdcUnits) / 1_000_000).toFixed(4);

  return {
    x402Version: 2,
    error: "Payment Required — free daily quota reached or valid license / x402 payment required.",
    reason,
    disclaimer: LEGAL_DISCLAIMER,
    how_to_unlock: {
      option_1_x402_micropayment: {
        status: x402Active ? "ACTIVE" : "READY_AWAITING_MERCHANT_WALLET",
        header: "PAYMENT-SIGNATURE",
        price_usd: priceUsd,
        price_label: `$${(Number(priceUsdcUnits) / 1_000_000).toFixed(2)}/call`,
        network: "eip155:8453",
        asset: "USDC",
        asset_contract: BASE_USDC_CONTRACT,
      },
      option_2_polar_license_key: {
        header: "X-License-Key: <your-polar-license-key>",
        checkout_url: POLAR_CHECKOUTS.pro_license_19_eur.url,
        price_eur: POLAR_CHECKOUTS.pro_license_19_eur.price_eur,
        daily_limit: POLAR_CHECKOUTS.pro_license_19_eur.daily_limit,
        portal_url: POLAR_CHECKOUTS.portal_url,
      },
      option_3_compliance_kit: {
        url: POLAR_CHECKOUTS.compliance_kit_39_eur.url,
        price_eur: POLAR_CHECKOUTS.compliance_kit_39_eur.price_eur,
        daily_limit: POLAR_CHECKOUTS.compliance_kit_39_eur.daily_limit,
      },
    },
    accepts: x402Active
      ? [
          {
            scheme: "exact",
            network: "eip155:8453",
            maxAmountRequired: priceUsdcUnits,
            resource: resourceUrl,
            description: "EU AI Act Risk Classifier MCP single tool call ($0.02 USDC on Base)",
            mimeType: "application/json",
            payTo,
            maxTimeoutSeconds: 60,
            asset: BASE_USDC_CONTRACT,
            extra: { name: "USD Coin", version: "2" },
          },
        ]
      : [],
  };
}

export function buildPaymentRequiredHeader(paymentRequiredObj) {
  return encodeBase64Utf8(JSON.stringify(paymentRequiredObj));
}

async function isReplayHashSeen(paymentHash, env) {
  if (env?.RATE_LIMIT_KV && typeof env.RATE_LIMIT_KV.get === "function") {
    const existing = await env.RATE_LIMIT_KV.get(`x402:${paymentHash}`);
    return existing !== null;
  }
  const exp = memoryReplaySet.get(paymentHash);
  if (exp && exp > Date.now()) return true;
  if (exp) memoryReplaySet.delete(paymentHash);
  return false;
}

async function recordReplayHash(paymentHash, env) {
  const ttlSec = 86_400; // 24h replay window
  if (env?.RATE_LIMIT_KV && typeof env.RATE_LIMIT_KV.put === "function") {
    await env.RATE_LIMIT_KV.put(`x402:${paymentHash}`, "1", { expirationTtl: ttlSec });
    return;
  }
  pruneMapIfFull(memoryReplaySet);
  memoryReplaySet.set(paymentHash, Date.now() + ttlSec * 1000);
}

export async function verifyX402Payment(paymentHeader, resourceUrl, env, fetchImpl = fetch) {
  const payTo = String(env?.X402_PAY_TO || "").trim();
  const facilitatorRaw = String(env?.X402_FACILITATOR_URL || DEFAULT_X402_FACILITATOR_URL).trim();

  if (!isValidEvmAddress(payTo)) {
    return { valid: false, reason: "x402_merchant_wallet_unset" };
  }
  const facCheck = validatePublicHttpsEndpoint(facilitatorRaw);
  if (!facCheck.ok) {
    return { valid: false, reason: `x402_facilitator_blocked:${facCheck.error}` };
  }

  const raw = typeof paymentHeader === "string" ? paymentHeader.trim() : "";
  if (!raw || raw.length < 16 || raw.length > 8192) {
    return { valid: false, reason: "missing_or_invalid_payment_header" };
  }

  const paymentHash = await sha256Hex(raw);
  if (await isReplayHashSeen(paymentHash, env)) {
    return { valid: false, reason: "x402_payment_replayed" };
  }

  const reqObj = buildPaymentRequiredObject(resourceUrl, env);
  const paymentRequirements = reqObj.accepts[0];
  const verifyUrl = `${facCheck.url.replace(/\/$/, "")}/verify`;

  try {
    const resp = await fetchImpl(verifyUrl, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(EXTERNAL_API_TIMEOUT_MS),
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "EU-AI-Act-Risk-MCP/1.0",
      },
      body: JSON.stringify({
        x402Version: 2,
        paymentHeader: raw,
        paymentRequirements,
      }),
    });
    if (!resp.ok) {
      return { valid: false, reason: `facilitator_http_${resp.status}` };
    }
    const data = await resp.json();
    if (data?.isValid === true || data?.valid === true) {
      await recordReplayHash(paymentHash, env);
      return {
        valid: true,
        paymentHash,
        txHash: data?.txHash ? String(data.txHash) : null,
      };
    }
    return { valid: false, reason: String(data?.invalidReason || "x402_rejected") };
  } catch (err) {
    return {
      valid: false,
      reason: `facilitator_error:${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function validatePolarLicenseKey(licenseKey, env, fetchImpl = fetch) {
  const key = typeof licenseKey === "string" ? licenseKey.trim() : "";
  if (!key || key.length < 8 || key.length > 160) {
    return { valid: false, reason: "missing_or_malformed_key" };
  }
  const orgId = String(env?.POLAR_ORG_ID || DEFAULT_POLAR_ORG_ID).trim();
  if (!orgId) {
    return { valid: false, reason: "polar_org_not_configured" };
  }

  try {
    const resp = await fetchImpl("https://api.polar.sh/v1/customer-portal/license-keys/validate", {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(EXTERNAL_API_TIMEOUT_MS),
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "EU-AI-Act-Risk-MCP/1.0",
      },
      body: JSON.stringify({
        key,
        organization_id: orgId,
      }),
    });
    if (!resp.ok) {
      return { valid: false, reason: `polar_http_${resp.status}` };
    }
    const data = await resp.json();
    const status = String(data?.status || "").toLowerCase();
    const isActive =
      status === "granted" ||
      status === "active" ||
      Boolean(data?.id && status !== "revoked" && status !== "disabled");
    return {
      valid: isActive,
      reason: isActive ? "polar_license_verified" : `polar_status_${status || "invalid"}`,
      license_id: data?.id ? String(data.id) : null,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `polar_network_error:${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function consumeFreeQuota(subjectHash, dayUtc, limit, env) {
  const kvKey = `quota:${dayUtc}:${subjectHash}`;
  if (env?.RATE_LIMIT_KV && typeof env.RATE_LIMIT_KV.get === "function") {
    const currentRaw = await env.RATE_LIMIT_KV.get(kvKey);
    const current = currentRaw ? Number(currentRaw) || 0 : 0;
    if (current >= limit) {
      return { allowed: false, used: current, limit };
    }
    const next = current + 1;
    await env.RATE_LIMIT_KV.put(kvKey, String(next), { expirationTtl: 90_000 });
    return { allowed: true, used: next, limit };
  }

  const current = memoryQuotaStore.get(kvKey) || 0;
  if (current >= limit) {
    return { allowed: false, used: current, limit };
  }
  const next = current + 1;
  pruneMapIfFull(memoryQuotaStore);
  memoryQuotaStore.set(kvKey, next);
  return { allowed: true, used: next, limit };
}

/**
 * Authorize a metered tool call (`tools/call` or `/api/v1/*`):
 *  1) Trusted billing gateway passthrough (`X-Internal-Secret` matches `env.GATEWAY_INTERNAL_SECRET`)
 *  2) Polar.sh license key (`X-License-Key` / `X-Polar-License-Key`)
 *  3) x402 v2 payment (`PAYMENT-SIGNATURE` / `X-Payment`)
 *  4) Free daily quota (`FREE_DAILY_LIMIT`, default 50 req/day per hashed fingerprint)
 * Otherwise returns `{ authorized: false, paymentRequired, headers, retryAfterSec }`.
 */
export async function authorizeToolCall(request, resourceUrl, env, fetchImpl = fetch, nowMs = Date.now()) {
  const { dayUtc, resetEpochSec, retryAfterSec } = getUtcDayAndReset(nowMs);

  // 1) Trusted upstream billing gateway check (fail-closed if env secret unset)
  const expectedInternalSecret = String(env?.GATEWAY_INTERNAL_SECRET || "").trim();
  const providedInternalSecret = request.headers.get("x-internal-secret") || "";
  if (expectedInternalSecret.length >= 16 && providedInternalSecret) {
    if (await timingSafeEqualStrings(providedInternalSecret, expectedInternalSecret)) {
      return {
        authorized: true,
        tier: "gateway_verified",
        headers: buildRateLimitHeaders({ tier: "gateway_verified", limit: 25000, used: 0, resetEpochSec }),
      };
    }
  }

  // 2) Polar.sh license key
  const licenseKey =
    request.headers.get("x-license-key") || request.headers.get("x-polar-license-key") || "";
  if (licenseKey.trim()) {
    const polar = await validatePolarLicenseKey(licenseKey, env, fetchImpl);
    if (polar.valid) {
      return {
        authorized: true,
        tier: "polar_license",
        detail: polar,
        headers: buildRateLimitHeaders({ tier: "polar_license", limit: 5000, used: 0, resetEpochSec }),
      };
    }
  }

  // 3) x402 v2 micropayment on Base USDC
  const x402Header =
    request.headers.get("payment-signature") || request.headers.get("x-payment") || "";
  if (x402Header.trim()) {
    const x402 = await verifyX402Payment(x402Header, resourceUrl, env, fetchImpl);
    if (x402.valid) {
      return {
        authorized: true,
        tier: "x402_usdc",
        detail: x402,
        headers: buildRateLimitHeaders({ tier: "x402_usdc", limit: 1, used: 1, resetEpochSec }),
      };
    }
    const paymentRequired = buildPaymentRequiredObject(resourceUrl, env, x402.reason);
    return {
      authorized: false,
      tier: "payment_rejected",
      reason: x402.reason,
      paymentRequired,
      headers: {
        ...buildRateLimitHeaders({ tier: "free", limit: getFreeDailyLimit(env), used: getFreeDailyLimit(env), resetEpochSec }),
        "PAYMENT-REQUIRED": buildPaymentRequiredHeader(paymentRequired),
        "Retry-After": String(retryAfterSec),
      },
    };
  }

  // 4) Free daily quota
  const limit = getFreeDailyLimit(env);
  const { subjectHash } = await computeFreeSubjectHash(request, env, dayUtc);
  const quota = await consumeFreeQuota(subjectHash, dayUtc, limit, env);
  if (quota.allowed) {
    return {
      authorized: true,
      tier: "free",
      headers: buildRateLimitHeaders({ tier: "free", limit: quota.limit, used: quota.used, resetEpochSec }),
    };
  }

  const paymentRequired = buildPaymentRequiredObject(resourceUrl, env, "free_daily_quota_exceeded");
  return {
    authorized: false,
    tier: "free",
    reason: "free_daily_quota_exceeded",
    paymentRequired,
    headers: {
      ...buildRateLimitHeaders({ tier: "free", limit: quota.limit, used: quota.used, resetEpochSec }),
      "PAYMENT-REQUIRED": buildPaymentRequiredHeader(paymentRequired),
      "Retry-After": String(retryAfterSec),
    },
  };
}

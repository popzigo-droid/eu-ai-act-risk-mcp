/**
 * Security utilities for Cloudflare Workers & Node.js >=22 (pure Web Crypto, zero node:* deps).
 * - Strict security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
 * - Bounded streaming request body reading (DoS/OOM protection)
 * - SSRF-safe HTTPS validation for outbound facilitator requests
 * - Safe HTML escaping (XSS protection for generated Art. 50 HTML snippets)
 * - Privacy-preserving salted SHA-256 hashing (no raw IP storage)
 */

const textEncoder = new TextEncoder();

const BLOCKED_HOST_SUFFIXES = [
  ".local",
  ".localhost",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".arpa",
];

export const BASE_SECURITY_HEADERS = Object.freeze({
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Accept, Authorization, X-License-Key, X-Polar-License-Key, PAYMENT-SIGNATURE, X-Payment, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, X-Internal-Secret",
  "Access-Control-Expose-Headers":
    "PAYMENT-REQUIRED, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Used, X-RateLimit-Reset, X-Auth-Tier, X-Request-Id, Retry-After, Mcp-Session-Id",
  "Content-Security-Policy":
    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Resource-Policy": "cross-origin",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
});

export function buildCorsHeaders(request, env) {
  const allowedRaw = String(env?.ALLOWED_ORIGINS || "").trim();
  const reqOrigin = request?.headers?.get("origin") || "";
  if (!allowedRaw || allowedRaw === "*") {
    return { ...BASE_SECURITY_HEADERS };
  }
  const allowList = allowedRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const matched = reqOrigin && allowList.includes(reqOrigin) ? reqOrigin : allowList[0];
  return {
    ...BASE_SECURITY_HEADERS,
    "Access-Control-Allow-Origin": matched,
    Vary: "Origin",
  };
}

export function jsonResponse(data, status = 200, extraHeaders = {}, baseHeaders = BASE_SECURITY_HEADERS) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      ...baseHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

export function escapeHtml(input) {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function sanitizePlainText(input, maxLen = 240) {
  return String(input ?? "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function bytesToHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Hex(input) {
  const data = typeof input === "string" ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(digest);
}

export function encodeBase64Utf8(str) {
  const bytes = textEncoder.encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export async function timingSafeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const [aHash, bHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(a)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(b)),
  ]);
  const av = new Uint8Array(aHash);
  const bv = new Uint8Array(bHash);
  let diff = 0;
  for (let i = 0; i < av.length; i++) {
    diff |= av[i] ^ bv[i];
  }
  return diff === 0;
}

function isPrivateOrReservedIPv4(ip) {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

export function validatePublicHttpsEndpoint(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, error: "empty_url" };
  }
  const candidate = rawUrl.trim();
  if (candidate.length > 2048) {
    return { ok: false, error: "url_too_long" };
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: "invalid_url_syntax" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "https_required" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "credentials_in_url_forbidden" };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, error: "non_standard_port_blocked" };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || !host.includes(".")) {
    return { ok: false, error: "internal_host_blocked" };
  }
  if (BLOCKED_HOST_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return { ok: false, error: "private_suffix_blocked" };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    if (isPrivateOrReservedIPv4(host)) {
      return { ok: false, error: "private_ipv4_blocked" };
    }
    return { ok: false, error: "raw_ip_literal_blocked" };
  }
  if (host.includes(":") || /^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) {
    return { ok: false, error: "encoded_or_ipv6_literal_blocked" };
  }
  return { ok: true, url: parsed.toString(), origin: parsed.origin, host };
}

export async function readBoundedText(message, maxBytes) {
  const clHeader = message.headers?.get("content-length");
  if (clHeader !== null && clHeader !== undefined && /^\d+$/.test(clHeader.trim())) {
    if (Number(clHeader.trim()) > maxBytes) {
      return { text: "", bytesRead: 0, tooLarge: true };
    }
  }
  if (!message.body) {
    return { text: "", bytesRead: 0, tooLarge: false };
  }
  const reader = message.body.getReader();
  const chunks = [];
  let bytesRead = 0;
  let tooLarge = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      bytesRead += value.byteLength;
      if (bytesRead > maxBytes) {
        tooLarge = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore lock release edge case
    }
  }

  if (tooLarge) {
    return { text: "", bytesRead, tooLarge: true };
  }

  const merged = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  return { text, bytesRead, tooLarge: false };
}

function classifyUserAgent(ua) {
  const s = String(ua || "").toLowerCase();
  if (!s) return "none";
  if (s.includes("claude")) return "claude";
  if (s.includes("gpt") || s.includes("openai")) return "openai";
  if (s.includes("cursor")) return "cursor";
  if (s.includes("python")) return "python";
  if (s.includes("node") || s.includes("undici")) return "node";
  if (s.includes("curl")) return "curl";
  if (s.includes("mozilla") || s.includes("chrome") || s.includes("safari")) return "browser";
  return "other";
}

export function extractClientIp(request) {
  const cfIp = request.headers.get("cf-connecting-ip");
  if (cfIp && cfIp.trim()) return cfIp.trim().slice(0, 64);
  const xff = request.headers.get("x-forwarded-for");
  if (xff && xff.trim()) return xff.split(",")[0].trim().slice(0, 64);
  const realIp = request.headers.get("x-real-ip");
  if (realIp && realIp.trim()) return realIp.trim().slice(0, 64);
  return "unknown";
}

export function getUtcDayAndReset(nowMs = Date.now()) {
  const d = new Date(nowMs);
  const dayUtc = d.toISOString().slice(0, 10);
  const nextMidnightMs = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 0);
  const resetEpochSec = Math.floor(nextMidnightMs / 1000);
  const retryAfterSec = Math.max(1, resetEpochSec - Math.floor(nowMs / 1000));
  return { dayUtc, resetEpochSec, retryAfterSec };
}

export async function computeFreeSubjectHash(request, env, dayUtc) {
  const ip = extractClientIp(request);
  const uaClass = classifyUserAgent(request.headers.get("user-agent"));
  const salt = String(env?.IP_HASH_SALT || "eu-ai-act-mcp-default-salt-set-secret-in-prod");
  const subjectHash = await sha256Hex(`euaiact:${salt}:${dayUtc}:${ip}:${uaClass}`);
  return { subjectHash, uaClass };
}

export function buildRateLimitHeaders({ tier, limit, used, resetEpochSec }) {
  const remaining = Math.max(0, limit - used);
  return {
    "X-Auth-Tier": tier,
    "X-RateLimit-Limit": String(limit),
    "X-RateLimit-Used": String(used),
    "X-RateLimit-Remaining": String(remaining),
    "X-RateLimit-Reset": String(resetEpochSec),
  };
}

export function logJson(level, reqId, event, extra = {}) {
  const safeExtra = {};
  for (const [k, v] of Object.entries(extra)) {
    const lk = k.toLowerCase();
    if (
      lk.includes("secret") ||
      lk.includes("token") ||
      lk.includes("password") ||
      lk.includes("signature") ||
      lk === "authorization" ||
      lk === "ip" ||
      lk === "email"
    ) {
      safeExtra[k] = "[REDACTED]";
    } else {
      safeExtra[k] = v;
    }
  }
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    req_id: reqId,
    event,
    ...safeExtra,
  });
  if (level === "error") {
    console.error(line);
  } else {
    console.log(line);
  }
}

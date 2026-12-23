/**
 * @airightx/gate-402 v0.2.2 — Zero-Dependency Fail-Closed HTTP 402 License Gate & Ed25519 Receipt/Quote Verifier
 *
 * Security invariants enforced by default:
 *   1. Cryptographic domain separation: quotes ("AIRIGHTX_QUOTE_V1\0") and usage receipts
 *      ("AIRIGHTX_USAGE_RECEIPT_V1\0") cannot be cross-presented (Quote-as-Receipt & Receipt-as-Quote blocked).
 *   2. Recursive RFC 8785 (JCS) canonicalization rejecting "__proto__", "constructor", "prototype",
 *      non-finite numbers, and >16 KiB serialized payloads (string or pre-parsed object).
 *   3. Mandatory receipt.kid === payload.kid + receipt.alg === "EdDSA" + revokedKids & sample-key isolation
 *      + canonical base64url validation (zero padding-bit malleability).
 *   4. Strict calendar-validated RFC 3339 UTC timestamps for mandatory issuedAt and expiresAt with finite skew.
 *   5. Fail-closed path canonicalization rejecting %2f/%5c, dot-segment traversal (., ..), and Express absolute-form bypasses,
 *      with strict segment-boundary prefix matching.
 *   6. Fail-closed enforce-mode binding: requires explicit expectedAudience, policyId, and assetId (blocks $0 free-receipt replay),
 *      and pre-validates receipt envelopes locally BEFORE fetching remote JWKS.
 *   7. Hardened fetchCachedJwks: HTTPS-only (opt-in localhost for tests), redirect:"manual", 5s AbortController,
 *      64 KiB cap, bounded cache + in-flight deduplication, and failure-safe key-rotation cooldown.
 *   8. Safe JSON.stringify code generation in generateGateSnippet (zero JS/header injection).
 *
 * Phase A Authority Boundary: platformFeePercent=0, legalAuthority=false, financialAuthority=false, payoutEligible=false.
 */

export const GATE_402_VERSION = "0.2.2";
export const QUOTE_SIGNING_DOMAIN = "AIRIGHTX_QUOTE_V1\0";
export const RECEIPT_SIGNING_DOMAIN = "AIRIGHTX_USAGE_RECEIPT_V1\0";
export const DEFAULT_JWKS_URL = "https://airightx.com/.well-known/jwks.json";
export const MAX_RECEIPT_BYTES = 16_384;
const MAX_JWKS_BYTES = 65_536;
const MAX_JWKS_CACHE_ENTRIES = 50;
const FORCE_REFRESH_COOLDOWN_MS = 15_000;
const MAX_CANONICAL_DEPTH = 16;

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/iu;
const PREFIX_RE = /^\/[A-Za-z0-9._~:/-]{0,63}$/u;
const UNPADDED_BASE64URL_RE = /^[A-Za-z0-9_-]+$/u;
const RFC3339_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/u;
const ENCODED_SLASH_RE = /%(?:2f|5c)/iu;
const PERCENT_SEQ_RE = /%[0-9a-f]{2}/iu;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const DEFAULT_EXCLUDED_PREFIXES = Object.freeze([
  "/.well-known/",
  "/robots.txt",
  "/sitemap.xml",
  "/llms.txt",
  "/llms-full.txt",
  "/favicon.ico",
  "/favicon.svg",
  "/favicon-16x16.png",
  "/favicon-32x32.png",
  "/apple-touch-icon.png"
]);

export const PHASE_A_BOUNDARY = Object.freeze({
  environment: "phase-a-public-sandbox",
  platformFeePercent: 0,
  legalAuthority: false,
  financialAuthority: false,
  payoutEligible: false
});

/**
 * Sample-only Ed25519 public JWKS (private key permanently discarded after generating AIRIGHTX_PHASE_A_GOLDEN_RECEIPT).
 * Marked airightxPurpose: "sample-only" — rejected on live resource gates unless options.allowSampleKey === true.
 */
export const AIRIGHTX_PHASE_A_SAMPLE_JWKS = Object.freeze({
  keys: [
    Object.freeze({
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      kid: "airightx-phase-a-sample-ed25519-v2",
      x: "_tt3L0Hy2gYJcybpfAeUFgjVgmgnEEVRqD408OQOtxU",
      airightxPurpose: "sample-only"
    })
  ]
});

export const AIRIGHTX_PHASE_A_GOLDEN_RECEIPT = Object.freeze({
  kid: "airightx-phase-a-sample-ed25519-v2",
  alg: "EdDSA",
  payload: Object.freeze({
    artifactType: "USAGE_RECEIPT",
    assetCode: "SAMPLE-VERIFY-FIXTURE",
    assetId: "00000000-0000-4000-8000-000000000002",
    audience: "sample.airightx.invalid",
    buyerAgentId: "agent-sample-verifier-01",
    callCount: 10,
    currency: "USD",
    environment: "phase-a-public-sandbox",
    expiresAt: "2027-12-31T23:59:59.000Z",
    financialAuthority: false,
    idempotencyKey: "idem-sample-verify-fixture-v2",
    intendedUseType: "INFERENCE",
    issuedAt: "2026-12-22T00:00:00.000Z",
    issuer: "https://airightx.com",
    kid: "airightx-phase-a-sample-ed25519-v2",
    legalAuthority: false,
    lineageHops: 2,
    operatorId: "op-airightx-phase-a-sandbox",
    payoutEligible: false,
    platformFeeMinorUnits: 0,
    policyId: "00000000-0000-4000-8000-000000000001",
    policySnapshotHash: "50a936acc17edf4c8efe92a392a6d82585a47e2133411ee4d037a4c3a93198f6",
    quoteId: "qt-sample-verify-fixture-v2",
    receiptId: "rcpt-sample-verify-fixture-v2",
    receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
    rightsHolderPartyId: "lp-sample-rights-holder-01",
    roundingDriftMinorUnits: 0,
    territory: "US",
    totalMinorUnits: 750
  }),
  payloadSha256: "66d119b6d4d1dd008762951a33525387886070fec223bbf82f0a5d0588bf3863",
  signature: "smk_vPSO5qVWpeSZOn9VeAHVATdyiPuoGS_y0DRPiPhJZ7XDJUVDzmP61kQD177vodS-hEsQb2wnRlt3lfrUBg"
});

const jwksCache = new Map();
const jwksInFlight = new Map();
const jwksForceRefreshAt = new Map();

export function clearJwksCache(jwksUrl = null) {
  if (jwksUrl) {
    jwksCache.delete(jwksUrl);
    jwksInFlight.delete(jwksUrl);
    jwksForceRefreshAt.delete(jwksUrl);
  } else {
    jwksCache.clear();
    jwksInFlight.clear();
    jwksForceRefreshAt.clear();
  }
}

export function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlToUint8ArrayStrict(b64u) {
  if (typeof b64u !== "string" || b64u.length === 0 || !UNPADDED_BASE64URL_RE.test(b64u)) {
    throw new Error("INVALID_BASE64URL");
  }
  const mod = b64u.length % 4;
  if (mod === 1) throw new Error("INVALID_BASE64URL_LENGTH");
  const clean = b64u.replace(/-/gu, "+").replace(/_/gu, "/");
  const pad = mod === 0 ? "" : "=".repeat(4 - mod);
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  // Reject non-canonical trailing padding bits (eliminates 16 malleable encodings on 64-byte signatures)
  if (bytesToBase64Url(out) !== b64u) {
    throw new Error("NON_CANONICAL_BASE64URL");
  }
  return out;
}

export function encodeDomainSeparatedBytes(domainPrefix, canonicalJson) {
  return new TextEncoder().encode(`${domainPrefix}${canonicalJson}`);
}

/**
 * Encode a signed receipt object into a compact single-line base64url string for X-IAE-License-Receipt.
 */
export function encodeReceiptHeader(receipt) {
  const bytes = new TextEncoder().encode(JSON.stringify(receipt));
  if (bytes.byteLength > MAX_RECEIPT_BYTES) {
    throw new Error(`RECEIPT_TOO_LARGE: Exceeds ${MAX_RECEIPT_BYTES} bytes.`);
  }
  return bytesToBase64Url(bytes);
}

/**
 * Decode an X-IAE-License-Receipt header (accepts strict base64url JSON, raw JSON, or plain object, max 16 KiB).
 */
export function decodeReceiptHeader(headerValue) {
  if (headerValue && typeof headerValue === "object" && !Array.isArray(headerValue)) {
    try {
      const serialized = JSON.stringify(headerValue);
      if (new TextEncoder().encode(serialized).byteLength > MAX_RECEIPT_BYTES) {
        return { __decodeError: "RECEIPT_TOO_LARGE" };
      }
      return headerValue;
    } catch {
      return null;
    }
  }
  if (typeof headerValue !== "string") return null;
  const raw = headerValue.trim();
  if (!raw) return null;
  if (raw.length > MAX_RECEIPT_BYTES * 2) return { __decodeError: "RECEIPT_TOO_LARGE" };
  if (raw.startsWith("{")) {
    if (new TextEncoder().encode(raw).byteLength > MAX_RECEIPT_BYTES) {
      return { __decodeError: "RECEIPT_TOO_LARGE" };
    }
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }
  try {
    const bytes = base64UrlToUint8ArrayStrict(raw);
    if (bytes.byteLength > MAX_RECEIPT_BYTES) return { __decodeError: "RECEIPT_TOO_LARGE" };
    const jsonText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(jsonText);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function serializeCanonicalJson(value, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new Error("INVALID_PAYLOAD: Maximum object nesting depth exceeded.");
  }
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("INVALID_PAYLOAD: Non-finite numbers (NaN/Infinity) are forbidden.");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      parts.push(serializeCanonicalJson(value[i], depth + 1));
    }
    return `[${parts.join(",")}]`;
  }
  if (t === "object") {
    if (Object.prototype.hasOwnProperty.call(value, "__proto__")) {
      throw new Error("FORBIDDEN_KEY: Payload contains forbidden key '__proto__'.");
    }
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new Error(`FORBIDDEN_KEY: Payload contains forbidden key '${key}'.`);
      }
      const v = value[key];
      if (v === undefined) {
        throw new Error(`INVALID_PAYLOAD: Undefined value at key '${key}' is forbidden.`);
      }
      parts.push(`${JSON.stringify(key)}:${serializeCanonicalJson(v, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`INVALID_PAYLOAD: Unsupported value type '${t}'.`);
}

/**
 * Recursive RFC 8785 (JCS)-style canonical JSON serializer immune to __proto__ smuggling.
 */
export function canonicalizeReceiptPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("INVALID_PAYLOAD: receipt.payload must be a plain JSON object.");
  }
  const canonical = serializeCanonicalJson(payload, 0);
  if (new TextEncoder().encode(canonical).byteLength > MAX_RECEIPT_BYTES) {
    throw new Error(`RECEIPT_TOO_LARGE: Canonical payload exceeds ${MAX_RECEIPT_BYTES} bytes.`);
  }
  return canonical;
}

export async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function validateJwksUrl(jwksUrl, allowInsecureLocalhost = false) {
  let parsed;
  try {
    parsed = new URL(String(jwksUrl));
  } catch {
    throw new Error("JWKS_INVALID_URL");
  }
  if (parsed.username || parsed.password) {
    throw new Error("JWKS_INVALID_URL_CREDENTIALS");
  }
  const host = parsed.hostname.toLowerCase();
  const isLocalhost = host === "127.0.0.1" || host === "localhost" || host === "[::1]";
  if (parsed.protocol === "https:") {
    return parsed.href;
  }
  if (parsed.protocol === "http:" && isLocalhost && allowInsecureLocalhost) {
    return parsed.href;
  }
  throw new Error("JWKS_HTTPS_REQUIRED");
}

export async function readBoundedText(response, maxBytes) {
  const contentLength = Number(response.headers.get("content-length") || 0);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel?.();
    throw new Error("JWKS_RESPONSE_TOO_LARGE");
  }
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      throw new Error("JWKS_RESPONSE_TOO_LARGE");
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("JWKS_RESPONSE_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(merged);
}

/**
 * Fetch and cache an RFC 8037 Ed25519 JWKS with HTTPS enforcement, 5s timeout, 64 KiB cap,
 * redirect:"manual", bounded cache size, and in-flight deduplication.
 */
export async function fetchCachedJwks(
  jwksUrl = DEFAULT_JWKS_URL,
  ttlMs = 300_000,
  opts = {}
) {
  const normalizedUrl = validateJwksUrl(jwksUrl, Boolean(opts.allowInsecureLocalhost));
  const safeTtlMs = Number.isFinite(ttlMs) && ttlMs >= 0 ? Math.min(ttlMs, 3_600_000) : 300_000;
  const timeoutMs = Number.isFinite(opts.timeoutMs) && opts.timeoutMs >= 500 ? Math.min(opts.timeoutMs, 15_000) : 5_000;
  const now = Date.now();

  if (!opts.forceRefresh) {
    const cached = jwksCache.get(normalizedUrl);
    if (cached && now - cached.fetchedAt < safeTtlMs) {
      return cached.jwks;
    }
  } else {
    const lastForced = jwksForceRefreshAt.get(normalizedUrl) || 0;
    const cached = jwksCache.get(normalizedUrl);
    if (cached && now - lastForced < FORCE_REFRESH_COOLDOWN_MS) {
      return cached.jwks;
    }
  }

  const inFlight = jwksInFlight.get(normalizedUrl);
  if (inFlight) return inFlight;

  const task = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(normalizedUrl, {
        method: "GET",
        redirect: "manual",
        headers: { accept: "application/jwk-set+json, application/json" },
        signal: controller.signal
      });
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel?.();
        throw new Error(`JWKS_REDIRECT_BLOCKED: HTTP ${res.status}`);
      }
      if (!res.ok) {
        await res.body?.cancel?.();
        throw new Error(`JWKS_FETCH_FAILED: HTTP ${res.status}`);
      }
      const rawText = await readBoundedText(res, MAX_JWKS_BYTES);
      const jwks = JSON.parse(rawText);
      if (!jwks || !Array.isArray(jwks.keys)) {
        throw new Error("JWKS_INVALID_FORMAT");
      }
      if (jwksCache.size >= MAX_JWKS_CACHE_ENTRIES && !jwksCache.has(normalizedUrl)) {
        const oldestKey = jwksCache.keys().next().value;
        if (oldestKey) {
          jwksCache.delete(oldestKey);
          jwksForceRefreshAt.delete(oldestKey);
        }
      }
      const fetchedAt = Date.now();
      jwksCache.set(normalizedUrl, { fetchedAt, jwks });
      if (opts.forceRefresh) {
        jwksForceRefreshAt.set(normalizedUrl, fetchedAt);
      }
      return jwks;
    } finally {
      clearTimeout(timer);
      jwksInFlight.delete(normalizedUrl);
    }
  })();

  jwksInFlight.set(normalizedUrl, task);
  return task;
}

function parseStrictRfc3339Utc(value) {
  if (typeof value !== "string") return NaN;
  const match = RFC3339_UTC_RE.exec(value);
  if (!match) return NaN;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const msPart = match[7] ? Number(match[7].padEnd(3, "0")) : 0;
  const ms = Date.UTC(year, month - 1, day, hour, minute, second, msPart);
  if (!Number.isFinite(ms)) return NaN;
  const d = new Date(ms);
  if (
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() + 1 !== month ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    return NaN;
  }
  return ms;
}

async function verifySignedEnvelopeCore(envelopeOrHeader, jwksOrJwk, options, expectedDomain, expectedKind) {
  const envelope = decodeReceiptHeader(envelopeOrHeader);
  if (envelope?.__decodeError === "RECEIPT_TOO_LARGE") {
    return {
      verified: false,
      reason: "RECEIPT_TOO_LARGE",
      message: `Signed artifact exceeds maximum allowed size (${MAX_RECEIPT_BYTES} bytes).`,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (!envelope || typeof envelope !== "object" || !envelope.payload || typeof envelope.signature !== "string") {
    return {
      verified: false,
      reason: "MALFORMED_RECEIPT",
      message: "Artifact must be a valid JSON or base64url-encoded object with payload and base64url Ed25519 signature.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  if (envelope.alg !== "EdDSA") {
    return {
      verified: false,
      reason: "INVALID_ALGORITHM",
      message: "Envelope alg must strictly equal 'EdDSA'.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  const targetKid = typeof envelope.kid === "string" ? envelope.kid.trim() : "";
  if (!targetKid) {
    return {
      verified: false,
      reason: "MISSING_SIGNING_KID",
      message: "Envelope must include an explicit non-empty signing key id (kid).",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  let canonicalJson;
  try {
    canonicalJson = canonicalizeReceiptPayload(envelope.payload);
  } catch (err) {
    const msg = String(err?.message || err);
    const reason = msg.startsWith("RECEIPT_TOO_LARGE")
      ? "RECEIPT_TOO_LARGE"
      : msg.startsWith("FORBIDDEN_KEY")
        ? "FORBIDDEN_KEY"
        : "INVALID_PAYLOAD";
    return { verified: false, reason, message: msg, authorityBoundary: PHASE_A_BOUNDARY };
  }

  const payload = envelope.payload;
  const payloadBytes = new TextEncoder().encode(canonicalJson);
  const computedPayloadSha256 = await sha256HexBytes(payloadBytes);

  if (envelope.payloadSha256 !== undefined && envelope.payloadSha256 !== computedPayloadSha256) {
    return {
      verified: false,
      reason: "PAYLOAD_SHA256_MISMATCH",
      message: "Canonical payload digest does not match payloadSha256 (payload mutated).",
      expectedPayloadSha256: envelope.payloadSha256,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  // Domain & artifact-type separation checks (prevents Quote-as-Receipt and Receipt-as-Quote confusion)
  if (expectedKind === "USAGE_RECEIPT") {
    if (
      payload.artifactType !== "USAGE_RECEIPT" ||
      payload.receiptVersion !== "AIRIGHTX_USAGE_RECEIPT_V1" ||
      typeof payload.receiptId !== "string" || !payload.receiptId.trim() ||
      typeof payload.quoteId !== "string" || !payload.quoteId.trim() ||
      typeof payload.idempotencyKey !== "string" || !payload.idempotencyKey.trim() ||
      typeof payload.issuer !== "string" || !payload.issuer.trim()
    ) {
      return {
        verified: false,
        reason: "INVALID_ARTIFACT_TYPE",
        message: "Payload is not a valid AIRIGHTX_USAGE_RECEIPT_V1 artifact (missing artifactType/receiptId/quoteId/idempotencyKey/issuer).",
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  } else if (expectedKind === "QUOTE") {
    if (
      payload.artifactType !== "QUOTE" ||
      payload.quoteVersion !== "AIRIGHTX_QUOTE_V1" ||
      payload.receiptId !== undefined ||
      payload.receiptVersion !== undefined ||
      typeof payload.quoteId !== "string" || !payload.quoteId.trim() ||
      typeof payload.tenantId !== "string" || !payload.tenantId.trim() ||
      typeof payload.policySnapshotHash !== "string" || !payload.policySnapshotHash.trim()
    ) {
      return {
        verified: false,
        reason: "INVALID_ARTIFACT_TYPE",
        message: "Payload is not a valid AIRIGHTX_QUOTE_V1 artifact.",
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  // Mandatory kid binding inside signed payload (blocks revoked-kid aliasing across duplicate x keys)
  if (typeof payload.kid !== "string" || payload.kid !== targetKid) {
    return {
      verified: false,
      reason: "KID_BINDING_MISMATCH",
      message: "Signed payload.kid must be present and strictly match envelope kid.",
      kid: targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  const revokedKids = Array.isArray(options.revokedKids) ? options.revokedKids : [];
  if (revokedKids.includes(targetKid)) {
    return {
      verified: false,
      reason: "REVOKED_SIGNING_KEY",
      message: `Signing key kid='${targetKid}' has been revoked.`,
      kid: targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  const keys = Array.isArray(jwksOrJwk?.keys) ? jwksOrJwk.keys : (jwksOrJwk ? [jwksOrJwk] : []);
  const jwk = keys.find(
    (k) =>
      k &&
      k.kty === "OKP" &&
      k.crv === "Ed25519" &&
      k.kid === targetKid &&
      typeof k.x === "string" &&
      k.x.length > 0 &&
      (!k.use || k.use === "sig") &&
      (!k.alg || k.alg === "EdDSA")
  );

  if (!jwk) {
    return {
      verified: false,
      reason: "UNKNOWN_SIGNING_KEY",
      message: `No matching Ed25519 signature JWK found for kid='${targetKid}'.`,
      kid: targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  // Sample-only key isolation: sample key cannot unlock live resource gates unless explicitly opted in
  const isSampleKey = jwk.airightxPurpose === "sample-only" || String(jwk.kid || "").includes("-sample-");
  if (isSampleKey && options.allowSampleKey !== true) {
    return {
      verified: false,
      reason: "SAMPLE_KEY_FORBIDDEN",
      message: "Sample verification fixture key cannot be used to unlock live protected resources.",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToUint8ArrayStrict(envelope.signature);
    if (sigBytes.length !== 64) {
      return {
        verified: false,
        reason: "INVALID_SIGNATURE_LENGTH",
        message: `Ed25519 signature must be 64 bytes (got ${sigBytes.length}).`,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  } catch {
    return {
      verified: false,
      reason: "INVALID_BASE64URL_SIGNATURE",
      message: "Signature is not valid unpadded base64url.",
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x },
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const domainBytes = encodeDomainSeparatedBytes(expectedDomain, canonicalJson);
    const valid = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, sigBytes, domainBytes);
    if (!valid) {
      return {
        verified: false,
        reason: "INVALID_ED25519_SIGNATURE",
        message: "Cryptographic Ed25519 domain-separated verification failed.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  } catch (err) {
    return {
      verified: false,
      reason: "CRYPTO_VERIFY_ERROR",
      message: String(err?.message || err),
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  // Strict time, skew, issuedAt, and TTL validation (fail closed on NaN/Infinity!)
  const nowMs = options.nowMs === undefined ? Date.now() : options.nowMs;
  const maxSkewMs = options.maxSkewMs === undefined ? 30_000 : options.maxSkewMs;
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs) || typeof maxSkewMs !== "number" || !Number.isFinite(maxSkewMs) || maxSkewMs < 0 || maxSkewMs > 60_000) {
    return {
      verified: false,
      reason: "INVALID_VERIFIER_OPTIONS",
      message: "nowMs must be finite and maxSkewMs must be a finite number between 0 and 60000.",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  if (payload.issuedAt === undefined) {
    return {
      verified: false,
      reason: "MISSING_ISSUED_AT",
      message: "Payload must include a strict RFC 3339 UTC issuedAt timestamp.",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  const issuedAtMs = parseStrictRfc3339Utc(payload.issuedAt);
  if (!Number.isFinite(issuedAtMs)) {
    return {
      verified: false,
      reason: "INVALID_ISSUED_AT",
      message: "Payload issuedAt must be a strict RFC 3339 UTC timestamp (YYYY-MM-DDTHH:mm:ssZ).",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (issuedAtMs > nowMs + maxSkewMs) {
    return {
      verified: false,
      reason: "RECEIPT_NOT_YET_VALID",
      message: "Artifact issuedAt timestamp is in the future beyond allowed clock skew.",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  const requireExpiry = options.requireExpiry !== false;
  if (requireExpiry && !payload.expiresAt) {
    return {
      verified: false,
      reason: "MISSING_EXPIRES_AT",
      message: "Payload must include a strict RFC 3339 UTC expiresAt timestamp.",
      kid: jwk.kid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (payload.expiresAt !== undefined) {
    const expMs = parseStrictRfc3339Utc(payload.expiresAt);
    if (!Number.isFinite(expMs)) {
      return {
        verified: false,
        reason: "INVALID_EXPIRES_AT",
        message: "Payload expiresAt must be a strict RFC 3339 UTC timestamp (YYYY-MM-DDTHH:mm:ssZ).",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    if (issuedAtMs !== null && expMs <= issuedAtMs) {
      return {
        verified: false,
        reason: "INVALID_EXPIRES_AT",
        message: "Payload expiresAt must be strictly after issuedAt.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    if (options.maxTtlMs !== undefined) {
      if (typeof options.maxTtlMs !== "number" || !Number.isFinite(options.maxTtlMs) || options.maxTtlMs <= 0) {
        return {
          verified: false,
          reason: "INVALID_VERIFIER_OPTIONS",
          message: "maxTtlMs must be a finite positive number.",
          kid: jwk.kid,
          computedPayloadSha256,
          authorityBoundary: PHASE_A_BOUNDARY
        };
      }
      if (issuedAtMs === null || expMs - issuedAtMs > options.maxTtlMs) {
        return {
          verified: false,
          reason: "RECEIPT_TTL_EXCEEDED",
          message: "Artifact lifetime exceeds verifier maxTtlMs.",
          kid: jwk.kid,
          computedPayloadSha256,
          authorityBoundary: PHASE_A_BOUNDARY
        };
      }
    }
    if (options.ignoreExpiry !== true && expMs + maxSkewMs < nowMs) {
      return {
        verified: false,
        reason: expectedKind === "QUOTE" ? "QUOTE_EXPIRED" : "RECEIPT_EXPIRED",
        message: `Artifact expired at ${payload.expiresAt}. Request a fresh quote and receipt.`,
        kid: jwk.kid,
        expiresAt: payload.expiresAt,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  if (options.expectedPolicyId !== undefined) {
    if (typeof options.expectedPolicyId !== "string" || !options.expectedPolicyId.trim()) {
      return {
        verified: false,
        reason: "INVALID_VERIFIER_OPTIONS",
        message: "expectedPolicyId must be a non-empty string when provided.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    if (payload.policyId !== options.expectedPolicyId.trim()) {
      return {
        verified: false,
        reason: "POLICY_MISMATCH",
        message: "Artifact policyId does not match required policyId.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  if (options.expectedAssetId !== undefined) {
    if (typeof options.expectedAssetId !== "string" || !options.expectedAssetId.trim()) {
      return {
        verified: false,
        reason: "INVALID_VERIFIER_OPTIONS",
        message: "expectedAssetId must be a non-empty string when provided.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    if (payload.assetId !== options.expectedAssetId.trim()) {
      return {
        verified: false,
        reason: "ASSET_MISMATCH",
        message: "Artifact assetId does not match required assetId.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  if (options.expectedAudience !== undefined) {
    if (typeof options.expectedAudience !== "string" || !options.expectedAudience.trim()) {
      return {
        verified: false,
        reason: "INVALID_VERIFIER_OPTIONS",
        message: "expectedAudience must be a non-empty hostname string when provided.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    const expectedAud = options.expectedAudience.trim().toLowerCase();
    const actualAud = String(payload.audience || "").toLowerCase();
    if (actualAud !== expectedAud) {
      return {
        verified: false,
        reason: "AUDIENCE_MISMATCH",
        message: "Artifact audience does not match expected publisher host.",
        kid: jwk.kid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  return {
    verified: true,
    reason: "VALID_ED25519_SIGNATURE",
    message: "Cryptographic domain-separated Ed25519 signature, TTL, and publisher/policy binding verified.",
    artifactType: payload.artifactType,
    kid: jwk.kid,
    keyPurpose: isSampleKey ? "sample-only" : "live-sandbox",
    alg: "EdDSA",
    issuer: payload.issuer || "https://airightx.com",
    audience: payload.audience || null,
    tenantId: payload.tenantId || null,
    receiptId: payload.receiptId || null,
    quoteId: payload.quoteId || null,
    idempotencyKey: payload.idempotencyKey || null,
    policyId: payload.policyId || null,
    assetId: payload.assetId || null,
    assetCode: payload.assetCode || null,
    callCount: payload.callCount ?? null,
    policySnapshotHash: payload.policySnapshotHash || null,
    issuedAt: payload.issuedAt || null,
    expiresAt: payload.expiresAt || null,
    computedPayloadSha256,
    authorityBoundary: PHASE_A_BOUNDARY
  };
}

/**
 * Cryptographically verify a domain-separated Ed25519 Usage Receipt (AIRIGHTX_USAGE_RECEIPT_V1).
 * Rejects quotes, sample-only keys (unless options.allowSampleKey === true), revoked kids, and tampered payloads.
 */
export async function verifyAirightxReceiptSignature(receiptOrHeader, jwksOrJwk, options = {}) {
  if (!jwksOrJwk) {
    return {
      verified: false,
      reason: "JWKS_REQUIRED",
      message: "Explicit jwks or public JWK is required for fail-closed verification.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  return verifySignedEnvelopeCore(receiptOrHeader, jwksOrJwk, options, RECEIPT_SIGNING_DOMAIN, "USAGE_RECEIPT");
}

/**
 * Cryptographically verify a domain-separated Ed25519 Quote (AIRIGHTX_QUOTE_V1).
 * Rejects usage receipts and sample-only keys.
 */
export async function verifyAirightxQuoteSignature(quoteEnvelope, jwksOrJwk, options = {}) {
  if (!jwksOrJwk) {
    return {
      verified: false,
      reason: "JWKS_REQUIRED",
      message: "Explicit jwks or public JWK is required for quote verification.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  return verifySignedEnvelopeCore(quoteEnvelope, jwksOrJwk, { ...options, allowSampleKey: false }, QUOTE_SIGNING_DOMAIN, "QUOTE");
}

export const AI_AGENT_SIGNATURES = Object.freeze([
  { id: "GPTBot", category: "training_crawler", pattern: /GPTBot/iu },
  { id: "OAI-SearchBot", category: "search_agent", pattern: /OAI-SearchBot|ChatGPT-User/iu },
  { id: "ClaudeBot", category: "ai_agent", pattern: /ClaudeBot|Claude-Web|Claude-User|Anthropic/iu },
  { id: "PerplexityBot", category: "search_agent", pattern: /PerplexityBot|Perplexity-User/iu },
  { id: "Google-Extended", category: "training_crawler", pattern: /Google-Extended|Gemini-Deep-Research/iu },
  { id: "Applebot-Extended", category: "training_crawler", pattern: /Applebot-Extended/iu },
  { id: "Bytespider", category: "training_crawler", pattern: /Bytespider/iu },
  { id: "CCBot", category: "training_crawler", pattern: /CCBot/iu },
  { id: "Meta-ExternalAgent", category: "ai_agent", pattern: /Meta-ExternalAgent|FacebookBot/iu },
  { id: "Amazonbot", category: "ai_agent", pattern: /Amazonbot/iu },
  { id: "MCP-Client", category: "autonomous_agent", pattern: /modelcontextprotocol|airightx|mcp-client|langchain|crewai|autogen|openai-agents/iu }
]);

const DEFAULT_RATE_PER_1K_USD = Object.freeze({
  specialist_research: 25.0,
  regulatory_compliance: 20.0,
  api_skill_tool: 15.0,
  technical_docs: 5.0
});

export function classifyAiAgent(userAgent, customHeaders = {}) {
  const ua = String(userAgent || "");
  for (const sig of AI_AGENT_SIGNATURES) {
    if (sig.pattern.test(ua)) {
      return { isAiAgent: true, agentClass: sig.id, category: sig.category };
    }
  }
  const declaredAgent =
    customHeaders["x-agent-id"] ||
    customHeaders["X-Agent-Id"] ||
    customHeaders["x-ai-agent"] ||
    customHeaders["X-AI-Agent"];
  if (declaredAgent) {
    return { isAiAgent: true, agentClass: "Declared-Agent", category: "autonomous_agent" };
  }
  return { isAiAgent: false, agentClass: "Human-Or-Standard", category: "non_ai" };
}

export function estimateMissedAgentRevenue({
  monthlyBotRequests = 50_000,
  contentTier = "specialist_research",
  customRatePer1kUsd = null,
  captureRatePct = 35
} = {}) {
  const rawReqs =
    monthlyBotRequests === null || monthlyBotRequests === undefined || monthlyBotRequests === ""
      ? 50_000
      : Number(monthlyBotRequests);
  const reqs = Number.isFinite(rawReqs) ? Math.max(0, Math.min(100_000_000, Math.round(rawReqs))) : 0;
  const resolvedTier = Object.prototype.hasOwnProperty.call(DEFAULT_RATE_PER_1K_USD, contentTier)
    ? contentTier
    : "specialist_research";
  const parsedCustomRate = customRatePer1kUsd === null || customRatePer1kUsd === undefined || customRatePer1kUsd === ""
    ? NaN
    : Number(customRatePer1kUsd);
  const rate = Number.isFinite(parsedCustomRate) && parsedCustomRate >= 0
    ? Math.min(10_000, parsedCustomRate)
    : DEFAULT_RATE_PER_1K_USD[resolvedTier];

  const rawCapture = captureRatePct === null || captureRatePct === undefined || captureRatePct === ""
    ? 35
    : Number(captureRatePct);
  const safeCapturePct = Number.isFinite(rawCapture) ? Math.max(0, Math.min(100, Math.round(rawCapture))) : 35;

  // Exact BigInt micro-dollar arithmetic (avoids sub-cent truncation on rates < $0.005/1k and float halfway bias)
  const rateMicros = BigInt(Math.round(rate * 1_000_000));
  const reqsBig = BigInt(reqs);
  const captureBig = BigInt(safeCapturePct);
  const grossMonthlyCents = Number((reqsBig * rateMicros + 5_000_000n) / 10_000_000n);
  const addressableMonthlyCents = Number((reqsBig * rateMicros * captureBig + 500_000_000n) / 1_000_000_000n);
  const addressableAnnualCents = addressableMonthlyCents * 12;

  return {
    monthlyBotRequests: reqs,
    contentTier: resolvedTier,
    ratePer1kRequestsUsd: rate,
    assumedLicensedCapturePct: safeCapturePct,
    phaseAActualPayoutUsd: 0,
    currentHttp403RevenueUsd: 0,
    grossMonthlyValueUsd: Number((grossMonthlyCents / 100).toFixed(2)),
    estimatedAddressableMonthlyUsd: Number((addressableMonthlyCents / 100).toFixed(2)),
    estimatedAddressableAnnualUsd: Number((addressableAnnualCents / 100).toFixed(2)),
    disclaimer:
      "Hypothetical scenario calculator only. Phase A operates at 0% platform fee with payoutEligible=false (actual commercial payout today is $0.00).",
    authorityBoundary: PHASE_A_BOUNDARY
  };
}

function sanitizeHeaderParam(value, maxLen = 256) {
  return String(value ?? "")
    .replace(/[\r\n\0"<>\\]/gu, "")
    .trim()
    .slice(0, maxLen);
}

/**
 * Canonicalize and validate an incoming request pathname before prefix checks.
 * Fails closed on non-root paths, null bytes, backslashes, encoded slashes (%2f/%5c),
 * malformed/multi-layered percent-encoding, and dot-segment traversal (., ..).
 */
export function normalizeGatePathname(rawPathname = "/") {
  const withoutQuery = String(rawPathname ?? "/").split(/[?#]/u)[0];
  if (!withoutQuery || !withoutQuery.startsWith("/") || /[\0\\\r\n]/u.test(withoutQuery) || ENCODED_SLASH_RE.test(withoutQuery)) {
    return { ok: false, reason: "INVALID_PATH", pathname: "/" };
  }
  let decoded = withoutQuery;
  let decodePasses = 0;
  for (let pass = 0; pass < 2; pass++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
      decodePasses += 1;
    } catch {
      return { ok: false, reason: "INVALID_PATH_ENCODING", pathname: "/" };
    }
    if (/[\0\\\r\n]/u.test(decoded) || ENCODED_SLASH_RE.test(decoded)) {
      return { ok: false, reason: "INVALID_PATH", pathname: "/" };
    }
  }
  if (decodePasses === 2 && PERCENT_SEQ_RE.test(decoded)) {
    return { ok: false, reason: "INVALID_PATH_ENCODING", pathname: "/" };
  }
  const collapsed = decoded.replace(/\/{2,}/gu, "/");
  const segments = collapsed.split("/");
  const resolved = [];
  for (const seg of segments) {
    if (seg === "") continue;
    if (seg === "." || seg === "..") {
      return { ok: false, reason: "INVALID_PATH_TRAVERSAL", pathname: "/", hadDotTraversal: true };
    }
    resolved.push(seg);
  }
  const canonical = `/${resolved.join("/")}${collapsed.endsWith("/") && resolved.length > 0 ? "/" : ""}`;
  return { ok: true, pathname: canonical, hadDotTraversal: false };
}

function matchesPrefixCaseInsensitive(canonicalPath, prefix) {
  const normPath = canonicalPath.toLowerCase();
  const normPrefix = String(prefix || "/").replace(/\/{2,}/gu, "/").toLowerCase();
  if (normPrefix === "/") return true;
  if (normPrefix.endsWith("/")) {
    const bare = normPrefix.slice(0, -1);
    return normPath === bare || normPath.startsWith(normPrefix);
  }
  return normPath === normPrefix || normPath.startsWith(`${normPrefix}/`);
}

function stripTrailingSlashes(str) {
  let end = str.length;
  while (end > 0 && str.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === str.length ? str : str.slice(0, end);
}

export function buildHttp402Spec(options = {}, rejection = null) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const exchangeUrl = sanitizeHeaderParam(stripTrailingSlashes(String(options.exchangeUrl || "https://airightx.com").slice(0, 256)));
  const remoteMcpUrl = sanitizeHeaderParam(options.remoteMcpUrl || "https://airightx.com/mcp");
  const jwksUrl = sanitizeHeaderParam(options.jwksUrl || DEFAULT_JWKS_URL);
  const quoteEndpoint = sanitizeHeaderParam(options.quoteEndpoint || "https://airightx.com/api/demo/quotes");
  const receiptEndpoint = sanitizeHeaderParam(options.receiptEndpoint || "https://airightx.com/api/demo/receipts");
  const assetId = sanitizeHeaderParam(options.assetId || "11111111-1111-4111-8111-111111111111", 64);
  const policyId = sanitizeHeaderParam(options.policyId || "22222222-2222-4222-8222-222222222222", 64);
  const assetCode = sanitizeHeaderParam(options.assetCode || "SEMI-HBM4-SUPPLY", 64);
  const audience = sanitizeHeaderParam(options.expectedAudience || "airightx.com", 128);
  const currency = sanitizeHeaderParam(String(options.currency || "USD").toUpperCase(), 8);
  const pricePer1kMinor = Number.isInteger(options.pricePer1kMinor) ? options.pricePer1kMinor : 2500;
  const linkHeader = `<${quoteEndpoint}>; rel="airightx-license"`;
  const wwwAuth = `Airightx realm="${audience}", policy="${policyId}", asset="${assetId}", mcp="${remoteMcpUrl}", jwks="${jwksUrl}"`;

  const headers = {
    "content-type": "application/json; charset=utf-8",
    link: linkHeader,
    "www-authenticate": wwwAuth,
    "x-iae-exchange": exchangeUrl,
    "x-iae-asset-id": assetId,
    "x-iae-policy-id": policyId,
    "x-iae-mcp": remoteMcpUrl,
    "x-iae-jwks": jwksUrl,
    "x-iae-quote-endpoint": quoteEndpoint,
    "x-iae-receipt-endpoint": receiptEndpoint,
    "x-airightx-mode": mode,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  };
  if (rejection?.reason) {
    headers["x-iae-receipt-error"] = sanitizeHeaderParam(rejection.reason, 64);
  }

  return {
    mode,
    status: 402,
    headers,
    body: {
      error: "LICENSE_REQUIRED",
      message: rejection?.reason
        ? `Supplied X-IAE-License-Receipt failed cryptographic verification (${rejection.reason}): ${rejection.message}`
        : "Automated AI agent access requires a verified Ed25519 usage receipt from AI Right Exchange (airightx.com).",
      ...(rejection?.reason ? { receiptVerificationError: { reason: rejection.reason, message: rejection.message } } : {}),
      exchange: exchangeUrl,
      agentCard: "https://airightx.com/.well-known/agent-card.json",
      remoteMcp: remoteMcpUrl,
      jwksEndpoint: jwksUrl,
      quoteEndpoint,
      receiptEndpoint,
      assetCode,
      assetId,
      policyId,
      audience,
      provisionalTerms: {
        currency,
        pricePer1kRequestsMinor: pricePer1kMinor
      },
      nextMachineSteps: [
        `1. POST ${quoteEndpoint} with { "assetCode": "${assetCode}", "callCount": 10, "territory": "US" } -> returns { kid, quote, quoteSignature }`,
        `2. POST ${receiptEndpoint} with header Idempotency-Key (8..128 chars) + body { "kid": kid, "quote": quote, "quoteSignature": quoteSignature, "expectedPolicySnapshotHash": quote.policySnapshotHash } -> returns { receipt, receiptHeader }`,
        "3. Retry this URL with header X-IAE-License-Receipt: <receiptHeader> to unlock HTTP 200"
      ],
      authorityBoundary: PHASE_A_BOUNDARY
    }
  };
}

function getHeaderCaseInsensitive(headers, targetLower) {
  if (!headers || typeof headers !== "object") return "";
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === targetLower && v !== undefined && v !== null) {
      return Array.isArray(v) ? String(v[0] || "") : String(v);
    }
  }
  return "";
}

function prepareGateContext({ userAgent = "", pathname = "/", method = "GET", headers = {} }, options = {}) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const challengePolicy = options.challengePolicy === "all" ? "all" : "ai-only";
  const protectPrefixes = Array.isArray(options.protectPrefixes) && options.protectPrefixes.length > 0
    ? options.protectPrefixes
    : ["/"];
  const excludedPrefixes = Array.isArray(options.excludedPrefixes)
    ? options.excludedPrefixes
    : DEFAULT_EXCLUDED_PREFIXES;

  const norm = normalizeGatePathname(pathname);
  const classification = classifyAiAgent(userAgent, headers);
  const receiptHeader = getHeaderCaseInsensitive(headers, "x-iae-license-receipt").trim();

  if (!norm.ok) {
    const rejection = { reason: norm.reason, message: "Malformed or unsafe request path rejected fail-closed." };
    const spec = buildHttp402Spec(options, rejection);
    return {
      shortCircuit: {
        action: mode === "enforce" ? "enforce_402" : "monitor",
        telemetry: {
          event: "airightx_gate_402",
          ts: new Date().toISOString(),
          mode,
          route: "/",
          method,
          isAiAgent: classification.isAiAgent,
          agentClass: classification.agentClass,
          category: classification.category,
          hasLicenseReceipt: false,
          action: mode === "enforce" ? "enforce_402" : "monitor_observed",
          receiptRejectionReason: norm.reason
        },
        spec,
        receiptVerification: { verified: false, ...rejection }
      }
    };
  }

  const isExcluded = excludedPrefixes.some((p) => matchesPrefixCaseInsensitive(norm.pathname, p));
  const isProtected = !isExcluded && protectPrefixes.some((p) => matchesPrefixCaseInsensitive(norm.pathname, p));
  const telemetry = {
    event: "airightx_gate_402",
    ts: new Date().toISOString(),
    mode,
    route: norm.pathname,
    method,
    isAiAgent: classification.isAiAgent,
    agentClass: classification.agentClass,
    category: classification.category,
    hasLicenseReceipt: false,
    action: "pass"
  };

  // Always evaluate if X-IAE-License-Receipt is present on a protected route (even if UA is non-AI)
  const shouldEvaluate =
    isProtected &&
    (challengePolicy === "all" || classification.isAiAgent || Boolean(receiptHeader));

  return {
    shortCircuit: null,
    mode,
    challengePolicy,
    norm,
    classification,
    receiptHeader,
    telemetry,
    shouldEvaluate
  };
}

function finalizeGateDecision(ctx, receiptVerification, options) {
  if (receiptVerification?.verified) {
    ctx.telemetry.hasLicenseReceipt = true;
    ctx.telemetry.action = "pass_verified_receipt";
    if (receiptVerification.kid) ctx.telemetry.verifiedKid = receiptVerification.kid;
    return { action: "pass", telemetry: ctx.telemetry, spec: null, receiptVerification };
  }

  const rejection = receiptVerification && !receiptVerification.verified ? receiptVerification : null;
  const spec = buildHttp402Spec(options, rejection);
  if (ctx.mode === "monitor") {
    ctx.telemetry.action = "monitor_observed";
    return {
      action: "monitor",
      telemetry: ctx.telemetry,
      spec,
      receiptVerification,
      // RFC 9110: do NOT emit WWW-Authenticate on 200 OK monitor responses (use Link + X-Airightx-Mode only)
      discoveryHeaders: {
        link: spec.headers.link,
        "x-airightx-mode": "monitor",
        "x-iae-mcp": spec.headers["x-iae-mcp"]
      }
    };
  }

  ctx.telemetry.action = "enforce_402";
  if (rejection?.reason) ctx.telemetry.receiptRejectionReason = rejection.reason;
  return { action: "enforce_402", telemetry: ctx.telemetry, spec, receiptVerification };
}

function preValidateReceiptEnvelopeSync(receiptHeader) {
  const envelope = decodeReceiptHeader(receiptHeader);
  if (envelope?.__decodeError === "RECEIPT_TOO_LARGE") {
    return {
      verified: false,
      reason: "RECEIPT_TOO_LARGE",
      message: `Signed artifact exceeds maximum allowed size (${MAX_RECEIPT_BYTES} bytes).`,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (!envelope || typeof envelope !== "object" || !envelope.payload || typeof envelope.signature !== "string") {
    return {
      verified: false,
      reason: "MALFORMED_RECEIPT",
      message: "Artifact must be a valid JSON or base64url-encoded object with payload and base64url Ed25519 signature.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (envelope.alg !== "EdDSA") {
    return {
      verified: false,
      reason: "INVALID_ALGORITHM",
      message: "Envelope alg must strictly equal 'EdDSA'.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (typeof envelope.kid !== "string" || !envelope.kid.trim()) {
    return {
      verified: false,
      reason: "MISSING_SIGNING_KID",
      message: "Envelope must include an explicit non-empty signing key id (kid).",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  return null;
}

/**
 * Synchronous gate evaluator (strict fail-closed: rejects async/thenable verifiers and object-truthiness bypasses).
 * For default WebCrypto Ed25519 verification, use evaluateGateRequestAsync (used by all adapters).
 */
export function evaluateGateRequest(req, options = {}) {
  const ctx = prepareGateContext(req, options);
  if (ctx.shortCircuit) return ctx.shortCircuit;
  if (!ctx.shouldEvaluate) {
    return { action: "pass", telemetry: ctx.telemetry, spec: null, receiptVerification: null };
  }

  let receiptVerification = null;
  if (ctx.receiptHeader) {
    if (typeof options.verifyReceipt === "function") {
      try {
        const res = options.verifyReceipt(ctx.receiptHeader);
        if (res && typeof res.then === "function") {
          throw new TypeError("ASYNC_VERIFIER_NOT_SUPPORTED_IN_SYNC_GATE: Use evaluateGateRequestAsync() for async verifyReceipt.");
        }
        const ok = typeof res === "object" && res !== null ? res.verified === true : res === true;
        receiptVerification = typeof res === "object" && res !== null
          ? { ...res, verified: ok, reason: res.reason || (ok ? "CUSTOM_VERIFIED" : "CUSTOM_REJECTED") }
          : { verified: ok, reason: ok ? "CUSTOM_VERIFIED" : "CUSTOM_REJECTED", message: "Custom synchronous verifier decision." };
      } catch (err) {
        if (err instanceof TypeError && String(err.message).startsWith("ASYNC_VERIFIER_NOT_SUPPORTED_IN_SYNC_GATE")) {
          throw err;
        }
        receiptVerification = { verified: false, reason: "VERIFIER_EXCEPTION", message: "Receipt verifier threw an exception (fail-closed)." };
      }
    } else {
      receiptVerification = {
        verified: false,
        reason: "SYNC_VERIFIER_UNCONFIGURED",
        message: "Use evaluateGateRequestAsync or pass a synchronous options.verifyReceipt for cryptographic verification."
      };
    }
  }

  return finalizeGateDecision(ctx, receiptVerification, options);
}

/**
 * Default Fail-Closed Async Gate Evaluator:
 * Verifies X-IAE-License-Receipt cryptographically via WebCrypto Ed25519 against options.jwks
 * or cached options.jwksUrl (default: https://airightx.com/.well-known/jwks.json).
 * Enforces explicit expectedAudience/policyId/assetId in enforce mode and pre-validates receipt
 * syntax locally before making any outbound JWKS fetch.
 */
export async function evaluateGateRequestAsync(req, options = {}) {
  const ctx = prepareGateContext(req, options);
  if (ctx.shortCircuit) return ctx.shortCircuit;
  if (!ctx.shouldEvaluate) {
    return { action: "pass", telemetry: ctx.telemetry, spec: null, receiptVerification: null };
  }

  let receiptVerification = null;
  if (ctx.receiptHeader) {
    if (typeof options.verifyReceipt === "function") {
      try {
        const customRes = await options.verifyReceipt(ctx.receiptHeader);
        const ok = typeof customRes === "object" && customRes !== null ? customRes.verified === true : customRes === true;
        receiptVerification = typeof customRes === "object" && customRes !== null
          ? { ...customRes, verified: ok }
          : { verified: ok, reason: ok ? "CUSTOM_VERIFIED" : "CUSTOM_REJECTED", message: "Custom verifier decision." };
      } catch {
        receiptVerification = {
          verified: false,
          reason: "VERIFIER_EXCEPTION",
          message: "Custom verifier threw an exception (fail-closed)."
        };
      }
    } else {
      // Fail-closed enforce-mode binding check: prevent $0 free-asset receipt replay when publisher omits binding config
      const missingEnforceBinding =
        ctx.mode === "enforce" &&
        (
          typeof options.expectedAudience !== "string" || !options.expectedAudience.trim() ||
          typeof options.policyId !== "string" || !options.policyId.trim() ||
          typeof options.assetId !== "string" || !options.assetId.trim()
        );
      if (missingEnforceBinding) {
        receiptVerification = {
          verified: false,
          reason: "ENFORCE_CONFIG_INCOMPLETE",
          message: "Enforce mode requires explicit non-empty expectedAudience, policyId, and assetId (fail-closed)."
        };
      } else {
        // Fail fast locally before touching remote JWKS (prevents unauthenticated garbage headers from triggering outbound fetches)
        receiptVerification = preValidateReceiptEnvelopeSync(ctx.receiptHeader);
      }

      if (!receiptVerification) {
        const verifyOpts = {
          expectedPolicyId: options.policyId,
          expectedAssetId: options.assetId,
          expectedAudience: options.expectedAudience,
          requireExpiry: options.requireExpiry !== false,
          nowMs: options.nowMs,
          maxSkewMs: options.maxSkewMs,
          maxTtlMs: options.maxTtlMs,
          revokedKids: options.revokedKids,
          allowSampleKey: options.allowSampleKey === true
        };

        const fetchOpts = {
          timeoutMs: options.jwksTimeoutMs,
          allowInsecureLocalhost: options.allowInsecureLocalhost === true
        };
        const targetJwksUrl = options.jwks ? null : (options.jwksUrl || DEFAULT_JWKS_URL);

        let jwks = options.jwks || null;
        if (!jwks && targetJwksUrl) {
          try {
            jwks = await fetchCachedJwks(targetJwksUrl, options.jwksCacheTtlMs ?? 300_000, fetchOpts);
          } catch (err) {
            receiptVerification = {
              verified: false,
              reason: "JWKS_UNAVAILABLE",
              message: String(err?.message || err)
            };
          }
        }
        if (!receiptVerification) {
          receiptVerification = await verifyAirightxReceiptSignature(ctx.receiptHeader, jwks, verifyOpts);
          // Key-rotation resilience: 1 bounded force-refresh on UNKNOWN_SIGNING_KEY
          if (!receiptVerification.verified && receiptVerification.reason === "UNKNOWN_SIGNING_KEY" && targetJwksUrl) {
            try {
              const refreshedJwks = await fetchCachedJwks(targetJwksUrl, options.jwksCacheTtlMs ?? 300_000, {
                ...fetchOpts,
                forceRefresh: true
              });
              receiptVerification = await verifyAirightxReceiptSignature(ctx.receiptHeader, refreshedJwks, verifyOpts);
            } catch {
              // Keep original UNKNOWN_SIGNING_KEY failure fail-closed
            }
          }
        }
      }
    }
  }

  return finalizeGateDecision(ctx, receiptVerification, options);
}

function shouldEmitAdapterTelemetry(decision, options) {
  if (options.telemetryScope === "all") return true;
  return decision.telemetry.isAiAgent || decision.action === "enforce_402" || decision.action === "monitor";
}

function emitTelemetry(telemetry, options) {
  if (typeof options.onTelemetry === "function") {
    try {
      options.onTelemetry(telemetry);
    } catch {
      // Telemetry callbacks must never interrupt live traffic
    }
  } else if (options.logJson !== false) {
    console.log(JSON.stringify(telemetry));
  }
}

function extractExpressPathname(rawUrl) {
  const s = String(rawUrl || "/");
  // RFC 9112 §3.2.2 absolute-form request-target (e.g. GET http://host/api/secret HTTP/1.1)
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(s)) {
    try {
      return new URL(s).pathname;
    } catch {
      return "\0invalid";
    }
  }
  return s.split(/[?#]/u)[0];
}

/**
 * 1. Cloudflare Workers Adapter (Fail-Closed Default Ed25519 Verification)
 */
export function createCloudflareWorkerGate(options = {}) {
  return async function handleAirightxGate(request, upstreamFetch) {
    const url = new URL(request.url);
    const headersObj = {
      "x-iae-license-receipt": request.headers.get("x-iae-license-receipt") || "",
      "x-agent-id": request.headers.get("x-agent-id") || "",
      "x-ai-agent": request.headers.get("x-ai-agent") || ""
    };
    const decision = await evaluateGateRequestAsync(
      {
        userAgent: request.headers.get("user-agent") || "",
        pathname: url.pathname,
        method: request.method,
        headers: headersObj
      },
      options
    );
    if (shouldEmitAdapterTelemetry(decision, options)) {
      emitTelemetry(decision.telemetry, options);
    }
    if (decision.action === "enforce_402") {
      return new Response(JSON.stringify(decision.spec.body, null, 2), {
        status: 402,
        headers: decision.spec.headers
      });
    }
    const res = await upstreamFetch(request, decision.receiptVerification);
    if (decision.action === "monitor" && decision.discoveryHeaders) {
      const cloned = new Response(res.body, res);
      for (const [k, v] of Object.entries(decision.discoveryHeaders)) {
        if (!cloned.headers.has(k)) cloned.headers.set(k, v);
      }
      return cloned;
    }
    if (decision.receiptVerification?.verified) {
      const cloned = new Response(res.body, res);
      cloned.headers.set("x-iae-receipt-verified", "true");
      if (decision.receiptVerification.kid) cloned.headers.set("x-iae-verified-kid", decision.receiptVerification.kid);
      return cloned;
    }
    return res;
  };
}

/**
 * 2. Express / Connect Middleware Adapter (Async Fail-Closed Default Ed25519 Verification)
 */
export function createExpressGate(options = {}) {
  return async function airightxExpressMiddleware(req, res, next) {
    try {
      // Prefer originalUrl so mounted sub-routers preserve the mount prefix; parse absolute-form URIs safely!
      const rawUrl = String(req.originalUrl || req.url || req.path || "/");
      const pathname = extractExpressPathname(rawUrl);
      const decision = await evaluateGateRequestAsync(
        {
          userAgent: req.headers?.["user-agent"] || "",
          pathname,
          method: req.method || "GET",
          headers: req.headers || {}
        },
        options
      );
      if (shouldEmitAdapterTelemetry(decision, options)) {
        emitTelemetry(decision.telemetry, options);
      }
      if (decision.action === "enforce_402") {
        res.status(402);
        for (const [k, v] of Object.entries(decision.spec.headers)) {
          res.setHeader(k, v);
        }
        return res.send(JSON.stringify(decision.spec.body, null, 2));
      }
      if (decision.action === "monitor" && decision.discoveryHeaders) {
        for (const [k, v] of Object.entries(decision.discoveryHeaders)) {
          if (typeof res.getHeader !== "function" || !res.getHeader(k)) {
            res.setHeader(k, v);
          }
        }
      }
      if (decision.receiptVerification?.verified) {
        res.setHeader("x-iae-receipt-verified", "true");
        if (decision.receiptVerification.kid) res.setHeader("x-iae-verified-kid", decision.receiptVerification.kid);
        req.airightxReceipt = decision.receiptVerification;
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

/**
 * 3. Next.js Edge Middleware Adapter (Async Fail-Closed Default Ed25519 Verification)
 */
export function createNextMiddlewareGate(options = {}) {
  return async function airightxNextMiddleware(request, nextResponseFactory) {
    const url = new URL(request.url);
    const headersObj = {
      "x-iae-license-receipt": request.headers.get("x-iae-license-receipt") || "",
      "x-agent-id": request.headers.get("x-agent-id") || "",
      "x-ai-agent": request.headers.get("x-ai-agent") || ""
    };
    const decision = await evaluateGateRequestAsync(
      {
        userAgent: request.headers.get("user-agent") || "",
        pathname: url.pathname,
        method: request.method,
        headers: headersObj
      },
      options
    );
    if (shouldEmitAdapterTelemetry(decision, options)) {
      emitTelemetry(decision.telemetry, options);
    }
    if (decision.action === "enforce_402") {
      return new Response(JSON.stringify(decision.spec.body, null, 2), {
        status: 402,
        headers: decision.spec.headers
      });
    }
    const response = await nextResponseFactory(decision.receiptVerification);
    if (decision.action === "monitor" && decision.discoveryHeaders && response?.headers?.set) {
      for (const [k, v] of Object.entries(decision.discoveryHeaders)) {
        if (typeof response.headers.has !== "function" || !response.headers.has(k)) {
          response.headers.set(k, v);
        }
      }
    }
    if (decision.receiptVerification?.verified && response?.headers?.set) {
      response.headers.set("x-iae-receipt-verified", "true");
      if (decision.receiptVerification.kid) response.headers.set("x-iae-verified-kid", decision.receiptVerification.kid);
    }
    return response;
  };
}

/**
 * 4. Generate Safe Agent-Ready Drop-In Snippet for Coding Agents & /publishers
 * Strictly validates all inputs and uses JSON.stringify to prevent JS code injection.
 */
export function generateGateSnippet({
  runtime = "cloudflare",
  mode = "monitor",
  challengePolicy = "ai-only",
  assetId = "11111111-1111-4111-8111-111111111111",
  policyId = "22222222-2222-4222-8222-222222222222",
  expectedAudience = "api.publisher.example",
  protectPrefix = "/api/"
} = {}) {
  const safeRuntime = ["cloudflare", "nextjs", "express", "node"].includes(runtime) ? runtime : "cloudflare";
  const safeMode = mode === "enforce" ? "enforce" : "monitor";
  const safeChallenge = challengePolicy === "all" ? "all" : "ai-only";

  const rawPrefix = String(protectPrefix ?? "/api/").trim();
  if (!PREFIX_RE.test(rawPrefix) || rawPrefix.includes("..")) {
    throw new Error("INVALID_PROTECT_PREFIX: protectPrefix must match /^\\/[A-Za-z0-9._~:\\/-]{0,63}$/ without '..'.");
  }
  const rawAsset = String(assetId ?? "11111111-1111-4111-8111-111111111111").trim();
  if (!UUID_RE.test(rawAsset)) {
    throw new Error("INVALID_ASSET_ID: assetId must be a valid UUID.");
  }
  const rawPolicy = String(policyId ?? "22222222-2222-4222-8222-222222222222").trim();
  if (!UUID_RE.test(rawPolicy)) {
    throw new Error("INVALID_POLICY_ID: policyId must be a valid UUID.");
  }
  const rawAud = String(expectedAudience ?? "api.publisher.example").trim().toLowerCase();
  if (!HOSTNAME_RE.test(rawAud)) {
    throw new Error("INVALID_EXPECTED_AUDIENCE: expectedAudience must be a valid DNS hostname.");
  }

  const litMode = JSON.stringify(safeMode);
  const litChallenge = JSON.stringify(safeChallenge);
  const litPrefix = JSON.stringify(rawPrefix);
  const litAsset = JSON.stringify(rawAsset);
  const litPolicy = JSON.stringify(rawPolicy);
  const litAud = JSON.stringify(rawAud);
  const litJwks = JSON.stringify(DEFAULT_JWKS_URL);

  if (safeRuntime === "express") {
    return `import express from "express";
import { createExpressGate } from "@airightx/gate-402";

const app = express();
app.use(createExpressGate({
  mode: ${litMode}, // "monitor" (telemetry only) <-> "enforce" (fail-closed WebCrypto Ed25519 HTTP 402)
  challengePolicy: ${litChallenge}, // use "all" on API/MCP routes to ignore spoofed browser User-Agents
  protectPrefixes: [${litPrefix}],
  assetId: ${litAsset},
  policyId: ${litPolicy},
  expectedAudience: ${litAud},
  jwksUrl: ${litJwks}
}));`;
  }

  if (safeRuntime === "nextjs") {
    return `import { NextResponse } from "next/server";
import { createNextMiddlewareGate } from "@airightx/gate-402";

const gate = createNextMiddlewareGate({
  mode: ${litMode}, // "monitor" <-> "enforce" (fail-closed Ed25519 + TTL + audience)
  challengePolicy: ${litChallenge},
  protectPrefixes: [${litPrefix}],
  assetId: ${litAsset},
  policyId: ${litPolicy},
  expectedAudience: ${litAud},
  jwksUrl: ${litJwks}
});

export function middleware(request) {
  return gate(request, () => NextResponse.next());
}`;
  }

  if (safeRuntime === "node") {
    return `import { createServer } from "node:http";
import { evaluateGateRequestAsync } from "@airightx/gate-402";

createServer(async (req, res) => {
  const pathname = new URL(req.url || "/", "http://localhost").pathname;
  const decision = await evaluateGateRequestAsync(
    { userAgent: req.headers["user-agent"], pathname, method: req.method, headers: req.headers },
    {
      mode: ${litMode},
      challengePolicy: ${litChallenge},
      protectPrefixes: [${litPrefix}],
      assetId: ${litAsset},
      policyId: ${litPolicy},
      expectedAudience: ${litAud},
      jwksUrl: ${litJwks}
    }
  );
  if (decision.action === "enforce_402") {
    res.writeHead(402, decision.spec.headers);
    return res.end(JSON.stringify(decision.spec.body, null, 2));
  }
  const headers = { "content-type": "application/json", ...(decision.discoveryHeaders || {}) };
  res.writeHead(200, headers);
  res.end(JSON.stringify({ ok: true, mode: ${litMode}, receiptVerified: Boolean(decision.receiptVerification?.verified) }));
}).listen(3000);`;
  }

  return `import { createCloudflareWorkerGate } from "@airightx/gate-402";

const gate = createCloudflareWorkerGate({
  mode: ${litMode}, // "monitor" (telemetry only) <-> "enforce" (fail-closed Ed25519 HTTP 402)
  challengePolicy: ${litChallenge}, // use "all" on API/MCP routes to ignore spoofed browser User-Agents
  protectPrefixes: [${litPrefix}],
  assetId: ${litAsset},
  policyId: ${litPolicy},
  expectedAudience: ${litAud},
  jwksUrl: ${litJwks}
});

export default {
  fetch(request) {
    return gate(request, (req) => fetch(req));
  }
};`;
}

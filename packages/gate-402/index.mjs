/**
 * @airightx/gate-402 v0.2.0 — Zero-Dependency Fail-Closed HTTP 402 License Gate & Ed25519 Receipt Verifier
 *
 * Security invariants enforced by default (zero 24-char bypass):
 *   1. "monitor" mode: Never blocks humans, SEO, or AI bots; logs zero-PII telemetry + passive Link header.
 *   2. "enforce" mode: Passes human browsers & standard search engines untouched; requires a cryptographically
 *      verified Ed25519 Usage Receipt (X-IAE-License-Receipt) for protected AI agent routes.
 *   3. Fail-closed Ed25519 verification: validates canonical SHA-256, WebCrypto Ed25519 signature against JWKS,
 *      expiresAt TTL (anti-infinite-replay), and expectedPolicyId / expectedAssetId / expectedAudience
 *      (anti-cross-publisher replay).
 *   4. Dual HTTP 402 discovery headers: RFC 8288 Link: rel="airightx-license" + WWW-Authenticate: Airightx.
 *
 * Phase A Authority Boundary: platformFeePercent=0, legalAuthority=false, financialAuthority=false, payoutEligible=false.
 */

export const PHASE_A_BOUNDARY = Object.freeze({
  environment: "phase-a-public-sandbox",
  platformFeePercent: 0,
  legalAuthority: false,
  financialAuthority: false,
  payoutEligible: false
});

export const AIRIGHTX_PHASE_A_PUBLIC_JWKS = Object.freeze({
  keys: [
    Object.freeze({
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      kid: "airightx-phase-a-sandbox-ed25519-v1",
      x: "lZu4EvDrmHGDW69cxiKQ8_KYBtxAm8W2ObpliTB6w14"
    })
  ]
});

export const AIRIGHTX_PHASE_A_GOLDEN_RECEIPT = Object.freeze({
  kid: "airightx-phase-a-sandbox-ed25519-v1",
  alg: "EdDSA",
  payload: Object.freeze({
    assetCode: "SEMI-HBM4-SUPPLY",
    assetId: "11111111-1111-4111-8111-111111111111",
    audience: "airightx.com",
    buyerAgentId: "agent-alpha-research-01",
    callCount: 10,
    currency: "USD",
    environment: "phase-a-public-sandbox",
    expiresAt: "2027-12-31T23:59:59.000Z",
    financialAuthority: false,
    idempotencyKey: "idem-qt-hbm4-0001-agent-alpha",
    intendedUseType: "INFERENCE",
    issuedAt: "2026-12-23T00:55:00.000Z",
    issuer: "https://airightx.com",
    legalAuthority: false,
    lineageHops: 2,
    payoutEligible: false,
    platformFeeMinorUnits: 0,
    policyId: "22222222-2222-4222-8222-222222222222",
    policySnapshotHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    quoteId: "qt-phase-a-20261223-hbm4-0001",
    receiptId: "rcpt-phase-a-20261223-hbm4-0001",
    receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
    roundingDriftMinorUnits: 0,
    territory: "US",
    totalMinorUnits: 750
  }),
  payloadSha256: "9d2a7077dfa0d684c8029394a27c49518888d2c0dcc0bc0251cb5ac2e24b832a",
  signature: "wgPJ5Ak5c_KHjD1Ot5m0gsJhZTcOA1N0GO-2mLregbUQOUJ70VhznI1vz0f2JbetLd53bbxAwBEkOsC-Bb0LBQ"
});

const jwksCache = new Map();

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlToUint8Array(b64u) {
  const clean = String(b64u || "").replace(/-/gu, "+").replace(/_/gu, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Encode a signed receipt object into a compact single-line base64url string for X-IAE-License-Receipt.
 */
export function encodeReceiptHeader(receipt) {
  const bytes = new TextEncoder().encode(JSON.stringify(receipt));
  return bytesToBase64Url(bytes);
}

/**
 * Decode an X-IAE-License-Receipt header (accepts base64url JSON or raw JSON, max 16 KiB).
 */
export function decodeReceiptHeader(headerValue) {
  if (headerValue && typeof headerValue === "object") return headerValue;
  const raw = String(headerValue || "").trim();
  if (!raw || raw.length > 16384) return null;
  if (raw.startsWith("{")) {
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }
  try {
    const bytes = base64UrlToUint8Array(raw);
    const jsonText = new TextDecoder().decode(bytes);
    return JSON.parse(jsonText);
  } catch {
    return null;
  }
}

export function canonicalizeReceiptPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("INVALID_PAYLOAD: receipt.payload must be a plain JSON object.");
  }
  const sorted = {};
  for (const key of Object.keys(payload).sort()) {
    sorted[key] = payload[key];
  }
  return JSON.stringify(sorted);
}

async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Fetch and cache an RFC 8037 Ed25519 JWKS from a remote URL (default 5-minute TTL).
 */
export async function fetchCachedJwks(jwksUrl = "https://airightx.com/.well-known/jwks.json", ttlMs = 300_000) {
  const now = Date.now();
  const cached = jwksCache.get(jwksUrl);
  if (cached && now - cached.fetchedAt < ttlMs) {
    return cached.jwks;
  }
  const res = await fetch(jwksUrl, { headers: { accept: "application/jwk-set+json, application/json" } });
  if (!res.ok) {
    throw new Error(`JWKS_FETCH_FAILED: HTTP ${res.status}`);
  }
  const jwks = await res.json();
  if (!jwks || !Array.isArray(jwks.keys)) {
    throw new Error("JWKS_INVALID_FORMAT");
  }
  jwksCache.set(jwksUrl, { fetchedAt: now, jwks });
  return jwks;
}

/**
 * Cryptographically verify an AI Right Exchange Ed25519 Usage Receipt using WebCrypto (zero dependencies).
 * Enforces canonical SHA-256, Ed25519 signature, expiresAt TTL, and expectedPolicyId/AssetId/Audience binding.
 */
export async function verifyAirightxReceiptSignature(
  receiptOrHeader,
  jwksOrJwk = AIRIGHTX_PHASE_A_PUBLIC_JWKS,
  options = {}
) {
  const receipt = decodeReceiptHeader(receiptOrHeader);
  if (!receipt || typeof receipt !== "object" || !receipt.payload || typeof receipt.signature !== "string") {
    return {
      verified: false,
      reason: "MALFORMED_RECEIPT",
      message: "Receipt must be a valid JSON or base64url-encoded object with payload and base64url Ed25519 signature.",
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  let canonicalJson;
  try {
    canonicalJson = canonicalizeReceiptPayload(receipt.payload);
  } catch (err) {
    return { verified: false, reason: "INVALID_PAYLOAD", message: String(err?.message || err), authorityBoundary: PHASE_A_BOUNDARY };
  }

  const payloadBytes = new TextEncoder().encode(canonicalJson);
  const computedPayloadSha256 = await sha256HexBytes(payloadBytes);

  if (receipt.payloadSha256 && receipt.payloadSha256 !== computedPayloadSha256) {
    return {
      verified: false,
      reason: "PAYLOAD_SHA256_MISMATCH",
      message: "Canonical payload digest does not match receipt.payloadSha256 (payload mutated).",
      expectedPayloadSha256: receipt.payloadSha256,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  const targetKid = String(receipt.kid || "airightx-phase-a-sandbox-ed25519-v1");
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

  const keys = Array.isArray(jwksOrJwk?.keys) ? jwksOrJwk.keys : [jwksOrJwk];
  const jwk = keys.find((k) => k && k.kty === "OKP" && k.crv === "Ed25519" && k.kid === targetKid)
    || (!receipt.kid ? keys.find((k) => k && k.kty === "OKP" && k.crv === "Ed25519") : null);

  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) {
    return {
      verified: false,
      reason: "UNKNOWN_SIGNING_KEY",
      message: `No matching Ed25519 public JWK found for kid='${targetKid}'.`,
      kid: targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToUint8Array(receipt.signature);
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
      message: "Signature is not valid base64url.",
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
    const valid = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, sigBytes, payloadBytes);
    if (!valid) {
      return {
        verified: false,
        reason: "INVALID_ED25519_SIGNATURE",
        message: "Cryptographic Ed25519 verification failed — payload or signature was tampered with or signed by an untrusted key.",
        kid: jwk.kid || targetKid,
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

  // Semantic & replay-defense checks AFTER signature passes
  const requireExpiry = options.requireExpiry !== false;
  const nowMs = typeof options.nowMs === "number" ? options.nowMs : Date.now();
  const maxSkewMs = typeof options.maxSkewMs === "number" ? options.maxSkewMs : 30_000;

  if (requireExpiry && !receipt.payload.expiresAt) {
    return {
      verified: false,
      reason: "MISSING_EXPIRES_AT",
      message: "Receipt payload must include an RFC 3339 expiresAt timestamp.",
      kid: jwk.kid || targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
  if (receipt.payload.expiresAt) {
    const expMs = Date.parse(String(receipt.payload.expiresAt));
    if (!Number.isFinite(expMs)) {
      return {
        verified: false,
        reason: "INVALID_EXPIRES_AT",
        message: "Receipt payload expiresAt is not a valid ISO timestamp.",
        kid: jwk.kid || targetKid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
    if (expMs + maxSkewMs < nowMs) {
      return {
        verified: false,
        reason: "RECEIPT_EXPIRED",
        message: `Receipt expired at ${receipt.payload.expiresAt}. Request a fresh quote and receipt.`,
        kid: jwk.kid || targetKid,
        expiresAt: receipt.payload.expiresAt,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  if (options.expectedPolicyId && receipt.payload.policyId !== options.expectedPolicyId) {
    return {
      verified: false,
      reason: "POLICY_MISMATCH",
      message: `Receipt policyId '${receipt.payload.policyId || ""}' does not match required policy '${options.expectedPolicyId}'.`,
      kid: jwk.kid || targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  if (options.expectedAssetId && receipt.payload.assetId !== options.expectedAssetId) {
    return {
      verified: false,
      reason: "ASSET_MISMATCH",
      message: `Receipt assetId '${receipt.payload.assetId || ""}' does not match required asset '${options.expectedAssetId}'.`,
      kid: jwk.kid || targetKid,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }

  if (options.expectedAudience) {
    const expectedAud = String(options.expectedAudience).toLowerCase();
    const actualAud = String(receipt.payload.audience || "").toLowerCase();
    if (actualAud !== expectedAud) {
      return {
        verified: false,
        reason: "AUDIENCE_MISMATCH",
        message: `Receipt audience '${receipt.payload.audience || ""}' does not match expected publisher '${options.expectedAudience}'.`,
        kid: jwk.kid || targetKid,
        computedPayloadSha256,
        authorityBoundary: PHASE_A_BOUNDARY
      };
    }
  }

  return {
    verified: true,
    reason: "VALID_ED25519_SIGNATURE",
    message: "Cryptographic Ed25519 signature, TTL, and publisher/policy binding verified.",
    kid: jwk.kid || targetKid,
    alg: "EdDSA",
    issuer: receipt.payload.issuer || "https://airightx.com",
    audience: receipt.payload.audience || null,
    receiptId: receipt.payload.receiptId || null,
    quoteId: receipt.payload.quoteId || null,
    idempotencyKey: receipt.payload.idempotencyKey || null,
    policyId: receipt.payload.policyId || null,
    assetId: receipt.payload.assetId || null,
    policySnapshotHash: receipt.payload.policySnapshotHash || null,
    expiresAt: receipt.payload.expiresAt || null,
    computedPayloadSha256,
    authorityBoundary: PHASE_A_BOUNDARY
  };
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
  const reqs = Math.max(0, Math.min(100_000_000, Math.round(Number(monthlyBotRequests) || 0)));
  const rate =
    customRatePer1kUsd !== null && Number.isFinite(Number(customRatePer1kUsd)) && Number(customRatePer1kUsd) >= 0
      ? Number(customRatePer1kUsd)
      : (DEFAULT_RATE_PER_1K_USD[contentTier] ?? DEFAULT_RATE_PER_1K_USD.specialist_research);
  const capture = Math.max(1, Math.min(100, Number(captureRatePct) || 35)) / 100;

  const grossMonthlyUsd = Number(((reqs / 1000) * rate).toFixed(2));
  const addressableMonthlyUsd = Number((grossMonthlyUsd * capture).toFixed(2));
  const addressableAnnualUsd = Number((addressableMonthlyUsd * 12).toFixed(2));

  return {
    monthlyBotRequests: reqs,
    contentTier,
    ratePer1kRequestsUsd: rate,
    assumedLicensedCapturePct: Math.round(capture * 100),
    currentHttp403RevenueUsd: 0,
    grossMonthlyValueUsd: grossMonthlyUsd,
    estimatedAddressableMonthlyUsd: addressableMonthlyUsd,
    estimatedAddressableAnnualUsd: addressableAnnualUsd,
    disclaimer: "Illustrative technical traffic valuation model only; not a financial projection or revenue guarantee.",
    authorityBoundary: PHASE_A_BOUNDARY
  };
}

export function buildHttp402Spec(options = {}, rejection = null) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const exchangeUrl = String(options.exchangeUrl || "https://api.airightx.com").replace(/\/+$/u, "");
  const remoteMcpUrl = String(options.remoteMcpUrl || "https://airightx.com/mcp");
  const jwksUrl = String(options.jwksUrl || "https://airightx.com/.well-known/jwks.json");
  const quoteEndpoint = String(options.quoteEndpoint || "https://airightx.com/api/demo/quotes");
  const receiptEndpoint = String(options.receiptEndpoint || "https://airightx.com/api/demo/receipts");
  const assetId = String(options.assetId || "11111111-1111-4111-8111-111111111111");
  const policyId = String(options.policyId || "22222222-2222-4222-8222-222222222222");
  const audience = String(options.expectedAudience || "airightx.com");
  const currency = String(options.currency || "USD").toUpperCase();
  const pricePer1kMinor = Number.isInteger(options.pricePer1kMinor) ? options.pricePer1kMinor : 2500;
  const linkHeader = `<${exchangeUrl}/v1/licenses/${policyId}>; rel="airightx-license"`;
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
    headers["x-iae-receipt-error"] = rejection.reason;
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
      mcpInstall: "npx -y @airightx/mcp-server",
      assetId,
      policyId,
      audience,
      provisionalTerms: {
        currency,
        pricePer1kRequestsMinor: pricePer1kMinor
      },
      nextMachineSteps: [
        `1. POST ${quoteEndpoint} with { assetId: "${assetId}", policyId: "${policyId}" } to receive a pinned quoteId + policySnapshotHash + expiresAt`,
        `2. POST ${receiptEndpoint} with Idempotency-Key header + { quote, expectedPolicySnapshotHash } to receive an Ed25519-signed receiptHeader`,
        "3. Retry this URL with header X-IAE-License-Receipt: <receiptHeader> to unlock HTTP 200"
      ],
      authorityBoundary: PHASE_A_BOUNDARY
    }
  };
}

/**
 * Synchronous gate evaluator (strict fail-closed: NEVER accepts unverified 24-char strings!).
 * For default WebCrypto Ed25519 verification, use evaluateGateRequestAsync (used by all adapters).
 */
export function evaluateGateRequest({ userAgent = "", pathname = "/", method = "GET", headers = {} }, options = {}) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const protectPrefixes = Array.isArray(options.protectPrefixes) && options.protectPrefixes.length > 0
    ? options.protectPrefixes
    : ["/"];
  const excludedPrefixes = Array.isArray(options.excludedPrefixes)
    ? options.excludedPrefixes
    : ["/.well-known/", "/robots.txt", "/sitemap.xml", "/llms.txt", "/favicon"];

  const isExcluded = excludedPrefixes.some((p) => pathname.startsWith(p));
  const isProtected = !isExcluded && protectPrefixes.some((p) => pathname.startsWith(p));
  const classification = classifyAiAgent(userAgent, headers);

  const receiptHeader = headers["x-iae-license-receipt"] || headers["X-IAE-License-Receipt"] || "";
  const hasLicenseReceipt =
    typeof options.verifyReceipt === "function"
      ? Boolean(receiptHeader && options.verifyReceipt(receiptHeader))
      : false;

  const telemetry = {
    event: "airightx_gate_402",
    ts: new Date().toISOString(),
    mode,
    route: pathname,
    method,
    isAiAgent: classification.isAiAgent,
    agentClass: classification.agentClass,
    category: classification.category,
    hasLicenseReceipt,
    action: "pass"
  };

  if (!isProtected || !classification.isAiAgent || hasLicenseReceipt) {
    return { action: "pass", telemetry, spec: null };
  }

  const rejection = receiptHeader
    ? { reason: "SYNC_VERIFIER_UNCONFIGURED", message: "Use evaluateGateRequestAsync or pass options.verifyReceipt for cryptographic verification." }
    : null;
  const spec = buildHttp402Spec(options, rejection);
  if (mode === "monitor") {
    telemetry.action = "monitor_observed";
    return {
      action: "monitor",
      telemetry,
      spec,
      discoveryHeaders: {
        link: spec.headers.link,
        "www-authenticate": spec.headers["www-authenticate"],
        "x-airightx-mode": "monitor",
        "x-iae-mcp": spec.headers["x-iae-mcp"]
      }
    };
  }

  telemetry.action = "enforce_402";
  if (rejection) telemetry.receiptRejectionReason = rejection.reason;
  return { action: "enforce_402", telemetry, spec };
}

/**
 * Default Fail-Closed Async Gate Evaluator:
 * In enforce mode, verifies X-IAE-License-Receipt cryptographically via WebCrypto Ed25519
 * against options.jwks or cached options.jwksUrl (plus expiresAt, policyId, assetId, audience).
 */
export async function evaluateGateRequestAsync({ userAgent = "", pathname = "/", method = "GET", headers = {} }, options = {}) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const protectPrefixes = Array.isArray(options.protectPrefixes) && options.protectPrefixes.length > 0
    ? options.protectPrefixes
    : ["/"];
  const excludedPrefixes = Array.isArray(options.excludedPrefixes)
    ? options.excludedPrefixes
    : ["/.well-known/", "/robots.txt", "/sitemap.xml", "/llms.txt", "/favicon"];

  const isExcluded = excludedPrefixes.some((p) => pathname.startsWith(p));
  const isProtected = !isExcluded && protectPrefixes.some((p) => pathname.startsWith(p));
  const classification = classifyAiAgent(userAgent, headers);
  const receiptHeader = headers["x-iae-license-receipt"] || headers["X-IAE-License-Receipt"] || "";

  const telemetry = {
    event: "airightx_gate_402",
    ts: new Date().toISOString(),
    mode,
    route: pathname,
    method,
    isAiAgent: classification.isAiAgent,
    agentClass: classification.agentClass,
    category: classification.category,
    hasLicenseReceipt: false,
    action: "pass"
  };

  if (!isProtected || !classification.isAiAgent) {
    return { action: "pass", telemetry, spec: null, receiptVerification: null };
  }

  let receiptVerification = null;
  if (receiptHeader) {
    if (typeof options.verifyReceipt === "function") {
      const customRes = await options.verifyReceipt(receiptHeader);
      const ok = typeof customRes === "object" ? Boolean(customRes?.verified) : Boolean(customRes);
      receiptVerification = typeof customRes === "object"
        ? customRes
        : { verified: ok, reason: ok ? "CUSTOM_VERIFIED" : "CUSTOM_REJECTED", message: "Custom verifier decision." };
    } else {
      let jwks = options.jwks || null;
      if (!jwks && options.jwksUrl) {
        try {
          jwks = await fetchCachedJwks(options.jwksUrl, options.jwksCacheTtlMs ?? 300_000);
        } catch (err) {
          receiptVerification = {
            verified: false,
            reason: "JWKS_UNAVAILABLE",
            message: String(err?.message || err)
          };
        }
      }
      if (!receiptVerification) {
        receiptVerification = await verifyAirightxReceiptSignature(
          receiptHeader,
          jwks || AIRIGHTX_PHASE_A_PUBLIC_JWKS,
          {
            expectedPolicyId: options.policyId,
            expectedAssetId: options.assetId,
            expectedAudience: options.expectedAudience,
            requireExpiry: options.requireExpiry !== false,
            nowMs: options.nowMs,
            maxSkewMs: options.maxSkewMs,
            revokedKids: options.revokedKids
          }
        );
      }
    }
    if (receiptVerification?.verified) {
      telemetry.hasLicenseReceipt = true;
      telemetry.action = "pass_verified_receipt";
      telemetry.verifiedKid = receiptVerification.kid;
      return { action: "pass", telemetry, spec: null, receiptVerification };
    }
  }

  const rejection = receiptHeader && receiptVerification && !receiptVerification.verified ? receiptVerification : null;
  const spec = buildHttp402Spec(options, rejection);
  if (mode === "monitor") {
    telemetry.action = "monitor_observed";
    return {
      action: "monitor",
      telemetry,
      spec,
      receiptVerification,
      discoveryHeaders: {
        link: spec.headers.link,
        "www-authenticate": spec.headers["www-authenticate"],
        "x-airightx-mode": "monitor",
        "x-iae-mcp": spec.headers["x-iae-mcp"]
      }
    };
  }

  telemetry.action = "enforce_402";
  if (rejection?.reason) telemetry.receiptRejectionReason = rejection.reason;
  return { action: "enforce_402", telemetry, spec, receiptVerification };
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
    if (decision.telemetry.isAiAgent) {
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
      const pathname = String(req.path || req.url || "/").split("?")[0];
      const decision = await evaluateGateRequestAsync(
        {
          userAgent: req.headers?.["user-agent"] || "",
          pathname,
          method: req.method || "GET",
          headers: req.headers || {}
        },
        options
      );
      if (decision.telemetry.isAiAgent) {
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
          res.setHeader(k, v);
        }
      }
      if (decision.receiptVerification?.verified) {
        res.setHeader("x-iae-receipt-verified", "true");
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
    if (decision.telemetry.isAiAgent) {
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
        response.headers.set(k, v);
      }
    }
    if (decision.receiptVerification?.verified && response?.headers?.set) {
      response.headers.set("x-iae-receipt-verified", "true");
    }
    return response;
  };
}

/**
 * 4. Generate Agent-Ready Drop-In Snippet for Coding Agents & /publishers
 */
export function generateGateSnippet({
  runtime = "cloudflare",
  mode = "monitor",
  assetId = "11111111-1111-4111-8111-111111111111",
  policyId = "22222222-2222-4222-8222-222222222222",
  expectedAudience = "your-domain.example",
  protectPrefix = "/api/"
} = {}) {
  const safeMode = mode === "enforce" ? "enforce" : "monitor";
  const safePrefix = String(protectPrefix || "/").replace(/"/gu, "");
  const safeAsset = String(assetId || "11111111-1111-4111-8111-111111111111").replace(/"/gu, "");
  const safePolicy = String(policyId || "22222222-2222-4222-8222-222222222222").replace(/"/gu, "");
  const safeAud = String(expectedAudience || "your-domain.example").replace(/"/gu, "");

  if (runtime === "express") {
    return `import express from "express";
import { createExpressGate } from "@airightx/gate-402";

const app = express();
app.use(createExpressGate({
  mode: "${safeMode}", // "monitor" (0% block) <-> "enforce" (fail-closed WebCrypto Ed25519 HTTP 402)
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}",
  expectedAudience: "${safeAud}",
  jwksUrl: "https://airightx.com/.well-known/jwks.json"
}));`;
  }

  if (runtime === "nextjs") {
    return `import { NextResponse } from "next/server";
import { createNextMiddlewareGate } from "@airightx/gate-402";

const gate = createNextMiddlewareGate({
  mode: "${safeMode}", // "monitor" <-> "enforce" (fail-closed Ed25519 + TTL + audience)
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}",
  expectedAudience: "${safeAud}",
  jwksUrl: "https://airightx.com/.well-known/jwks.json"
});

export function middleware(request) {
  return gate(request, () => NextResponse.next());
}`;
  }

  if (runtime === "node") {
    return `import { createServer } from "node:http";
import { evaluateGateRequestAsync } from "@airightx/gate-402";

createServer(async (req, res) => {
  const decision = await evaluateGateRequestAsync(
    { userAgent: req.headers["user-agent"], pathname: req.url, method: req.method, headers: req.headers },
    { mode: "${safeMode}", protectPrefixes: ["${safePrefix}"], assetId: "${safeAsset}", policyId: "${safePolicy}", expectedAudience: "${safeAud}", jwksUrl: "https://airightx.com/.well-known/jwks.json" }
  );
  if (decision.action === "enforce_402") {
    res.writeHead(402, decision.spec.headers);
    return res.end(JSON.stringify(decision.spec.body, null, 2));
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ ok: true, mode: "${safeMode}", receiptVerified: Boolean(decision.receiptVerification?.verified) }));
}).listen(3000);`;
  }

  return `import { createCloudflareWorkerGate } from "@airightx/gate-402";

const gate = createCloudflareWorkerGate({
  mode: "${safeMode}", // "monitor" (0% human/SEO impact) <-> "enforce" (fail-closed Ed25519 HTTP 402)
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}",
  expectedAudience: "${safeAud}",
  jwksUrl: "https://airightx.com/.well-known/jwks.json"
});

export default {
  fetch(request) {
    return gate(request, (req) => fetch(req));
  }
};`;
}

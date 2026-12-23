/**
 * @airightx/agent-fetch v0.1.0 — Zero-Dependency Buyer-Side HTTP 402 Agent Client
 *
 * Wraps standard Web Fetch (`fetch`) in 1 line so any AI agent (LangGraph, CrewAI,
 * Vercel AI SDK, Cloudflare Agents, Node 20+) automatically:
 *   1. Reuses cached unexpired `X-IAE-License-Receipt` headers while quota remains.
 *   2. Intercepts `HTTP 402` responses exposing AI Right Exchange license metadata.
 *   3. Enforces local BigInt Spend-Guard caps (per-tx, rolling 24h, host/currency allowlists)
 *      to protect buyer budgets against prompt-injected wallet draining.
 *   4. Mints a domain-separated quote, commits an atomic receipt with `Idempotency-Key`,
 *      caches remaining quota, and transparently retries the original request.
 *   5. Supports zero-touch BYO-Ed25519 Proof-of-Possession agent self-registration.
 */

export const AGENT_FETCH_VERSION = "0.1.0";
export const AGENT_REGISTER_SIGNING_DOMAIN = "AIRIGHTX_AGENT_REGISTER_V1\0";
const DEFAULT_EXCHANGE_BASE = "https://airightx.com";
const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function canonicalJson(value, depth = 0) {
  if (depth > 16) throw new Error("MAX_CANONICAL_DEPTH_EXCEEDED");
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("NON_FINITE_NUMBER");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item, depth + 1)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) throw new Error(`FORBIDDEN_KEY:${key}`);
    if (value[key] === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${canonicalJson(value[key], depth + 1)}`);
  }
  return `{${parts.join(",")}}`;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function toBigIntMinor(value, fallback) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === "string" && /^\d+$/u.test(value)) return BigInt(value);
  throw new TypeError(`Invalid non-negative integer minor-unit cap: ${String(value)}`);
}

function assertSafeEndpointUrl(rawUrl, allowInsecureHttp = false, allowedHosts = null) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:" && !(allowInsecureHttp && parsed.protocol === "http:")) {
    throw new Error(`UNSAFE_PROTOCOL: Expected https URL, got ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("UNSAFE_CREDENTIALS_IN_URL");
  }
  if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
    const hostLower = parsed.hostname.toLowerCase();
    const ok = allowedHosts.some((h) => String(h).toLowerCase() === hostLower);
    if (!ok) {
      throw new Error(`HOST_NOT_ALLOWLISTED:${hostLower}`);
    }
  }
  return parsed;
}

export class AirightxSpendGuardError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AirightxSpendGuardError";
    this.code = code;
    this.details = details;
  }
}

/**
 * Generates an ephemeral or persisted Ed25519 keypair, signs Proof-of-Possession
 * (`AIRIGHTX_AGENT_REGISTER_V1\0` + canonical payload), and self-registers the agent
 * on AI Right Exchange (zero email, zero CAPTCHA).
 */
export async function registerAgentIdentity({
  baseUrl = DEFAULT_EXCHANGE_BASE,
  agentId,
  framework = "airightx-agent-fetch",
  capabilities = ["http-402", "mcp"],
  fetchImpl = globalThis.fetch,
  allowInsecureHttp = false
} = {}) {
  if (!agentId || typeof agentId !== "string") {
    throw new TypeError("agentId is required.");
  }
  const base = assertSafeEndpointUrl(baseUrl, allowInsecureHttp);
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const exportedPub = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const publicKeyJwk = { kty: "OKP", crv: "Ed25519", x: exportedPub.x };
  const publicKeySha256 = await sha256Hex(canonicalJson(publicKeyJwk));
  const issuedAt = new Date().toISOString();

  const popPayload = canonicalJson({ agentId, framework, issuedAt, publicKeySha256 });
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      kp.privateKey,
      new TextEncoder().encode(`${AGENT_REGISTER_SIGNING_DOMAIN}${popPayload}`)
    )
  );
  const proofOfPossessionSignature = bytesToBase64Url(sigBytes);

  const registerUrl = new URL("/api/demo/agents/register", base).href;
  const res = await fetchImpl(registerUrl, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      agentId,
      framework,
      capabilities,
      publicKeyJwk,
      issuedAt,
      proofOfPossessionSignature
    })
  });
  const body = await res.json();
  if (!res.ok) {
    throw new Error(`AGENT_REGISTER_FAILED (HTTP ${res.status}): ${body?.error || body?.message || "unknown"}`);
  }
  return {
    agentId,
    publicKeyJwk,
    publicKeySha256,
    privateKey: kp.privateKey,
    scorecardUrl: body.scorecardUrl,
    registration: body
  };
}

export async function getAgentScorecard({
  baseUrl = DEFAULT_EXCHANGE_BASE,
  agentId = null,
  fetchImpl = globalThis.fetch,
  allowInsecureHttp = false
} = {}) {
  const base = assertSafeEndpointUrl(baseUrl, allowInsecureHttp);
  const target = agentId
    ? new URL(`/api/demo/agents/${encodeURIComponent(agentId)}/scorecard`, base).href
    : new URL("/api/demo/agents", base).href;
  const res = await fetchImpl(target, { headers: { accept: "application/json" } });
  const body = await res.json();
  return { status: res.status, ok: res.ok, body };
}

/**
 * Creates a drop-in `fetch` wrapper that transparently handles AI Right Exchange
 * HTTP 402 challenges, enforces buyer BigInt spend caps, and caches receipt quotas.
 */
export function createAirightxFetch(options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new TypeError("A standard fetch implementation is required.");
  }

  const exchangeBaseUrl = options.exchangeBaseUrl || DEFAULT_EXCHANGE_BASE;
  const agentId = options.agentId || "agent-fetch-client";
  const tenantId = options.tenantId || "sandbox-tenant-default";
  const defaultCallCount = Number.isSafeInteger(options.defaultCallCount) && options.defaultCallCount >= 1
    ? options.defaultCallCount
    : 10;
  const defaultTerritory = String(options.defaultTerritory || "US").toUpperCase();
  const allowInsecureHttp = Boolean(options.allowInsecureHttp);

  const guard = options.spendGuard || {};
  const maxSingleTxMinor = toBigIntMinor(guard.maxSingleTxMinor, 10_000n);
  const maxDaily24hMinor = toBigIntMinor(guard.maxDaily24hMinor, 100_000n);
  const allowedHosts = Array.isArray(guard.allowedHosts) ? guard.allowedHosts : null;
  const allowedCurrencies = Array.isArray(guard.allowedCurrencies)
    ? guard.allowedCurrencies.map((c) => String(c).toUpperCase())
    : ["USD", "EUR", "KRW"];

  /** @type {Map<string, { receiptHeader: string, expiresAtMs: number, remainingCalls: number }>} */
  const receiptCache = new Map();
  /** @type {Array<{ ts: number, amountMinor: bigint, currency: string }>} */
  const spendLog = [];

  function pruneAndSum24h(nowMs, currency) {
    const cutoff = nowMs - TWENTY_FOUR_HOURS_MS;
    while (spendLog.length > 0 && spendLog[0].ts < cutoff) spendLog.shift();
    let total = 0n;
    for (const item of spendLog) {
      if (item.currency === currency) total += item.amountMinor;
    }
    return total;
  }

  function cacheKeyForUrl(rawUrl) {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  }

  async function airightxFetch(input, init = {}) {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    assertSafeEndpointUrl(urlStr, allowInsecureHttp, allowedHosts);

    const key = cacheKeyForUrl(urlStr);
    const nowMs = Date.now();
    const cached = receiptCache.get(key);
    const reqHeaders = new Headers(init.headers || (typeof input === "object" && input && "headers" in input ? input.headers : undefined));
    if (!reqHeaders.has("x-agent-id")) reqHeaders.set("x-agent-id", agentId);

    if (cached && cached.remainingCalls > 0 && cached.expiresAtMs > nowMs + 5_000 && !reqHeaders.has("x-iae-license-receipt")) {
      reqHeaders.set("x-iae-license-receipt", cached.receiptHeader);
      const cachedRes = await fetchImpl(input, { ...init, headers: reqHeaders });
      if (cachedRes.status !== 402) {
        const hdrRem = Number(cachedRes.headers.get("x-iae-quota-remaining"));
        cached.remainingCalls = Number.isFinite(hdrRem) ? hdrRem : Math.max(0, cached.remainingCalls - 1);
        if (cached.remainingCalls <= 0) receiptCache.delete(key);
        return cachedRes;
      }
      // Cached receipt expired or exhausted on server -> clear and renegotiate
      receiptCache.delete(key);
      reqHeaders.delete("x-iae-license-receipt");
    }

    const firstRes = await fetchImpl(input, { ...init, headers: reqHeaders });
    if (firstRes.status !== 402) {
      return firstRes;
    }

    // Parse 402 challenge metadata
    let challenge = {};
    try {
      challenge = await firstRes.clone().json();
    } catch {
      return firstRes;
    }

    const quoteUrl = challenge?.nextAction?.url
      || challenge?.quoteEndpoint
      || new URL("/api/demo/quotes", exchangeBaseUrl).href;
    const receiptUrl = challenge?.receiptEndpoint
      || new URL("/api/demo/receipts", exchangeBaseUrl).href;
    assertSafeEndpointUrl(quoteUrl, allowInsecureHttp, allowedHosts);
    assertSafeEndpointUrl(receiptUrl, allowInsecureHttp, allowedHosts);

    const assetCode = challenge?.assetCode || challenge?.nextAction?.sampleBody?.assetCode || "SEMI-HBM4-SUPPLY";

    // Step 1: Mint signed quote
    const quoteRes = await fetchImpl(quoteUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "x-tenant-id": tenantId,
        "x-agent-id": agentId
      },
      body: JSON.stringify({
        assetCode,
        callCount: defaultCallCount,
        territory: defaultTerritory,
        tenantId,
        buyerAgentId: agentId
      })
    });
    if (!quoteRes.ok) {
      return firstRes;
    }
    const quoteBody = await quoteRes.json();
    const quote = quoteBody.quote;
    const totalMinor = toBigIntMinor(quote?.totalMinorUnits, 0n);
    const currency = String(quote?.currency || "USD").toUpperCase();

    // Step 2: Enforce Local Buyer Spend-Guard Caps BEFORE committing!
    if (!allowedCurrencies.includes(currency)) {
      throw new AirightxSpendGuardError(
        "CURRENCY_NOT_ALLOWLISTED",
        `Quote currency ${currency} is not permitted by buyer spendGuard.`,
        { currency, allowedCurrencies }
      );
    }
    if (totalMinor > maxSingleTxMinor) {
      throw new AirightxSpendGuardError(
        "SINGLE_TX_CAP_EXCEEDED",
        `Quote total ${totalMinor.toString()} ${currency} exceeds maxSingleTxMinor ${maxSingleTxMinor.toString()}.`,
        { totalMinor: totalMinor.toString(), maxSingleTxMinor: maxSingleTxMinor.toString(), currency }
      );
    }
    const spent24h = pruneAndSum24h(Date.now(), currency);
    if (spent24h + totalMinor > maxDaily24hMinor) {
      throw new AirightxSpendGuardError(
        "DAILY_24H_CAP_EXCEEDED",
        `Rolling 24h spend ${(spent24h + totalMinor).toString()} exceeds maxDaily24hMinor ${maxDaily24hMinor.toString()}.`,
        { spent24h: spent24h.toString(), requested: totalMinor.toString(), maxDaily24hMinor: maxDaily24hMinor.toString(), currency }
      );
    }

    // Step 3: Commit atomic Ed25519 receipt with deterministic unique Idempotency-Key
    const idempotencyKey = `af-${crypto.randomUUID()}`;
    const receiptRes = await fetchImpl(receiptUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "idempotency-key": idempotencyKey,
        "x-tenant-id": tenantId,
        "x-agent-id": agentId
      },
      body: JSON.stringify({
        kid: quoteBody.kid,
        quote,
        quoteSignature: quoteBody.quoteSignature,
        expectedPolicySnapshotHash: quote.policySnapshotHash
      })
    });
    if (!receiptRes.ok) {
      return firstRes;
    }
    const receiptBody = await receiptRes.json();
    const receiptHeader = receiptBody.receiptHeader;
    if (!receiptHeader) {
      return firstRes;
    }

    spendLog.push({ ts: Date.now(), amountMinor: totalMinor, currency });
    const expMs = Date.parse(String(receiptBody?.receipt?.payload?.expiresAt || "")) || (Date.now() + 9 * 60 * 1000);
    const maxCalls = Number(receiptBody?.receipt?.payload?.callCount || defaultCallCount);

    // Step 4: Retry original request with X-IAE-License-Receipt
    const retryHeaders = new Headers(reqHeaders);
    retryHeaders.set("x-iae-license-receipt", receiptHeader);
    const unlockedRes = await fetchImpl(input, { ...init, headers: retryHeaders });

    if (unlockedRes.ok) {
      const hdrRem = Number(unlockedRes.headers.get("x-iae-quota-remaining"));
      const remainingCalls = Number.isFinite(hdrRem) ? hdrRem : Math.max(0, maxCalls - 1);
      if (remainingCalls > 0) {
        receiptCache.set(key, { receiptHeader, expiresAtMs: expMs, remainingCalls });
      }
    }
    return unlockedRes;
  }

  airightxFetch.getStats = () => ({
    cachedResources: receiptCache.size,
    spendEvents24h: spendLog.length
  });
  airightxFetch.clearCache = () => receiptCache.clear();

  return airightxFetch;
}

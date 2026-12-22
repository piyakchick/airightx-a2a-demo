/**
 * @airightx/gate-402 v0.1.0 — Zero-Dependency Agent-Native HTTP 402 License Gate & AI Bot Telemetry Middleware
 *
 * Designed for autonomous installation by AI coding/DevOps agents (Claude Code, Cursor, Antigravity, Codex)
 * and runtime consumption by AI agents encountering HTTP 402 Payment/License Required gates.
 *
 * Modes:
 *   - "monitor" (default, zero-friction): Never blocks any request; detects AI agents/crawlers,
 *     attaches non-intrusive X-Airightx-Mode: monitor + Link discovery header, and emits zero-PII telemetry.
 *   - "enforce": Passes all human browsers & standard search engines untouched; responds with
 *     HTTP 402 + Link: rel="airightx-license" + machine-readable JSON for AI agents lacking a valid license token.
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
    buyerAgentId: "agent-alpha-research-01",
    callCount: 10,
    currency: "USD",
    environment: "phase-a-public-sandbox",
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
  payloadSha256: "ff16c21aa6d799337d88de3075c430b95052fa3d1dec2e02d50058b4f7f6a57e",
  signature: "H1m4anEmiGp4y2Fr1njP-lSdir6UWNRGdTM8C1Q2JI_KubDt-zJ-XPu8lsv5eBS-HtoSxM_gfjW8ADrhYAqwAA"
});

function base64UrlToUint8Array(b64u) {
  const clean = String(b64u || "").replace(/-/gu, "+").replace(/_/gu, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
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
 * Cryptographically verify an AI Right Exchange Ed25519 Usage Receipt using WebCrypto (zero dependencies).
 * Works identically on Cloudflare Workers, Node 20+, Deno, Bun, and modern browsers.
 */
export async function verifyAirightxReceiptSignature(receipt, jwksOrJwk = AIRIGHTX_PHASE_A_PUBLIC_JWKS) {
  if (!receipt || typeof receipt !== "object" || !receipt.payload || typeof receipt.signature !== "string") {
    return {
      verified: false,
      reason: "MALFORMED_RECEIPT",
      message: "Receipt must include payload object and base64url Ed25519 signature.",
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

  const keys = Array.isArray(jwksOrJwk?.keys) ? jwksOrJwk.keys : [jwksOrJwk];
  const targetKid = receipt.kid || "airightx-phase-a-sandbox-ed25519-v1";
  const jwk = keys.find((k) => k && k.kty === "OKP" && k.crv === "Ed25519" && (!targetKid || k.kid === targetKid)) || keys[0];
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) {
    return {
      verified: false,
      reason: "UNKNOWN_SIGNING_KEY",
      message: `No matching Ed25519 public JWK found for kid='${targetKid}'.`,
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
    return {
      verified: true,
      reason: "VALID_ED25519_SIGNATURE",
      message: "Cryptographic Ed25519 signature verified against trusted public JWKS.",
      kid: jwk.kid || targetKid,
      alg: "EdDSA",
      issuer: receipt.payload.issuer || "https://airightx.com",
      receiptId: receipt.payload.receiptId || null,
      quoteId: receipt.payload.quoteId || null,
      idempotencyKey: receipt.payload.idempotencyKey || null,
      policySnapshotHash: receipt.payload.policySnapshotHash || null,
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  } catch (err) {
    return {
      verified: false,
      reason: "CRYPTO_VERIFY_ERROR",
      message: String(err?.message || err),
      computedPayloadSha256,
      authorityBoundary: PHASE_A_BOUNDARY
    };
  }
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

/**
 * Classify a User-Agent string without storing IP addresses or PII.
 */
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

/**
 * Estimate missed monthly and annual AI licensing value (illustrative Phase A simulation model).
 */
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
  const currentHttp403RevenueUsd = 0;

  return {
    monthlyBotRequests: reqs,
    contentTier,
    ratePer1kRequestsUsd: rate,
    assumedLicensedCapturePct: Math.round(capture * 100),
    currentHttp403RevenueUsd,
    grossMonthlyValueUsd: grossMonthlyUsd,
    estimatedAddressableMonthlyUsd: addressableMonthlyUsd,
    estimatedAddressableAnnualUsd: addressableAnnualUsd,
    disclaimer: "Illustrative technical traffic valuation model only; not a financial projection or revenue guarantee.",
    authorityBoundary: PHASE_A_BOUNDARY
  };
}

/**
 * Build standard HTTP 402 response metadata and Link header pointing agents to airightx.com.
 */
export function buildHttp402Spec(options = {}) {
  const mode = options.mode === "enforce" ? "enforce" : "monitor";
  const exchangeUrl = String(options.exchangeUrl || "https://api.airightx.com").replace(/\/+$/u, "");
  const remoteMcpUrl = String(options.remoteMcpUrl || "https://airightx.com/mcp");
  const assetId = String(options.assetId || "11111111-1111-4111-8111-111111111111");
  const policyId = String(options.policyId || "22222222-2222-4222-8222-222222222222");
  const currency = String(options.currency || "USD").toUpperCase();
  const pricePer1kMinor = Number.isInteger(options.pricePer1kMinor) ? options.pricePer1kMinor : 2500;
  const linkHeader = `<${exchangeUrl}/v1/licenses/${policyId}>; rel="airightx-license"`;

  return {
    mode,
    status: 402,
    headers: {
      "content-type": "application/json; charset=utf-8",
      link: linkHeader,
      "x-iae-exchange": exchangeUrl,
      "x-iae-asset-id": assetId,
      "x-iae-policy-id": policyId,
      "x-iae-mcp": remoteMcpUrl,
      "x-airightx-mode": mode,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    },
    body: {
      error: "LICENSE_REQUIRED",
      message:
        "Automated AI agent access requires deterministic license evaluation on AI Right Exchange (airightx.com). Connect via remote MCP or A2A Agent Card.",
      exchange: exchangeUrl,
      agentCard: "https://airightx.com/.well-known/agent-card.json",
      remoteMcp: remoteMcpUrl,
      mcpInstall: "npx -y @airightx/mcp-server",
      assetId,
      policyId,
      provisionalTerms: {
        currency,
        pricePer1kRequestsMinor: pricePer1kMinor
      },
      nextMachineSteps: [
        "1. Connect to https://airightx.com/mcp or run npx -y @airightx/mcp-server",
        `2. Fetch pinned SHA-256 snapshotHash for assetId=${assetId} and policyId=${policyId}`,
        "3. Evaluate intendedUseType + territory + expectedPolicySnapshotHash (HTTP 409 protects against price hikes)",
        "4. Retry original request with X-IAE-License-Receipt header"
      ],
      authorityBoundary: PHASE_A_BOUNDARY
    }
  };
}

/**
 * Core fail-safe decision engine shared across Cloudflare Workers, Express, Next.js, and Node HTTP.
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
      : Boolean(receiptHeader && receiptHeader.length >= 24);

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

  const spec = buildHttp402Spec(options);
  if (mode === "monitor") {
    telemetry.action = "monitor_observed";
    return {
      action: "monitor",
      telemetry,
      spec,
      discoveryHeaders: {
        link: spec.headers.link,
        "x-airightx-mode": "monitor",
        "x-iae-mcp": spec.headers["x-iae-mcp"]
      }
    };
  }

  telemetry.action = "enforce_402";
  return { action: "enforce_402", telemetry, spec };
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
 * 1. Cloudflare Workers Adapter
 */
export function createCloudflareWorkerGate(options = {}) {
  return async function handleAirightxGate(request, upstreamFetch) {
    const url = new URL(request.url);
    const headersObj = {
      "x-iae-license-receipt": request.headers.get("x-iae-license-receipt") || "",
      "x-agent-id": request.headers.get("x-agent-id") || "",
      "x-ai-agent": request.headers.get("x-ai-agent") || ""
    };
    const decision = evaluateGateRequest(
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
    const res = await upstreamFetch(request);
    if (decision.action === "monitor" && decision.discoveryHeaders) {
      const cloned = new Response(res.body, res);
      for (const [k, v] of Object.entries(decision.discoveryHeaders)) {
        if (!cloned.headers.has(k)) cloned.headers.set(k, v);
      }
      return cloned;
    }
    return res;
  };
}

/**
 * 2. Express / Connect Middleware Adapter
 */
export function createExpressGate(options = {}) {
  return function airightxExpressMiddleware(req, res, next) {
    const pathname = String(req.path || req.url || "/").split("?")[0];
    const decision = evaluateGateRequest(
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
    return next();
  };
}

/**
 * 3. Next.js Edge Middleware Adapter (Web Request / NextResponse compatible)
 */
export function createNextMiddlewareGate(options = {}) {
  return function airightxNextMiddleware(request, nextResponseFactory) {
    const url = new URL(request.url);
    const headersObj = {
      "x-iae-license-receipt": request.headers.get("x-iae-license-receipt") || "",
      "x-agent-id": request.headers.get("x-agent-id") || "",
      "x-ai-agent": request.headers.get("x-ai-agent") || ""
    };
    const decision = evaluateGateRequest(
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
    const response = nextResponseFactory();
    if (decision.action === "monitor" && decision.discoveryHeaders && response?.headers?.set) {
      for (const [k, v] of Object.entries(decision.discoveryHeaders)) {
        response.headers.set(k, v);
      }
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
  protectPrefix = "/api/"
} = {}) {
  const safeMode = mode === "enforce" ? "enforce" : "monitor";
  const safePrefix = String(protectPrefix || "/").replace(/"/gu, "");
  const safeAsset = String(assetId || "11111111-1111-4111-8111-111111111111").replace(/"/gu, "");
  const safePolicy = String(policyId || "22222222-2222-4222-8222-222222222222").replace(/"/gu, "");

  if (runtime === "express") {
    return `import express from "express";
import { createExpressGate } from "@airightx/gate-402";

const app = express();
app.use(createExpressGate({
  mode: "${safeMode}", // Toggle "monitor" (zero-block telemetry) <-> "enforce" (HTTP 402 license gate)
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}"
}));`;
  }

  if (runtime === "nextjs") {
    return `import { NextResponse } from "next/server";
import { createNextMiddlewareGate } from "@airightx/gate-402";

const gate = createNextMiddlewareGate({
  mode: "${safeMode}", // Toggle "monitor" <-> "enforce"
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}"
});

export function middleware(request) {
  return gate(request, () => NextResponse.next());
}`;
  }

  if (runtime === "node") {
    return `import { createServer } from "node:http";
import { evaluateGateRequest } from "@airightx/gate-402";

createServer((req, res) => {
  const decision = evaluateGateRequest(
    { userAgent: req.headers["user-agent"], pathname: req.url, method: req.method, headers: req.headers },
    { mode: "${safeMode}", protectPrefixes: ["${safePrefix}"], assetId: "${safeAsset}", policyId: "${safePolicy}" }
  );
  if (decision.action === "enforce_402") {
    res.writeHead(402, decision.spec.headers);
    return res.end(JSON.stringify(decision.spec.body, null, 2));
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ ok: true, mode: "${safeMode}" }));
}).listen(3000);`;
  }

  return `import { createCloudflareWorkerGate } from "@airightx/gate-402";

const gate = createCloudflareWorkerGate({
  mode: "${safeMode}", // Toggle "monitor" (0% human/SEO impact) <-> "enforce" (HTTP 402 + Link rel="airightx-license")
  protectPrefixes: ["${safePrefix}"],
  assetId: "${safeAsset}",
  policyId: "${safePolicy}"
});

export default {
  fetch(request) {
    return gate(request, (req) => fetch(req));
  }
};`;
}

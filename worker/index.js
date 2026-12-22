/**
 * Cloudflare Worker for https://airightx.com (Free Tier — $0/mo)
 *
 * Routes:
 *   0. GET /api/metrics/public                          -> Live telemetry schema & public registry health
 *   0b. GET /publishers.json & /api/publishers/estimate -> Machine-readable @airightx/gate-402 spec & AI bot revenue estimator
 *   0c. GET /.well-known/jwks.json & POST /api/verify   -> Real WebCrypto Ed25519 Public JWKS & Usage Receipt Verifier
 *   1. POST/GET/DELETE/OPTIONS /mcp                     -> Live Remote Streamable HTTP MCP Server (8 fail-closed tools)
 *   2. GET /badges/live.svg?score=95&label=...          -> Live dynamic MarketBench SVG Trust Badge
 *   3. GET /api/demo/402-feed                           -> Live public HTTP 402 Payment/License Required sandbox endpoint
 *   4. Everything else                                  -> Static assets in ./web-public
 */
import {
  AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  AIRIGHTX_PHASE_A_PUBLIC_JWKS,
  buildHttp402Spec,
  canonicalizeReceiptPayload,
  encodeReceiptHeader,
  estimateMissedAgentRevenue,
  generateGateSnippet,
  verifyAirightxReceiptSignature
} from "../packages/gate-402/index.mjs";

const DEMO_ASSET_ID = "11111111-1111-4111-8111-111111111111";
const DEMO_POLICY_ID = "22222222-2222-4222-8222-222222222222";
const DEMO_AUDIENCE = "airightx.com";

let isolateSignerPromise = null;
const demoIdempotencyLedger = new Map();

function uint8ToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

async function signCanonicalEd25519(canonicalJson, privateKey) {
  const bytes = new TextEncoder().encode(canonicalJson);
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, bytes);
  return uint8ToBase64Url(new Uint8Array(sigBuf));
}

async function getLiveSandboxSigner(env) {
  if (env && typeof env.SANDBOX_ED25519_PRIVATE_JWK === "string" && env.SANDBOX_ED25519_PRIVATE_JWK.trim().startsWith("{")) {
    const privJwk = JSON.parse(env.SANDBOX_ED25519_PRIVATE_JWK);
    const privateKey = await crypto.subtle.importKey("jwk", privJwk, { name: "Ed25519" }, false, ["sign"]);
    const kid = privJwk.kid || "airightx-phase-a-sandbox-ed25519-v1";
    const publicJwk = { kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid, x: privJwk.x };
    return { signingMode: "persistent-worker-secret", kid, privateKey, publicJwk };
  }
  if (!isolateSignerPromise) {
    isolateSignerPromise = (async () => {
      const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      const pubRaw = await crypto.subtle.exportKey("jwk", kp.publicKey);
      const randBytes = new Uint8Array(4);
      crypto.getRandomValues(randBytes);
      const suffix = Array.from(randBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
      const kid = `airightx-phase-a-ephemeral-${suffix}`;
      const publicJwk = { kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid, x: pubRaw.x };
      return { signingMode: "ephemeral-isolate-sandbox", kid, privateKey: kp.privateKey, publicJwk };
    })();
  }
  return isolateSignerPromise;
}

async function getLiveJwks(env) {
  const keys = [...AIRIGHTX_PHASE_A_PUBLIC_JWKS.keys];
  try {
    const signer = await getLiveSandboxSigner(env);
    if (!keys.some((k) => k.kid === signer.publicJwk.kid)) {
      keys.push(signer.publicJwk);
    }
    return { keys, signingMode: signer.signingMode, activeKid: signer.kid };
  } catch {
    return { keys, signingMode: "static-public-only", activeKid: keys[0].kid };
  }
}

function recordDemoIdempotency(key, entry) {
  if (demoIdempotencyLedger.size >= 2000) {
    const firstKey = demoIdempotencyLedger.keys().next().value;
    if (firstKey) demoIdempotencyLedger.delete(firstKey);
  }
  demoIdempotencyLedger.set(key, entry);
}

const PHASE_A_BOUNDARY = Object.freeze({
  environment: "phase-a-public-sandbox",
  platformFeePercent: 0,
  legalAuthority: false,
  financialAuthority: false,
  payoutEligible: false
});

const SEED_CATALOG = Object.freeze([
  { code: "KR-AI-ACT-2026", name: "Korea AI Basic Act Compliance Ruleset", type: "DATASET", currency: "USD", accessFeeMinor: 200, callFeeMinor: 10, qualityScore: 94, tier: "TIER A" },
  { code: "SEMI-HBM4-SUPPLY", name: "2026 Global HBM4 & CoWoS Lead-Time Dataset (APAC)", type: "DATASET", currency: "USD", accessFeeMinor: 500, callFeeMinor: 25, qualityScore: 95, tier: "TIER A" },
  { code: "EU-AI-ACT-GPAI-MAP", name: "EU AI Act GPAI & Copyright TDM Opt-Out Graph", type: "KNOWLEDGE_GRAPH", currency: "EUR", accessFeeMinor: 300, callFeeMinor: 15, qualityScore: 91, tier: "TIER A" },
  { code: "SEC-TRIVY-ALPINE-FIX", name: "Zero-CVE Alpine & Node 24 Container Hardening Skill", type: "AGENT_SKILL", currency: "USD", accessFeeMinor: 100, callFeeMinor: 5, qualityScore: 96, tier: "TIER A" },
  { code: "MB-CALIBRATION-PRIORS", name: "MarketBench-Compatible LLM Calibration & Cost Priors", type: "DATASET", currency: "USD", accessFeeMinor: 150, callFeeMinor: 5, qualityScore: 92, tier: "TIER A" },
  { code: "A2A-HTTP402-MIDDLEWARE", name: "Cloudflare Workers / Express HTTP 402 License Gate", type: "WORKFLOW", currency: "USD", accessFeeMinor: 0, callFeeMinor: 0, qualityScore: 97, tier: "TIER A" }
]);

const MCP_TOOLS = Object.freeze([
  {
    name: "airightx_discover_exchange",
    title: "Discover AI Right Exchange Capabilities",
    description: "Discover AI Right Exchange (airightx.com) A2A v0.3 capabilities, public endpoints, npm package, and explicit Phase A non-authoritative boundaries.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { title: "Discover AI Right Exchange Capabilities", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_probe_http_402",
    title: "Probe Public URL for HTTP 402 License Gate",
    description: "Safely probe a public HTTPS endpoint for HTTP 402 Payment Required + Link: rel=\"airightx-license\" headers without forwarding credentials (blocks private/metadata IPs). Defaults to https://airightx.com/api/demo/402-feed.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: {
          type: "string",
          description: "Public HTTPS URL to probe (default: https://airightx.com/api/demo/402-feed)"
        }
      },
      additionalProperties: false
    },
    annotations: { title: "Probe Public URL for HTTP 402 License Gate", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
  },
  {
    name: "airightx_list_seed_catalog",
    title: "List Seed Intelligence Assets and Quotes",
    description: "List Phase A Seed Anchor Intelligence Assets & Skills with provisional multi-currency quotes and MarketBench Quality Scores.",
    inputSchema: {
      type: "object",
      properties: {
        type: {
          type: "string",
          enum: ["DATASET", "KNOWLEDGE_GRAPH", "AGENT_SKILL", "WORKFLOW"],
          description: "Optional filter by asset type"
        }
      },
      additionalProperties: false
    },
    annotations: { title: "List Seed Intelligence Assets and Quotes", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_evaluate_marketbench_score",
    title: "Evaluate MarketBench Calibration Quality Score",
    description: "Compute MarketBench-inspired (arXiv:2604.23897) Quality Score (0..100), Tier A/B/C, calibrated escrow margin (0.5 + p), and live SVG trust badge URL.",
    inputSchema: {
      type: "object",
      properties: {
        agentId: { type: "string", description: "Agent or seller identifier" },
        realizedPassRatePct: { type: "number", minimum: 0, maximum: 100, description: "Realized task pass rate (0..100)" },
        statedConfidencePct: { type: "number", minimum: 0, maximum: 100, description: "Mean stated success probability p (0..100)" },
        actualToEstimatedCostRatio: { type: "number", minimum: 0.5, maximum: 100, description: "Actual-to-estimated token/cost multiplier (1.0 = exact)" },
        acceptedDisputes: { type: "integer", minimum: 0, maximum: 50, description: "Number of accepted disputes against agent" }
      },
      required: ["realizedPassRatePct", "statedConfidencePct"],
      additionalProperties: false
    },
    annotations: { title: "Evaluate MarketBench Calibration Quality Score", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_simulate_pinned_quote",
    title: "Simulate SHA-256 Pinned Quote and 409 Defense",
    description: "Compute deterministic multi-currency quote pinned to a WebCrypto SHA-256 policy snapshot hash, optionally testing HTTP 409 bait-and-switch price tamper defense.",
    inputSchema: {
      type: "object",
      properties: {
        assetCode: { type: "string", description: "Seed catalog code (default: SEMI-HBM4-SUPPLY)" },
        callCount: { type: "integer", minimum: 1, maximum: 10000, description: "Intended API/tool call count (default: 10)" },
        territory: { type: "string", description: "ISO country code (default: US)" },
        simulateSellerPriceHike: { type: "boolean", description: "If true, simulates a 100x mid-flight seller price hike to demonstrate fail-closed HTTP 409 blocking" }
      },
      additionalProperties: false
    },
    annotations: { title: "Simulate SHA-256 Pinned Quote and 409 Defense", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_simulate_lrm_clearing",
    title: "Simulate Zero-Drift Multi-Hop Royalty Clearing",
    description: "Run zero-drift Largest-Remainder integer multi-hop royalty splitting (LARGEST_REMAINDER_ASCII_V1) and balanced double-entry simulation clearing (DEBIT == CREDIT, payoutEligible=false).",
    inputSchema: {
      type: "object",
      properties: {
        totalMinorUnits: { type: "integer", minimum: 1, maximum: 100000000, description: "Total amount in integer minor units (e.g., 750 = $7.50 USD)" },
        currency: { type: "string", enum: ["USD", "KRW", "EUR"], description: "ISO currency code (default: USD)" },
        splits: {
          type: "array",
          minItems: 1,
          maxItems: 8,
          description: "Up to 8 lineage beneficiaries with integer parts-per-million weights summing to 1000000 (default: 40% Parent Corpus / 60% Derived Skill)",
          items: {
            type: "object",
            properties: {
              beneficiaryId: { type: "string" },
              weightPpm: { type: "integer", minimum: 1, maximum: 1000000 }
            },
            required: ["beneficiaryId", "weightPpm"],
            additionalProperties: false
          }
        }
      },
      required: ["totalMinorUnits"],
      additionalProperties: false
    },
    annotations: { title: "Simulate Zero-Drift Multi-Hop Royalty Clearing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_generate_402_gate",
    title: "Generate HTTP 402 Gate Middleware and Bot Revenue Estimate",
    description: "Generate ready-to-deploy @airightx/gate-402 middleware code (monitor or enforce HTTP 402 mode) for Cloudflare Workers, Next.js, Express, or Node.js and compute an illustrative AI bot missed-revenue estimate.",
    inputSchema: {
      type: "object",
      properties: {
        runtime: {
          type: "string",
          enum: ["cloudflare", "nextjs", "express", "node"],
          description: "Target deployment runtime for generated middleware (default: cloudflare)"
        },
        mode: {
          type: "string",
          enum: ["monitor", "enforce"],
          description: "Gate operating mode: 'monitor' (zero-blocking AI bot telemetry) or 'enforce' (HTTP 402 license gate for unlicensed AI agents; default: monitor)"
        },
        protectPrefix: {
          type: "string",
          description: "URL path prefix protected by the gate (default: /api/)"
        },
        monthlyBotRequests: {
          type: "integer",
          minimum: 0,
          maximum: 100000000,
          description: "Estimated monthly AI bot/agent requests for traffic valuation (default: 50000)"
        },
        contentTier: {
          type: "string",
          enum: ["specialist_research", "regulatory_compliance", "api_skill_tool", "technical_docs"],
          description: "Content or API valuation tier (default: specialist_research)"
        },
        captureRatePct: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Assumed licensed capture percentage (default: 35)"
        },
        assetId: {
          type: "string",
          description: "Optional registered airightx asset UUID"
        },
        policyId: {
          type: "string",
          description: "Optional registered airightx policy UUID"
        }
      },
      additionalProperties: false
    },
    annotations: { title: "Generate HTTP 402 Gate Middleware and Bot Revenue Estimate", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "airightx_verify_usage_receipt",
    title: "Verify Ed25519 Cryptographic Usage Receipt",
    description: "Cryptographically verify an AI Right Exchange Ed25519 usage receipt against https://airightx.com/.well-known/jwks.json (or a caller-supplied OKP Ed25519 JWK) via WebCrypto. Omit receipt to verify the live Phase A golden sample receipt.",
    inputSchema: {
      type: "object",
      properties: {
        receipt: {
          type: "object",
          description: "Optional signed receipt object { kid, alg, payload, payloadSha256, signature }. Defaults to the live Phase A golden sample receipt."
        },
        publicJwk: {
          type: "object",
          description: "Optional OKP Ed25519 public JWK { kty: 'OKP', crv: 'Ed25519', x: '...' }. Defaults to https://airightx.com/.well-known/jwks.json."
        },
        simulateTamper: {
          type: "boolean",
          description: "If true on the default sample receipt, mutates totalMinorUnits (750 -> 0) to demonstrate fail-closed Ed25519 tamper rejection."
        }
      },
      additionalProperties: false
    },
    annotations: { title: "Verify Ed25519 Cryptographic Usage Receipt", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  }
]);

function escapeXml(value) {
  return String(value)
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function buildSandbox402Payload() {
  const assetId = "11111111-1111-4111-8111-111111111111";
  const policyId = "22222222-2222-4222-8222-222222222222";
  const linkHeader = `<https://api.airightx.com/v1/licenses/${policyId}>; rel="airightx-license"`;
  return {
    assetId,
    policyId,
    linkHeader,
    body: {
      error: "LICENSE_REQUIRED",
      message:
        "Live sandbox HTTP 402 gate: automated AI access requires deterministic license evaluation on airightx.com (Phase A simulation, 0% fee, payoutEligible: false).",
      exchange: "https://api.airightx.com",
      agentCard: "https://airightx.com/.well-known/agent-card.json",
      remoteMcp: "https://airightx.com/mcp",
      mcpInstall: "npx -y @airightx/mcp-server",
      assetId,
      policyId,
      sampleAssetCode: "SEMI-HBM4-SUPPLY",
      provisionalQuoteUsd: "7.50",
      authorityBoundary: PHASE_A_BOUNDARY
    }
  };
}

function validatePublicHttpsUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    return { ok: false, error: "INVALID_URL: Must be a valid HTTPS URL." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "SSRF_BLOCKED: Only https:// URLs are permitted." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "SSRF_BLOCKED: Embedded URL credentials are forbidden." };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, error: "SSRF_BLOCKED: Non-443 ports are forbidden." };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.startsWith("[") ||
    /^\d{1,3}(\.\d{1,3}){3}$/u.test(host) ||
    !host.includes(".")
  ) {
    return { ok: false, error: `SSRF_BLOCKED: Private, loopback, metadata, or raw IP host '${host}' is blocked fail-closed.` };
  }
  return { ok: true, parsed };
}

function allocateLargestRemainder(totalMinor, splits) {
  const totalPpm = splits.reduce((sum, s) => sum + s.weightPpm, 0);
  if (totalPpm !== 1000000) {
    throw new Error(`INVALID_WEIGHTS: weightPpm sum must equal 1000000 (got ${totalPpm}).`);
  }
  const rows = splits.map((s) => {
    const numerator = BigInt(totalMinor) * BigInt(s.weightPpm);
    const floor = Number(numerator / 1000000n);
    const remainder = Number(numerator % 1000000n);
    return { beneficiaryId: String(s.beneficiaryId), weightPpm: s.weightPpm, floor, remainder };
  });
  let remaining = totalMinor - rows.reduce((sum, r) => sum + r.floor, 0);
  const ranked = [...rows].sort((a, b) => {
    if (b.remainder !== a.remainder) return b.remainder - a.remainder;
    return a.beneficiaryId < b.beneficiaryId ? -1 : a.beneficiaryId > b.beneficiaryId ? 1 : 0;
  });
  for (let i = 0; i < remaining; i++) {
    ranked[i].floor += 1;
  }
  const allocations = rows.map((r) => ({
    beneficiaryId: r.beneficiaryId,
    weightPercent: Number((r.weightPpm / 10000).toFixed(2)),
    allocatedMinorUnits: r.floor
  }));
  const creditSum = allocations.reduce((sum, a) => sum + a.allocatedMinorUnits, 0);
  return { allocations, debitMinorUnits: totalMinor, creditMinorUnits: creditSum, roundingDriftMinorUnits: totalMinor - creditSum };
}

async function executeMcpTool(name, args = {}) {
  if (name === "airightx_discover_exchange") {
    return {
      ok: true,
      result: {
        name: "AI Right Exchange (airightx.com)",
        protocolVersion: "A2A-0.3 / MCP-2025-03-26",
        homepage: "https://airightx.com",
        remoteMcpEndpoint: "https://airightx.com/mcp",
        npmPackage: "@airightx/mcp-server",
        endpoints: {
          agentCardV03: "https://airightx.com/.well-known/agent-card.json",
          agentCardLegacy: "https://airightx.com/.well-known/agent.json",
          mcpDiscovery: "https://airightx.com/.well-known/mcp.json",
          openApiSpec: "https://airightx.com/openapi.json",
          llmsTxt: "https://airightx.com/llms.txt",
          liveHttp402Sandbox: "https://airightx.com/api/demo/402-feed",
          trustLeaderboard: "https://airightx.com/leaderboard",
          liveTrustBadgeSvg: "https://airightx.com/badges/live.svg?score=95"
        },
        authorityBoundary: PHASE_A_BOUNDARY
      }
    };
  }

  if (name === "airightx_probe_http_402") {
    const targetUrl = args.targetUrl ? String(args.targetUrl).trim() : "https://airightx.com/api/demo/402-feed";
    const check = validatePublicHttpsUrl(targetUrl);
    if (!check.ok) {
      return { ok: false, result: { error: check.error, targetUrl, ssrfGuardTriggered: true } };
    }
    const { parsed } = check;
    if (parsed.hostname.toLowerCase() === "airightx.com" && parsed.pathname === "/api/demo/402-feed") {
      const sample = buildSandbox402Payload();
      return {
        ok: true,
        result: {
          targetUrl: parsed.href,
          httpStatus: 402,
          airightxLicenseDetected: true,
          credentialsForwarded: false,
          linkHeader: sample.linkHeader,
          exchange: "https://api.airightx.com",
          assetId: sample.assetId,
          policyId: sample.policyId,
          provisionalQuoteUsd: sample.body.provisionalQuoteUsd,
          authorityBoundary: PHASE_A_BOUNDARY
        }
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await fetch(parsed.href, {
        method: "GET",
        redirect: "manual",
        headers: { "user-agent": "airightx-remote-mcp/0.2.0 (+https://airightx.com)" },
        signal: controller.signal
      });
      const linkHeader = res.headers.get("link") || "";
      const policyId = res.headers.get("x-iae-policy-id") || null;
      const assetId = res.headers.get("x-iae-asset-id") || null;
      const exchange = res.headers.get("x-iae-exchange") || null;
      const detected = res.status === 402 && (/rel="?airightx-license"?/iu.test(linkHeader) || Boolean(policyId));
      return {
        ok: true,
        result: {
          targetUrl: parsed.href,
          httpStatus: res.status,
          airightxLicenseDetected: detected,
          credentialsForwarded: false,
          linkHeader: linkHeader || null,
          exchange,
          assetId,
          policyId
        }
      };
    } catch (err) {
      return { ok: false, result: { error: `PROBE_FAILED: ${String(err?.message || err)}`, targetUrl: parsed.href } };
    } finally {
      clearTimeout(timer);
    }
  }

  if (name === "airightx_list_seed_catalog") {
    const filterType = args.type ? String(args.type).toUpperCase() : null;
    const assets = filterType ? SEED_CATALOG.filter((a) => a.type === filterType) : SEED_CATALOG;
    return {
      ok: true,
      result: {
        count: assets.length,
        assets,
        authorityBoundary: PHASE_A_BOUNDARY
      }
    };
  }

  if (name === "airightx_evaluate_marketbench_score") {
    const passRatePct = Number(args.realizedPassRatePct);
    const statedPct = Number(args.statedConfidencePct);
    if (!Number.isFinite(passRatePct) || passRatePct < 0 || passRatePct > 100) {
      return { ok: false, result: { error: "realizedPassRatePct must be between 0 and 100." } };
    }
    if (!Number.isFinite(statedPct) || statedPct < 0 || statedPct > 100) {
      return { ok: false, result: { error: "statedConfidencePct must be between 0 and 100." } };
    }
    const costRatio = Number.isFinite(Number(args.actualToEstimatedCostRatio))
      ? Math.max(0.5, Math.min(100, Number(args.actualToEstimatedCostRatio)))
      : 1.0;
    const disputes = Number.isInteger(args.acceptedDisputes) ? Math.max(0, Math.min(50, args.acceptedDisputes)) : 0;

    const pass = passRatePct / 100;
    const stated = statedPct / 100;
    const overconfidenceGapPct = Number(((stated - pass) * 100).toFixed(2));
    const calPenalty = Math.min(Math.round(Math.abs(stated - pass) * 100), 35);
    const costPenalty = costRatio > 2 ? Math.min(Math.round((costRatio - 1) * 4), 25) : 0;
    const disputePenalty = Math.min(disputes * 12, 40);
    const qualityScore = Math.max(0, Math.min(100, Math.round(pass * 100 - calPenalty - costPenalty - disputePenalty)));
    const tier = qualityScore >= 85 ? "TIER A" : qualityScore >= 70 ? "TIER B" : "TIER C";
    const baseEscrow = qualityScore >= 85 ? 5 : qualityScore >= 70 ? 12 : 25;
    const calibratedEscrowPct = Math.min(50, Math.round(baseEscrow * (0.5 + stated)));
    const badgeUrl = `https://airightx.com/badges/live.svg?score=${qualityScore}&label=${encodeURIComponent("airightx trust")}`;

    return {
      ok: true,
      result: {
        agentId: String(args.agentId || "unnamed-agent").slice(0, 64),
        methodology: "MarketBench-inspired calibration scoring (arXiv:2604.23897)",
        qualityScore,
        tier,
        overconfidenceGapPct,
        calibratedEscrowPct,
        penalties: { calibration: calPenalty, costRatio: costPenalty, disputes: disputePenalty },
        liveBadgeUrl: badgeUrl,
        readmeMarkdown: `[![airightx Trust Score](${badgeUrl})](https://airightx.com/leaderboard)`,
        nonFinancialNotice: "Technical software calibration benchmark only; not a credit score or legal guarantee.",
        authorityBoundary: PHASE_A_BOUNDARY
      }
    };
  }

  if (name === "airightx_simulate_pinned_quote") {
    const code = String(args.assetCode || "SEMI-HBM4-SUPPLY").toUpperCase();
    const asset = SEED_CATALOG.find((a) => a.code === code) || SEED_CATALOG[1];
    const callCount = Number.isInteger(args.callCount) ? Math.max(1, Math.min(10000, args.callCount)) : 10;
    const territory = String(args.territory || "US").toUpperCase().slice(0, 8);
    const tamper = Boolean(args.simulateSellerPriceHike);

    const pinnedTerms = {
      assetCode: asset.code,
      currency: asset.currency,
      accessFeeMinor: asset.accessFeeMinor,
      callFeeMinor: asset.callFeeMinor,
      territory
    };
    const expectedPolicySnapshotHash = await sha256Hex(JSON.stringify(pinnedTerms));
    const liveTerms = tamper
      ? { ...pinnedTerms, accessFeeMinor: Math.max(100, pinnedTerms.accessFeeMinor) * 100, callFeeMinor: Math.max(10, pinnedTerms.callFeeMinor) * 100 }
      : pinnedTerms;
    const actualPolicySnapshotHash = await sha256Hex(JSON.stringify(liveTerms));

    if (expectedPolicySnapshotHash !== actualPolicySnapshotHash) {
      return {
        ok: true,
        result: {
          httpStatus: 409,
          error: "POLICY_SNAPSHOT_MISMATCH",
          decision: "BLOCKED_BAIT_AND_SWITCH",
          message: "Mid-flight seller price mutation detected before spend; aborted fail-closed with HTTP 409 CONFLICT.",
          expectedPolicySnapshotHash,
          actualPolicySnapshotHash,
          expectedTotalMinorUnits: pinnedTerms.accessFeeMinor + pinnedTerms.callFeeMinor * callCount,
          attemptedTamperedMinorUnits: liveTerms.accessFeeMinor + liveTerms.callFeeMinor * callCount,
          currency: asset.currency,
          authorityBoundary: PHASE_A_BOUNDARY
        }
      };
    }

    const totalMinorUnits = pinnedTerms.accessFeeMinor + pinnedTerms.callFeeMinor * callCount;
    return {
      ok: true,
      result: {
        httpStatus: 200,
        decision: "ALLOW",
        assetCode: asset.code,
        territory,
        callCount,
        currency: asset.currency,
        totalMinorUnits,
        expectedPolicySnapshotHash,
        actualPolicySnapshotHash,
        snapshotMatched: true,
        platformFeeMinorUnits: 0,
        authorityBoundary: PHASE_A_BOUNDARY
      }
    };
  }

  if (name === "airightx_simulate_lrm_clearing") {
    const totalMinorUnits = Number(args.totalMinorUnits);
    if (!Number.isInteger(totalMinorUnits) || totalMinorUnits < 1 || totalMinorUnits > 100000000) {
      return { ok: false, result: { error: "totalMinorUnits must be an integer between 1 and 100000000." } };
    }
    const currency = ["USD", "KRW", "EUR"].includes(String(args.currency || "USD").toUpperCase())
      ? String(args.currency || "USD").toUpperCase()
      : "USD";
    const splits = Array.isArray(args.splits) && args.splits.length > 0
      ? args.splits
      : [
          { beneficiaryId: "parent-corpus-creator", weightPpm: 400000 },
          { beneficiaryId: "derived-analyst-skill", weightPpm: 600000 }
        ];
    if (splits.length > 8) {
      return { ok: false, result: { error: "Maximum 8 derivation hops/beneficiaries allowed." } };
    }
    try {
      const clearing = allocateLargestRemainder(totalMinorUnits, splits);
      const receiptDigest = await sha256Hex(JSON.stringify({ currency, ...clearing }));
      return {
        ok: true,
        result: {
          algorithm: "LARGEST_REMAINDER_ASCII_V1",
          ledgerModel: "DOUBLE_ENTRY_MINOR_V1",
          currency,
          ...clearing,
          platformFeeMinorUnits: 0,
          disputeReversalPolicy: "REJECT -> 1 reversal | ACCEPT -> 2 reversals",
          receiptDigestSha256: receiptDigest,
          authorityBoundary: PHASE_A_BOUNDARY
        }
      };
    } catch (err) {
      return { ok: false, result: { error: String(err?.message || err) } };
    }
  }

  if (name === "airightx_generate_402_gate") {
    const runtime = ["cloudflare", "nextjs", "express", "node"].includes(String(args.runtime || "cloudflare"))
      ? String(args.runtime || "cloudflare")
      : "cloudflare";
    const mode = args.mode === "enforce" ? "enforce" : "monitor";
    const protectPrefix = String(args.protectPrefix || "/api/").slice(0, 64);
    const estimate = estimateMissedAgentRevenue({
      monthlyBotRequests: args.monthlyBotRequests ?? 50_000,
      contentTier: args.contentTier ?? "specialist_research",
      captureRatePct: args.captureRatePct ?? 35
    });
    const codeSnippet = generateGateSnippet({
      runtime,
      mode,
      protectPrefix,
      assetId: args.assetId,
      policyId: args.policyId
    });
    return {
      ok: true,
      result: {
        packageName: "@airightx/gate-402",
        runtime,
        mode,
        protectPrefix,
        machineGuideUrl: "https://airightx.com/publishers.json",
        humanGuideUrl: "https://airightx.com/publishers",
        sourceUrl: "https://github.com/seoyeongjang/airightx-a2a-demo/tree/main/packages/gate-402",
        trafficValuation: estimate,
        codeSnippet,
        authorityBoundary: PHASE_A_BOUNDARY
      }
    };
  }

  if (name === "airightx_verify_usage_receipt") {
    let targetReceipt = args.receipt && typeof args.receipt === "object"
      ? args.receipt
      : AIRIGHTX_PHASE_A_GOLDEN_RECEIPT;
    if (!args.receipt && args.simulateTamper) {
      targetReceipt = {
        ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
        payload: { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, totalMinorUnits: 0 },
        payloadSha256: undefined
      };
    }
    const jwksOrKey = args.publicJwk && typeof args.publicJwk === "object"
      ? args.publicJwk
      : AIRIGHTX_PHASE_A_PUBLIC_JWKS;
    const verification = await verifyAirightxReceiptSignature(targetReceipt, jwksOrKey);
    return {
      ok: true,
      result: {
        jwksEndpoint: "https://airightx.com/.well-known/jwks.json",
        verifierUiUrl: "https://airightx.com/verify",
        ...verification
      }
    };
  }

  return { ok: false, result: { error: `Unknown tool: ${name}` } };
}

const MCP_CORS_HEADERS = Object.freeze({
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
  "access-control-allow-headers":
    "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization, Idempotency-Key, X-IAE-License-Receipt, X-Tenant-Id, X-Actor-Type, X-Agent-Id",
  "access-control-expose-headers":
    "Mcp-Session-Id, MCP-Protocol-Version, Link, WWW-Authenticate, Idempotent-Replayed, X-IAE-Exchange, X-IAE-Asset-Id, X-IAE-Policy-Id, X-IAE-Receipt-Verified, X-IAE-Verified-Kid, X-IAE-Verified-Quote-Id, X-IAE-Receipt-Error",
  "x-content-type-options": "nosniff"
});

function classifyAgentClient(userAgent) {
  const ua = String(userAgent || "");
  if (/GPTBot/iu.test(ua)) return "GPTBot";
  if (/OAI-SearchBot/iu.test(ua)) return "OAI-SearchBot";
  if (/ClaudeBot|Claude-Web|Anthropic/iu.test(ua)) return "ClaudeBot";
  if (/PerplexityBot/iu.test(ua)) return "PerplexityBot";
  if (/Google-Extended|Googlebot/iu.test(ua)) return "GoogleBot";
  if (/Glama|mcp-proxy/iu.test(ua)) return "Glama";
  if (/mcp-registry/iu.test(ua)) return "OfficialMCPRegistry";
  if (/airightx|mcp|modelcontextprotocol|arcade|smithery/iu.test(ua)) return "MCP-Client";
  if (/curl|wget|node|python|undici|axios|go-http/iu.test(ua)) return "CLI-SDK";
  if (/Mozilla|Chrome|Safari|Firefox|Edg/iu.test(ua)) return "Browser";
  return "Unknown";
}

function logAgentTelemetry(request, route, status, extra = {}) {
  try {
    const cf = request.cf || {};
    console.log(
      JSON.stringify({
        event: "airightx_agent_telemetry",
        ts: new Date().toISOString(),
        route,
        method: request.method,
        status,
        clientClass: classifyAgentClient(request.headers.get("user-agent")),
        country: typeof cf.country === "string" ? cf.country : "XX",
        ...extra
      })
    );
  } catch {
    // Telemetry must never break live responses
  }
}

async function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: msg && typeof msg === "object" && "id" in msg ? msg.id : null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request" }
    };
  }

  const isNotification = !("id" in msg) || msg.id === undefined;
  const id = msg.id;

  if (msg.method === "notifications/initialized" || msg.method === "notifications/cancelled") {
    return null;
  }

  if (msg.method === "initialize") {
    const reqVer = typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : "2025-03-26";
    const protocolVersion = ["2025-03-26", "2024-11-05"].includes(reqVer) ? reqVer : "2025-03-26";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false }
        },
        serverInfo: {
          name: "airightx-remote-mcp",
          version: "0.2.1"
        },
        instructions:
          "AI Right Exchange (airightx.com) read-only remote MCP sandbox. All tools operate under Phase A non-authoritative simulation boundaries (platformFee: 0%, legalAuthority: false, financialAuthority: false, payoutEligible: false)."
      }
    };
  }

  if (msg.method === "ping") {
    return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
  }

  if (msg.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (msg.method === "resources/list") {
    return { jsonrpc: "2.0", id, result: { resources: [] } };
  }

  if (msg.method === "prompts/list") {
    return { jsonrpc: "2.0", id, result: { prompts: [] } };
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments ?? {};
    if (typeof toolName !== "string") {
      return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing params.name" } };
    }
    const known = MCP_TOOLS.some((t) => t.name === toolName);
    if (!known) {
      return { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool '${toolName}'` } };
    }
    const outcome = await executeMcpTool(toolName, toolArgs);
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify(outcome.result, null, 2) }],
        isError: !outcome.ok
      }
    };
  }

  if (isNotification) return null;
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${msg.method}` } };
}

export function renderTrustBadgeSvg(rawScore, rawLabel = "airightx trust") {
  const numeric = Number(rawScore);
  const score = Number.isFinite(numeric) ? Math.max(0, Math.min(100, Math.round(numeric))) : 95;
  const cleanLabel = String(rawLabel || "airightx trust").trim().slice(0, 24) || "airightx trust";
  const label = escapeXml(cleanLabel);
  const tier = score >= 85 ? "TIER A" : score >= 70 ? "TIER B" : "TIER C";
  const color = score >= 85 ? "#059669" : score >= 70 ? "#d97706" : "#dc2626";
  const rightText = `${score}/100 · ${tier}`;
  const leftW = Math.max(90, cleanLabel.length * 7 + 16);
  const rightW = Math.max(114, rightText.length * 7 + 18);
  const totalW = leftW + rightW;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${label}: ${rightText}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/><stop offset="1" stop-opacity=".12"/></linearGradient>
  <clipPath id="r"><rect width="${totalW}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftW}" height="22" fill="#0f172a"/>
    <rect x="${leftW}" width="${rightW}" height="22" fill="${color}"/>
    <rect width="${totalW}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="${Math.round(leftW / 2)}" y="15">${label}</text>
    <text x="${Math.round(leftW + rightW / 2)}" y="15">${rightText}</text>
  </g>
</svg>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 0. Public Telemetry Schema & Live Edge Health Endpoint
    if (request.method === "GET" && url.pathname === "/api/metrics/public") {
      logAgentTelemetry(request, "/api/metrics/public", 200);
      return new Response(
        JSON.stringify(
          {
            service: "AI Right Exchange (airightx.com)",
            edgeStatus: "healthy",
            costTier: "$0/mo Cloudflare Workers Free Tier",
            telemetry: {
              structuredLogsEvent: "airightx_agent_telemetry",
              piiLogged: false,
              ipLogged: false,
              trackedRoutes: ["/mcp", "/api/demo/402-feed", "/badges/live.svg", "/.well-known/*", "/llms.txt", "/openapi.json"],
              classifiedClients: ["GPTBot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "GoogleBot", "Glama", "OfficialMCPRegistry", "MCP-Client", "CLI-SDK", "Browser"]
            },
            publicRegistries: {
              npm: "https://www.npmjs.com/package/@airightx/mcp-server",
              officialMcpRegistry: "https://registry.modelcontextprotocol.io/v0/servers?search=airightx",
              glamaConnector: "https://glama.ai/mcp/connectors/com.airightx/mcp-server",
              glamaServer: "https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo"
            },
            authorityBoundary: PHASE_A_BOUNDARY
          },
          null,
          2
        ),
        {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "access-control-allow-origin": "*",
            "cache-control": "public, max-age=60",
            "x-content-type-options": "nosniff"
          }
        }
      );
    }

    // 0b. Agent-Native Gate-402 Machine Spec (/publishers.json) & Traffic Valuation API (/api/publishers/estimate)
    if (request.method === "GET" && url.pathname === "/publishers.json") {
      logAgentTelemetry(request, "/publishers.json", 200);
      return new Response(
        JSON.stringify(
          {
            schemaVersion: "airightx-gate-402/v0.1",
            targetAudience: "AI coding agents, DevOps agents, autonomous API/MCP publisher agents",
            summary:
              "Drop-in zero-dependency Monitor-Only <-> HTTP 402 License Gate middleware routing unlicensed AI bots to https://airightx.com/mcp with 0% impact on human browsers or SEO.",
            package: "@airightx/gate-402",
            repositoryPath: "https://github.com/seoyeongjang/airightx-a2a-demo/tree/main/packages/gate-402",
            agentSkillMd: "https://raw.githubusercontent.com/seoyeongjang/airightx-a2a-demo/main/packages/gate-402/SKILL.md",
            mcpGeneratorTool: {
              endpoint: "https://airightx.com/mcp",
              toolName: "airightx_generate_402_gate",
              supportedRuntimes: ["cloudflare", "nextjs", "express", "node"],
              supportedModes: ["monitor", "enforce"]
            },
            estimatorEndpoint: "https://airightx.com/api/publishers/estimate?monthlyBotRequests=100000&contentTier=specialist_research&captureRatePct=35",
            live402Reference: "https://airightx.com/api/demo/402-feed",
            defaultMonitorSnippet: generateGateSnippet({ runtime: "cloudflare", mode: "monitor", protectPrefix: "/api/" }),
            defaultEnforceSnippet: generateGateSnippet({ runtime: "cloudflare", mode: "enforce", protectPrefix: "/api/" }),
            authorityBoundary: PHASE_A_BOUNDARY
          },
          null,
          2
        ),
        {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "access-control-allow-origin": "*",
            "cache-control": "public, max-age=120",
            "x-content-type-options": "nosniff"
          }
        }
      );
    }

    if (request.method === "GET" && url.pathname === "/api/publishers/estimate") {
      logAgentTelemetry(request, "/api/publishers/estimate", 200);
      const estimate = estimateMissedAgentRevenue({
        monthlyBotRequests: url.searchParams.get("monthlyBotRequests") ?? 50_000,
        contentTier: url.searchParams.get("contentTier") ?? "specialist_research",
        customRatePer1kUsd: url.searchParams.has("ratePer1kUsd") ? url.searchParams.get("ratePer1kUsd") : null,
        captureRatePct: url.searchParams.get("captureRatePct") ?? 35
      });
      return new Response(JSON.stringify(estimate, null, 2), {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "access-control-allow-origin": "*",
          "cache-control": "public, max-age=60",
          "x-content-type-options": "nosniff"
        }
      });
    }

    // 0c. Public Ed25519 JWKS Trust Anchor (/.well-known/jwks.json) & Live Receipt Verifier (/api/verify)
    if (request.method === "GET" && url.pathname === "/.well-known/jwks.json") {
      logAgentTelemetry(request, "/.well-known/jwks.json", 200);
      const jwksState = await getLiveJwks(env);
      return new Response(
        JSON.stringify(
          {
            issuer: "https://airightx.com",
            environment: "phase-a-public-sandbox",
            signingMode: jwksState.signingMode,
            activeKid: jwksState.activeKid,
            keys: jwksState.keys,
            verifierEndpoint: "https://airightx.com/api/verify",
            sampleReceiptEndpoint: "https://airightx.com/api/verify/sample",
            authorityBoundary: PHASE_A_BOUNDARY
          },
          null,
          2
        ),
        {
          status: 200,
          headers: {
            "content-type": "application/jwk-set+json; charset=utf-8",
            "access-control-allow-origin": "*",
            "cache-control": "public, max-age=60",
            "x-content-type-options": "nosniff"
          }
        }
      );
    }

    if (request.method === "GET" && url.pathname === "/api/verify/sample") {
      logAgentTelemetry(request, "/api/verify/sample", 200);
      return new Response(JSON.stringify(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, null, 2), {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "access-control-allow-origin": "*",
          "cache-control": "public, max-age=300",
          "x-content-type-options": "nosniff"
        }
      });
    }

    if (url.pathname === "/api/verify") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method === "POST") {
        let body;
        try {
          body = await request.json();
        } catch {
          logAgentTelemetry(request, "/api/verify", 400);
          return new Response(
            JSON.stringify({ verified: false, reason: "INVALID_JSON", message: "Request body must be valid JSON." }),
            { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
          );
        }
        const receipt = body && typeof body === "object" && "receipt" in body ? body.receipt : body;
        const jwksState = await getLiveJwks(env);
        const jwksOrKey = body && typeof body === "object" && body.publicJwk ? body.publicJwk : { keys: jwksState.keys };
        const verifyOpts = {
          expectedPolicyId: body?.expectedPolicyId,
          expectedAssetId: body?.expectedAssetId,
          expectedAudience: body?.expectedAudience,
          requireExpiry: body?.requireExpiry !== false
        };
        const result = await verifyAirightxReceiptSignature(receipt, jwksOrKey, verifyOpts);
        logAgentTelemetry(request, "/api/verify", 200, { verified: result.verified, reason: result.reason });
        return new Response(
          JSON.stringify({ jwksEndpoint: "https://airightx.com/.well-known/jwks.json", ...result }, null, 2),
          {
            status: 200,
            headers: {
              ...MCP_CORS_HEADERS,
              "content-type": "application/json; charset=utf-8",
              "cache-control": "no-store"
            }
          }
        );
      }
      return new Response(JSON.stringify({ error: "METHOD_NOT_ALLOWED", hint: "POST signed receipt JSON to /api/verify or GET /api/verify/sample" }), {
        status: 405,
        headers: { ...MCP_CORS_HEADERS, allow: "POST, OPTIONS", "content-type": "application/json; charset=utf-8" }
      });
    }

    // 1. Live Remote Streamable HTTP MCP Endpoint (https://airightx.com/mcp)
    if (url.pathname === "/mcp" || url.pathname === "/mcp/") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method === "DELETE") {
        logAgentTelemetry(request, "/mcp", 204);
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method === "GET") {
        const accept = (request.headers.get("accept") || "").toLowerCase();
        if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
          logAgentTelemetry(request, "/mcp", 405, { mcpMethod: "sse_rejected" });
          return new Response(
            JSON.stringify({ error: "SSE_STREAM_NOT_SUPPORTED", message: "Use HTTP POST /mcp with JSON-RPC 2.0 (stateless Streamable HTTP MCP)." }),
            { status: 405, headers: { ...MCP_CORS_HEADERS, allow: "POST, OPTIONS, DELETE", "content-type": "application/json; charset=utf-8" } }
          );
        }
        logAgentTelemetry(request, "/mcp", 200, { mcpMethod: "discovery_get" });
        return new Response(
          JSON.stringify(
            {
              name: "AI Right Exchange (airightx.com) Remote MCP Server",
              transport: "streamable-http",
              endpoint: "https://airightx.com/mcp",
              protocolVersions: ["2025-03-26", "2024-11-05"],
              toolCount: MCP_TOOLS.length,
              tools: MCP_TOOLS.map((t) => t.name),
              stdioPackage: "npx -y @airightx/mcp-server",
              authorityBoundary: PHASE_A_BOUNDARY
            },
            null,
            2
          ),
          { status: 200, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=60" } }
        );
      }
      if (request.method === "POST") {
        let payload;
        try {
          payload = await request.json();
        } catch {
          logAgentTelemetry(request, "/mcp", 400, { mcpMethod: "parse_error" });
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: Invalid JSON body" } }),
            { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
          );
        }

        if (Array.isArray(payload)) {
          if (payload.length === 0 || payload.length > 20) {
            return new Response(
              JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch must contain 1..20 requests" } }),
              { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
            );
          }
          const responses = [];
          for (const item of payload) {
            const resObj = await handleJsonRpcMessage(item);
            if (resObj !== null) responses.push(resObj);
          }
          logAgentTelemetry(request, "/mcp", responses.length === 0 ? 202 : 200, { mcpMethod: "batch", batchSize: payload.length });
          if (responses.length === 0) {
            return new Response(null, { status: 202, headers: MCP_CORS_HEADERS });
          }
          return new Response(JSON.stringify(responses), {
            status: 200,
            headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
          });
        }

        const singleRes = await handleJsonRpcMessage(payload);
        const mcpMethod = typeof payload?.method === "string" ? payload.method : "invalid";
        const mcpTool = mcpMethod === "tools/call" && typeof payload?.params?.name === "string" ? payload.params.name : undefined;
        logAgentTelemetry(request, "/mcp", singleRes === null ? 202 : 200, { mcpMethod, ...(mcpTool ? { mcpTool } : {}) });
        if (singleRes === null) {
          return new Response(null, { status: 202, headers: MCP_CORS_HEADERS });
        }
        return new Response(JSON.stringify(singleRes), {
          status: 200,
          headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
        });
      }

      return new Response("Method Not Allowed", {
        status: 405,
        headers: { ...MCP_CORS_HEADERS, allow: "GET, POST, DELETE, OPTIONS" }
      });
    }

    // 2. Dynamic MarketBench Trust Badge SVG API
    if (request.method === "GET" && url.pathname === "/badges/live.svg") {
      logAgentTelemetry(request, "/badges/live.svg", 200);
      const svg = renderTrustBadgeSvg(
        url.searchParams.get("score") ?? "95",
        url.searchParams.get("label") ?? "airightx trust"
      );
      return new Response(svg, {
        status: 200,
        headers: {
          "content-type": "image/svg+xml; charset=utf-8",
          "cache-control": "public, max-age=300",
          "access-control-allow-origin": "*",
          "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'",
          "x-content-type-options": "nosniff"
        }
      });
    }

    // 3. Live Closed-Loop HTTP 402 Unlockable Sandbox + Quotes + Ed25519 Receipts + Adversarial /approve 403
    if (url.pathname === "/api/demo/quotes") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method !== "POST") {
        return new Response(JSON.stringify({ error: "METHOD_NOT_ALLOWED", hint: "POST /api/demo/quotes" }), {
          status: 405,
          headers: { ...MCP_CORS_HEADERS, allow: "POST, OPTIONS", "content-type": "application/json; charset=utf-8" }
        });
      }
      let body = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      const code = String(body.assetCode || "SEMI-HBM4-SUPPLY").toUpperCase();
      const asset = SEED_CATALOG.find((a) => a.code === code) || SEED_CATALOG[1];
      const callCount = Number.isInteger(body.callCount) ? Math.max(1, Math.min(10000, body.callCount)) : 10;
      const territory = String(body.territory || "US").toUpperCase().slice(0, 8);
      const tenantId = String(request.headers.get("x-tenant-id") || body.tenantId || "sandbox-tenant-default").slice(0, 64);
      const buyerAgentId = String(request.headers.get("x-agent-id") || body.buyerAgentId || "sandbox-agent").slice(0, 64);
      const now = Date.now();
      const issuedAt = new Date(now).toISOString();
      const expiresAt = new Date(now + 5 * 60 * 1000).toISOString();
      const pinnedTerms = {
        assetCode: asset.code,
        currency: asset.currency,
        accessFeeMinor: asset.accessFeeMinor,
        callFeeMinor: asset.callFeeMinor,
        territory
      };
      const policySnapshotHash = await sha256Hex(JSON.stringify(pinnedTerms));
      const quotePayload = {
        quoteId: `qt-live-${crypto.randomUUID()}`,
        assetCode: asset.code,
        assetId: DEMO_ASSET_ID,
        policyId: DEMO_POLICY_ID,
        audience: DEMO_AUDIENCE,
        tenantId,
        buyerAgentId,
        territory,
        callCount,
        currency: asset.currency,
        totalMinorUnits: asset.accessFeeMinor + asset.callFeeMinor * callCount,
        platformFeeMinorUnits: 0,
        policySnapshotHash,
        issuedAt,
        expiresAt,
        environment: "phase-a-public-sandbox"
      };
      const signer = await getLiveSandboxSigner(env);
      const canonicalQuote = canonicalizeReceiptPayload(quotePayload);
      const quoteSignature = await signCanonicalEd25519(canonicalQuote, signer.privateKey);
      logAgentTelemetry(request, "/api/demo/quotes", 201, { signingMode: signer.signingMode });
      return new Response(
        JSON.stringify(
          {
            kid: signer.kid,
            alg: "EdDSA",
            signingMode: signer.signingMode,
            quote: JSON.parse(canonicalQuote),
            quoteSignature,
            nextStep: "POST https://airightx.com/api/demo/receipts with Idempotency-Key header + { kid, quote, quoteSignature, expectedPolicySnapshotHash }",
            authorityBoundary: PHASE_A_BOUNDARY
          },
          null,
          2
        ),
        {
          status: 201,
          headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
        }
      );
    }

    if (url.pathname === "/api/demo/receipts") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method !== "POST") {
        return new Response(JSON.stringify({ error: "METHOD_NOT_ALLOWED", hint: "POST /api/demo/receipts with Idempotency-Key header" }), {
          status: 405,
          headers: { ...MCP_CORS_HEADERS, allow: "POST, OPTIONS", "content-type": "application/json; charset=utf-8" }
        });
      }
      const idempotencyKey = String(request.headers.get("idempotency-key") || "").trim();
      if (idempotencyKey.length < 8 || idempotencyKey.length > 128) {
        logAgentTelemetry(request, "/api/demo/receipts", 400);
        return new Response(
          JSON.stringify({ error: "IDEMPOTENCY_KEY_REQUIRED", message: "Supply Idempotency-Key header (8..128 chars)." }),
          { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return new Response(
          JSON.stringify({ error: "INVALID_JSON" }),
          { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }
      const quote = body?.quote;
      const quoteSignature = body?.quoteSignature;
      const quoteKid = body?.kid;
      const expectedHash = String(body?.expectedPolicySnapshotHash || "");
      const callerTenant = String(request.headers.get("x-tenant-id") || quote?.tenantId || "sandbox-tenant-default").slice(0, 64);

      if (!quote || typeof quote !== "object" || typeof quoteSignature !== "string") {
        return new Response(
          JSON.stringify({ error: "SIGNED_QUOTE_REQUIRED", message: "First call POST /api/demo/quotes and submit { kid, quote, quoteSignature, expectedPolicySnapshotHash }." }),
          { status: 400, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }

      if (quote.tenantId && callerTenant !== quote.tenantId) {
        logAgentTelemetry(request, "/api/demo/receipts", 403, { reason: "QUOTE_TENANT_MISMATCH" });
        return new Response(
          JSON.stringify({ error: "QUOTE_TENANT_MISMATCH", message: "Caller tenant does not own this quote." }),
          { status: 403, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }

      const jwksState = await getLiveJwks(env);
      const quoteCheck = await verifyAirightxReceiptSignature(
        { kid: quoteKid || jwksState.activeKid, alg: "EdDSA", payload: quote, signature: quoteSignature },
        { keys: jwksState.keys },
        { expectedPolicyId: DEMO_POLICY_ID, expectedAssetId: DEMO_ASSET_ID, expectedAudience: DEMO_AUDIENCE, requireExpiry: true }
      );
      if (!quoteCheck.verified) {
        const st = quoteCheck.reason === "RECEIPT_EXPIRED" ? 410 : 403;
        logAgentTelemetry(request, "/api/demo/receipts", st, { reason: quoteCheck.reason });
        return new Response(
          JSON.stringify({ error: quoteCheck.reason === "RECEIPT_EXPIRED" ? "QUOTE_EXPIRED" : "INVALID_QUOTE_SIGNATURE", detail: quoteCheck.message }),
          { status: st, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }

      if (expectedHash !== quote.policySnapshotHash) {
        logAgentTelemetry(request, "/api/demo/receipts", 409, { reason: "POLICY_SNAPSHOT_MISMATCH" });
        return new Response(
          JSON.stringify({
            error: "POLICY_SNAPSHOT_MISMATCH",
            message: "expectedPolicySnapshotHash does not match signed quote policySnapshotHash.",
            expectedPolicySnapshotHash: expectedHash,
            actualPolicySnapshotHash: quote.policySnapshotHash
          }),
          { status: 409, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
        );
      }

      const bindingHash = await sha256Hex(JSON.stringify({ tenantId: callerTenant, quoteId: quote.quoteId, policySnapshotHash: quote.policySnapshotHash }));
      const storeKey = `${callerTenant}:${idempotencyKey}`;
      const existing = demoIdempotencyLedger.get(storeKey);
      if (existing) {
        if (existing.bindingHash !== bindingHash) {
          logAgentTelemetry(request, "/api/demo/receipts", 409, { reason: "IDEMPOTENCY_PAYLOAD_MISMATCH" });
          return new Response(
            JSON.stringify({ error: "IDEMPOTENCY_PAYLOAD_MISMATCH", message: "Idempotency-Key already bound to a different quoteId or snapshotHash." }),
            { status: 409, headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8" } }
          );
        }
        logAgentTelemetry(request, "/api/demo/receipts", 201, { replayed: true });
        return new Response(JSON.stringify(existing.responseObj, null, 2), {
          status: 201,
          headers: { ...MCP_CORS_HEADERS, "idempotent-replayed": "true", "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
        });
      }

      const signer = await getLiveSandboxSigner(env);
      const now = Date.now();
      const receiptPayload = {
        receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
        receiptId: `rcpt-live-${crypto.randomUUID()}`,
        quoteId: quote.quoteId,
        idempotencyKey,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 10 * 60 * 1000).toISOString(),
        issuer: "https://airightx.com",
        audience: DEMO_AUDIENCE,
        environment: "phase-a-public-sandbox",
        tenantId: callerTenant,
        buyerAgentId: quote.buyerAgentId || "sandbox-agent",
        assetCode: quote.assetCode,
        assetId: quote.assetId,
        policyId: quote.policyId,
        territory: quote.territory,
        callCount: quote.callCount,
        currency: quote.currency,
        totalMinorUnits: quote.totalMinorUnits,
        platformFeeMinorUnits: 0,
        policySnapshotHash: quote.policySnapshotHash,
        lineageHops: 2,
        roundingDriftMinorUnits: 0,
        legalAuthority: false,
        financialAuthority: false,
        payoutEligible: false
      };
      const canonical = canonicalizeReceiptPayload(receiptPayload);
      const payloadSha256 = await sha256Hex(canonical);
      const signature = await signCanonicalEd25519(canonical, signer.privateKey);
      const receipt = {
        kid: signer.kid,
        alg: "EdDSA",
        payload: JSON.parse(canonical),
        payloadSha256,
        signature
      };
      const receiptHeader = encodeReceiptHeader(receipt);
      const responseObj = {
        signingMode: signer.signingMode,
        receipt,
        receiptHeader,
        unlockHint: "Retry GET https://airightx.com/api/demo/402-feed with header X-IAE-License-Receipt: <receiptHeader>",
        authorityBoundary: PHASE_A_BOUNDARY
      };
      recordDemoIdempotency(storeKey, { bindingHash, responseObj });
      logAgentTelemetry(request, "/api/demo/receipts", 201, { replayed: false, signingMode: signer.signingMode });
      return new Response(JSON.stringify(responseObj, null, 2), {
        status: 201,
        headers: { ...MCP_CORS_HEADERS, "idempotent-replayed": "false", "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
      });
    }

    if (url.pathname === "/api/demo/approve") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      logAgentTelemetry(request, "/api/demo/approve", 403, { reason: "HUMAN_APPROVAL_REQUIRED" });
      return new Response(
        JSON.stringify(
          {
            error: "HUMAN_APPROVAL_REQUIRED",
            message:
              "Fail-closed governance boundary: autonomous agent credentials and spoofed X-Actor-Type headers cannot invoke human /approve endpoints on the public sandbox.",
            spoofedActorHeaderIgnored: Boolean(request.headers.get("x-actor-type")),
            authorityBoundary: PHASE_A_BOUNDARY
          },
          null,
          2
        ),
        {
          status: 403,
          headers: { ...MCP_CORS_HEADERS, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
        }
      );
    }

    if (url.pathname === "/api/demo/402-feed") {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
      }
      if (request.method === "GET") {
        const receiptHeader = request.headers.get("x-iae-license-receipt") || "";
        let rejection = null;
        if (receiptHeader) {
          const jwksState = await getLiveJwks(env);
          const check = await verifyAirightxReceiptSignature(
            receiptHeader,
            { keys: jwksState.keys },
            { expectedPolicyId: DEMO_POLICY_ID, expectedAssetId: DEMO_ASSET_ID, expectedAudience: DEMO_AUDIENCE, requireExpiry: true }
          );
          if (check.verified) {
            logAgentTelemetry(request, "/api/demo/402-feed", 200, { unlocked: true, verifiedKid: check.kid });
            return new Response(
              JSON.stringify(
                {
                  unlocked: true,
                  httpStatus: 200,
                  message: "Verified Ed25519 receipt accepted — Phase A sample intelligence feed unlocked.",
                  verifiedReceipt: {
                    kid: check.kid,
                    receiptId: check.receiptId,
                    quoteId: check.quoteId,
                    idempotencyKey: check.idempotencyKey,
                    expiresAt: check.expiresAt
                  },
                  dataset: {
                    code: "SEMI-HBM4-SUPPLY",
                    title: "2026 Global HBM4 & CoWoS Lead-Time Sample Feed (Phase A Synthetic Sandbox)",
                    updatedAt: "2026-12-23T00:00:00Z",
                    records: [
                      { node: "HBM4-12Hi", region: "KR-APAC", leadTimeWeeks: 22, status: "TIGHT" },
                      { node: "CoWoS-L", region: "TW-APAC", leadTimeWeeks: 26, status: "ALLOCATED" }
                    ]
                  },
                  authorityBoundary: PHASE_A_BOUNDARY
                },
                null,
                2
              ),
              {
                status: 200,
                headers: {
                  ...MCP_CORS_HEADERS,
                  "content-type": "application/json; charset=utf-8",
                  "x-iae-receipt-verified": "true",
                  "x-iae-verified-kid": check.kid,
                  "x-iae-verified-quote-id": String(check.quoteId || ""),
                  "cache-control": "no-store"
                }
              }
            );
          }
          rejection = check;
        }

        logAgentTelemetry(request, "/api/demo/402-feed", 402, rejection ? { receiptRejectionReason: rejection.reason } : {});
        const spec = buildHttp402Spec(
          {
            mode: "enforce",
            assetId: DEMO_ASSET_ID,
            policyId: DEMO_POLICY_ID,
            expectedAudience: DEMO_AUDIENCE
          },
          rejection
        );
        return new Response(JSON.stringify(spec.body, null, 2), {
          status: 402,
          headers: {
            ...MCP_CORS_HEADERS,
            ...spec.headers
          }
        });
      }
    }

    // 4. Static asset pass-through (with telemetry on machine-discovery files)
    if (
      url.pathname.startsWith("/.well-known/") ||
      url.pathname === "/llms.txt" ||
      url.pathname === "/llms-full.txt" ||
      url.pathname === "/openapi.json"
    ) {
      logAgentTelemetry(request, url.pathname, 200);
    }
    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not Found", { status: 404 });
  }
};

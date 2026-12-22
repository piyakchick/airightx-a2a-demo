import assert from "node:assert/strict";
import {
  classifyAiAgent,
  estimateMissedAgentRevenue,
  evaluateGateRequest,
  createCloudflareWorkerGate,
  createExpressGate,
  createNextMiddlewareGate,
  generateGateSnippet,
  AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  AIRIGHTX_PHASE_A_PUBLIC_JWKS,
  verifyAirightxReceiptSignature
} from "./index.mjs";

const events = [];
const baseOpts = {
  protectPrefixes: ["/api/", "/reports/"],
  assetId: "11111111-1111-4111-8111-111111111111",
  policyId: "22222222-2222-4222-8222-222222222222",
  onTelemetry: (ev) => events.push(ev),
  logJson: false
};

// 1. Agent classification
assert.equal(classifyAiAgent("GPTBot/1.0").agentClass, "GPTBot");
assert.equal(classifyAiAgent("ClaudeBot/1.0").isAiAgent, true);
assert.equal(classifyAiAgent("PerplexityBot/1.0").agentClass, "PerplexityBot");
assert.equal(classifyAiAgent("Mozilla/5.0 Chrome/131.0").isAiAgent, false);
assert.equal(classifyAiAgent("custom", { "x-agent-id": "agent-alpha" }).isAiAgent, true);

// 2. Monitor-only mode: NEVER blocks AI bots, emits telemetry & discovery Link header
const cfMonitor = createCloudflareWorkerGate({ ...baseOpts, mode: "monitor" });
const monitorRes = await cfMonitor(
  new Request("https://publisher.example/reports/hbm4-2026", {
    headers: { "user-agent": "ClaudeBot/1.0" }
  }),
  async () => new Response("report-body", { status: 200 })
);
assert.equal(monitorRes.status, 200);
assert.equal(monitorRes.headers.get("x-airightx-mode"), "monitor");
assert.ok((monitorRes.headers.get("link") || "").includes('rel="airightx-license"'));
assert.equal(events.at(-1).action, "monitor_observed");
assert.equal(events.at(-1).agentClass, "ClaudeBot");

// 3. Enforce mode: Returns HTTP 402 + machine instructions for unlicensed AI agents
const cfEnforce = createCloudflareWorkerGate({ ...baseOpts, mode: "enforce" });
const blocked402 = await cfEnforce(
  new Request("https://publisher.example/reports/hbm4-2026", {
    headers: { "user-agent": "GPTBot/1.0" }
  }),
  async () => new Response("should-not-reach", { status: 200 })
);
assert.equal(blocked402.status, 402);
assert.equal(blocked402.headers.get("x-iae-mcp"), "https://airightx.com/mcp");
const body402 = await blocked402.json();
assert.equal(body402.error, "LICENSE_REQUIRED");
assert.equal(body402.authorityBoundary.payoutEligible, false);

// 4. Enforce mode: Human browsers pass through 100% untouched
const humanPass = await cfEnforce(
  new Request("https://publisher.example/reports/hbm4-2026", {
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" }
  }),
  async () => new Response("human-ok", { status: 200 })
);
assert.equal(humanPass.status, 200);
assert.equal(await humanPass.text(), "human-ok");

// 5. Enforce mode: Licensed AI agent carrying X-IAE-License-Receipt passes through
const licensedPass = await cfEnforce(
  new Request("https://publisher.example/reports/hbm4-2026", {
    headers: {
      "user-agent": "PerplexityBot/1.0",
      "x-iae-license-receipt": "ed25519-verified-receipt-token-0001"
    }
  }),
  async () => new Response("licensed-ok", { status: 200 })
);
assert.equal(licensedPass.status, 200);
assert.equal(await licensedPass.text(), "licensed-ok");

// 6. Enforce mode: /.well-known/* and /llms.txt are always excluded fail-safe
const wellKnownPass = evaluateGateRequest(
  { userAgent: "GPTBot/1.0", pathname: "/.well-known/agent-card.json", method: "GET" },
  { ...baseOpts, mode: "enforce", protectPrefixes: ["/"] }
);
assert.equal(wellKnownPass.action, "pass");

// 7. Express & Next.js adapters
let expressStatus = 200;
const expressHeaders = {};
let expressSent = "";
const expressMw = createExpressGate({ ...baseOpts, mode: "enforce" });
expressMw(
  { path: "/api/data", method: "GET", headers: { "user-agent": "ClaudeBot/1.0" } },
  {
    status(c) { expressStatus = c; return this; },
    setHeader(k, v) { expressHeaders[k] = v; },
    send(b) { expressSent = b; }
  },
  () => { throw new Error("Should not call next() on enforce 402"); }
);
assert.equal(expressStatus, 402);
assert.ok(expressHeaders.link.includes("airightx-license"));
assert.ok(expressSent.includes("LICENSE_REQUIRED"));

const nextMw = createNextMiddlewareGate({ ...baseOpts, mode: "enforce" });
const nextRes = nextMw(
  new Request("https://publisher.example/api/data", { headers: { "user-agent": "GPTBot/1.0" } }),
  () => new Response("next-ok", { status: 200 })
);
assert.equal(nextRes.status, 402);

// 8. Revenue estimator + snippet generator
const est = estimateMissedAgentRevenue({ monthlyBotRequests: 100_000, contentTier: "specialist_research", captureRatePct: 35 });
assert.equal(est.grossMonthlyValueUsd, 2500);
assert.equal(est.estimatedAddressableMonthlyUsd, 875);
assert.equal(est.currentHttp403RevenueUsd, 0);

for (const rt of ["cloudflare", "express", "nextjs", "node"]) {
  const code = generateGateSnippet({ runtime: rt, mode: "enforce" });
  assert.ok(code.includes("@airightx/gate-402") && code.includes('mode: "enforce"'));
}

// 9. Real WebCrypto Ed25519 receipt verification (valid golden receipt bound to quoteId + idempotencyKey)
const validCheck = await verifyAirightxReceiptSignature(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, AIRIGHTX_PHASE_A_PUBLIC_JWKS);
assert.equal(validCheck.verified, true);
assert.equal(validCheck.reason, "VALID_ED25519_SIGNATURE");
assert.equal(validCheck.quoteId, "qt-phase-a-20261223-hbm4-0001");
assert.equal(validCheck.idempotencyKey, "idem-qt-hbm4-0001-agent-alpha");

// 10. Real WebCrypto Ed25519 tamper detection (mutating totalMinorUnits 750 -> 0 MUST FAIL CLOSED)
const tamperedReceipt = {
  ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  payload: { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, totalMinorUnits: 0 },
  payloadSha256: undefined
};
const tamperCheck = await verifyAirightxReceiptSignature(tamperedReceipt, AIRIGHTX_PHASE_A_PUBLIC_JWKS);
assert.equal(tamperCheck.verified, false);
assert.equal(tamperCheck.reason, "INVALID_ED25519_SIGNATURE");

// 11. Quote replay swap detection (mutating quoteId MUST FAIL CLOSED)
const swappedQuoteReceipt = {
  ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  payload: { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, quoteId: "qt-different-quote-9999" },
  payloadSha256: undefined
};
const quoteSwapCheck = await verifyAirightxReceiptSignature(swappedQuoteReceipt, AIRIGHTX_PHASE_A_PUBLIC_JWKS);
assert.equal(quoteSwapCheck.verified, false);
assert.equal(quoteSwapCheck.reason, "INVALID_ED25519_SIGNATURE");

console.log(JSON.stringify({
  package: "@airightx/gate-402",
  version: "0.1.0",
  checksPassed: "11/11",
  ed25519Verified: validCheck.verified,
  ed25519TamperBlocked: !tamperCheck.verified,
  quoteSwapBlocked: !quoteSwapCheck.verified,
  telemetryCapturedCount: events.length
}, null, 2));

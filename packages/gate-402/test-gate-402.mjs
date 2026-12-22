import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as ed25519Sign } from "node:crypto";
import {
  classifyAiAgent,
  estimateMissedAgentRevenue,
  evaluateGateRequest,
  createCloudflareWorkerGate,
  createExpressGate,
  createNextMiddlewareGate,
  generateGateSnippet,
  encodeReceiptHeader,
  canonicalizeReceiptPayload,
  AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  AIRIGHTX_PHASE_A_PUBLIC_JWKS,
  verifyAirightxReceiptSignature
} from "./index.mjs";

const events = [];
const baseOpts = {
  protectPrefixes: ["/api/", "/reports/"],
  assetId: "11111111-1111-4111-8111-111111111111",
  policyId: "22222222-2222-4222-8222-222222222222",
  expectedAudience: "airightx.com",
  jwks: AIRIGHTX_PHASE_A_PUBLIC_JWKS,
  onTelemetry: (ev) => events.push(ev),
  logJson: false
};

// 1. Agent classification
assert.equal(classifyAiAgent("GPTBot/1.0").agentClass, "GPTBot");
assert.equal(classifyAiAgent("ClaudeBot/1.0").isAiAgent, true);
assert.equal(classifyAiAgent("PerplexityBot/1.0").agentClass, "PerplexityBot");
assert.equal(classifyAiAgent("Mozilla/5.0 Chrome/131.0").isAiAgent, false);
assert.equal(classifyAiAgent("custom", { "x-agent-id": "agent-alpha" }).isAiAgent, true);

// 2. Monitor-only mode: NEVER blocks AI bots, emits telemetry, Link, and WWW-Authenticate
const cfMonitor = createCloudflareWorkerGate({ ...baseOpts, mode: "monitor" });
const monitorRes = await cfMonitor(
  new Request("https://airightx.com/reports/hbm4-2026", {
    headers: { "user-agent": "ClaudeBot/1.0" }
  }),
  async () => new Response("report-body", { status: 200 })
);
assert.equal(monitorRes.status, 200);
assert.equal(monitorRes.headers.get("x-airightx-mode"), "monitor");
assert.ok((monitorRes.headers.get("link") || "").includes('rel="airightx-license"'));
assert.ok((monitorRes.headers.get("www-authenticate") || "").startsWith("Airightx "));
assert.equal(events.at(-1).action, "monitor_observed");

// 3. Enforce mode: Returns HTTP 402 + WWW-Authenticate + Link for unlicensed AI agents
const cfEnforce = createCloudflareWorkerGate({ ...baseOpts, mode: "enforce" });
const blocked402 = await cfEnforce(
  new Request("https://airightx.com/reports/hbm4-2026", {
    headers: { "user-agent": "GPTBot/1.0" }
  }),
  async () => new Response("should-not-reach", { status: 200 })
);
assert.equal(blocked402.status, 402);
assert.ok((blocked402.headers.get("www-authenticate") || "").includes('policy="22222222-2222-4222-8222-222222222222"'));
const body402 = await blocked402.json();
assert.equal(body402.error, "LICENSE_REQUIRED");

// 4. SECURITY FIX CHECK: Fake 24-char header ("AAAA...") MUST FAIL CLOSED WITH HTTP 402!
const fakeBypassAttempt = await cfEnforce(
  new Request("https://airightx.com/reports/hbm4-2026", {
    headers: {
      "user-agent": "GPTBot/1.0",
      "x-iae-license-receipt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }
  }),
  async () => new Response("bypassed-bad", { status: 200 })
);
assert.equal(fakeBypassAttempt.status, 402, "Fake 24-char receipt MUST be rejected fail-closed!");
assert.equal(fakeBypassAttempt.headers.get("x-iae-receipt-error"), "MALFORMED_RECEIPT");

// 5. Enforce mode: Human browsers pass through 100% untouched
const humanPass = await cfEnforce(
  new Request("https://airightx.com/reports/hbm4-2026", {
    headers: { "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0" }
  }),
  async () => new Response("human-ok", { status: 200 })
);
assert.equal(humanPass.status, 200);
assert.equal(await humanPass.text(), "human-ok");

// 6. Enforce mode: Genuine Ed25519 base64url receipt UNLOCKS HTTP 200!
const validHeader = encodeReceiptHeader(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT);
const unlockedRes = await cfEnforce(
  new Request("https://airightx.com/reports/hbm4-2026", {
    headers: {
      "user-agent": "PerplexityBot/1.0",
      "x-iae-license-receipt": validHeader
    }
  }),
  async () => new Response("unlocked-hbm4-data", { status: 200 })
);
assert.equal(unlockedRes.status, 200);
assert.equal(unlockedRes.headers.get("x-iae-receipt-verified"), "true");
assert.equal(await unlockedRes.text(), "unlocked-hbm4-data");

// 7. Cross-publisher replay defense: Receipt for airightx.com presented to expensive-publisher.com -> REJECTED 402 (AUDIENCE_MISMATCH)!
const otherPublisherGate = createCloudflareWorkerGate({
  ...baseOpts,
  mode: "enforce",
  expectedAudience: "expensive-publisher.example"
});
const crossAudBlocked = await otherPublisherGate(
  new Request("https://expensive-publisher.example/reports/secret", {
    headers: { "user-agent": "PerplexityBot/1.0", "x-iae-license-receipt": validHeader }
  }),
  async () => new Response("should-not-unlock", { status: 200 })
);
assert.equal(crossAudBlocked.status, 402);
assert.equal(crossAudBlocked.headers.get("x-iae-receipt-error"), "AUDIENCE_MISMATCH");

// 8. Wrong policyId defense -> REJECTED 402 (POLICY_MISMATCH)!
const otherPolicyGate = createCloudflareWorkerGate({
  ...baseOpts,
  mode: "enforce",
  policyId: "99999999-9999-4999-8999-999999999999"
});
const wrongPolicyBlocked = await otherPolicyGate(
  new Request("https://airightx.com/reports/premium", {
    headers: { "user-agent": "PerplexityBot/1.0", "x-iae-license-receipt": validHeader }
  }),
  async () => new Response("should-not-unlock", { status: 200 })
);
assert.equal(wrongPolicyBlocked.status, 402);
assert.equal(wrongPolicyBlocked.headers.get("x-iae-receipt-error"), "POLICY_MISMATCH");

// 9. Expired receipt defense -> REJECTED 402 (RECEIPT_EXPIRED)!
const { privateKey: ephPriv, publicKey: ephPub } = generateKeyPairSync("ed25519");
const ephJwks = { keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "eph-1", x: ephPub.export({ format: "jwk" }).x }] };
const expiredPayload = { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, expiresAt: "2020-01-01T00:00:00.000Z" };
const expCanon = canonicalizeReceiptPayload(expiredPayload);
const expiredReceipt = {
  kid: "eph-1",
  alg: "EdDSA",
  payload: JSON.parse(expCanon),
  payloadSha256: createHash("sha256").update(expCanon, "utf8").digest("hex"),
  signature: ed25519Sign(null, Buffer.from(expCanon, "utf8"), ephPriv).toString("base64url")
};
const expiredCheck = await verifyAirightxReceiptSignature(expiredReceipt, ephJwks, {
  expectedPolicyId: baseOpts.policyId,
  expectedAudience: "airightx.com"
});
assert.equal(expiredCheck.verified, false);
assert.equal(expiredCheck.reason, "RECEIPT_EXPIRED");

// 10. Revoked signing key (kid) rejected fail-closed!
const revokedCheck = await verifyAirightxReceiptSignature(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, AIRIGHTX_PHASE_A_PUBLIC_JWKS, {
  revokedKids: ["airightx-phase-a-sandbox-ed25519-v1"]
});
assert.equal(revokedCheck.verified, false);
assert.equal(revokedCheck.reason, "REVOKED_SIGNING_KEY");

// 11. /.well-known/* and /llms.txt always excluded fail-safe
const wellKnownPass = evaluateGateRequest(
  { userAgent: "GPTBot/1.0", pathname: "/.well-known/agent-card.json", method: "GET" },
  { ...baseOpts, mode: "enforce", protectPrefixes: ["/"] }
);
assert.equal(wellKnownPass.action, "pass");

// 12. Express async adapter: rejects fake header 402 & unlocks with valid Ed25519 receipt!
const expressMw = createExpressGate({ ...baseOpts, mode: "enforce" });
let expStatus = 200;
const expHeaders = {};
await expressMw(
  { path: "/api/data", method: "GET", headers: { "user-agent": "ClaudeBot/1.0", "x-iae-license-receipt": "FAKE_24_CHAR_BYPASS_STRING" } },
  { status(c) { expStatus = c; return this; }, setHeader(k, v) { expHeaders[k] = v; }, send() {} },
  () => { throw new Error("Express must NOT bypass on fake header!"); }
);
assert.equal(expStatus, 402);
let nextCalled = false;
const expReqOk = { path: "/api/data", method: "GET", headers: { "user-agent": "ClaudeBot/1.0", "x-iae-license-receipt": validHeader } };
await expressMw(expReqOk, { status() { return this; }, setHeader() {}, send() {} }, () => { nextCalled = true; });
assert.equal(nextCalled, true);
assert.equal(expReqOk.airightxReceipt.verified, true);

// 13. Next.js async adapter: rejects unlicensed 402 & unlocks valid Ed25519 receipt!
const nextMw = createNextMiddlewareGate({ ...baseOpts, mode: "enforce" });
const nextBlocked = await nextMw(
  new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0" } }),
  () => new Response("next-ok", { status: 200 })
);
assert.equal(nextBlocked.status, 402);
const nextUnlocked = await nextMw(
  new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
  () => new Response("next-ok", { status: 200 })
);
assert.equal(nextUnlocked.status, 200);
assert.equal(nextUnlocked.headers.get("x-iae-receipt-verified"), "true");

// 14. Quote swap & amount tamper rejected fail-closed!
const swappedQuote = { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, payload: { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, quoteId: "qt-other" }, payloadSha256: undefined };
assert.equal((await verifyAirightxReceiptSignature(swappedQuote, AIRIGHTX_PHASE_A_PUBLIC_JWKS)).reason, "INVALID_ED25519_SIGNATURE");
const tamperedAmt = { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, payload: { ...AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload, totalMinorUnits: 0 }, payloadSha256: undefined };
assert.equal((await verifyAirightxReceiptSignature(tamperedAmt, AIRIGHTX_PHASE_A_PUBLIC_JWKS)).reason, "INVALID_ED25519_SIGNATURE");

// 15. Revenue estimator + snippet generator
const est = estimateMissedAgentRevenue({ monthlyBotRequests: 100_000, contentTier: "specialist_research", captureRatePct: 35 });
assert.equal(est.estimatedAddressableMonthlyUsd, 875);
for (const rt of ["cloudflare", "express", "nextjs", "node"]) {
  const code = generateGateSnippet({ runtime: rt, mode: "enforce" });
  assert.ok(code.includes("@airightx/gate-402") && code.includes("expectedAudience"));
}

console.log(JSON.stringify({
  package: "@airightx/gate-402",
  version: "0.2.0",
  checksPassed: "15/15",
  fake24CharBypassBlocked: true,
  expiredReceiptBlocked: true,
  crossPublisherAudienceBlocked: true,
  wrongPolicyBlocked: true,
  revokedKidBlocked: true,
  validEd25519Unlocked200: true,
  telemetryCapturedCount: events.length
}, null, 2));

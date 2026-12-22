import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as ed25519Sign } from "node:crypto";
import { createServer } from "node:http";
import {
  AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  AIRIGHTX_PHASE_A_SAMPLE_JWKS,
  QUOTE_SIGNING_DOMAIN,
  RECEIPT_SIGNING_DOMAIN,
  buildHttp402Spec,
  canonicalizeReceiptPayload,
  classifyAiAgent,
  clearJwksCache,
  createCloudflareWorkerGate,
  createExpressGate,
  createNextMiddlewareGate,
  encodeReceiptHeader,
  estimateMissedAgentRevenue,
  evaluateGateRequest,
  evaluateGateRequestAsync,
  fetchCachedJwks,
  generateGateSnippet,
  normalizeGatePathname,
  verifyAirightxQuoteSignature,
  verifyAirightxReceiptSignature
} from "./index.mjs";

const FIXED_NOW_MS = Date.parse("2026-12-23T01:00:00.000Z");

function makeKeypair(kid) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const jwk = {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    kid,
    x: publicKey.export({ format: "jwk" }).x
  };
  return { privateKey, jwk };
}

function signArtifact(domainPrefix, payload, kid, privateKey) {
  const canonical = canonicalizeReceiptPayload(payload);
  const payloadSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
  const signature = ed25519Sign(null, Buffer.from(`${domainPrefix}${canonical}`, "utf8"), privateKey).toString("base64url");
  return { kid, alg: "EdDSA", payload: JSON.parse(canonical), payloadSha256, signature };
}

const liveKey1 = makeKeypair("live-key-v1");
const liveKey2 = makeKeypair("live-key-v2");
const liveJwks = { keys: [liveKey1.jwk] };

const baseReceiptPayload = {
  artifactType: "USAGE_RECEIPT",
  receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
  receiptId: "rcpt-test-001",
  quoteId: "qt-test-001",
  idempotencyKey: "idem-test-0001",
  kid: liveKey1.jwk.kid,
  issuer: "https://airightx.com",
  audience: "airightx.com",
  assetId: "11111111-1111-4111-8111-111111111111",
  policyId: "22222222-2222-4222-8222-222222222222",
  policySnapshotHash: "a".repeat(64),
  issuedAt: "2026-12-23T00:55:00.000Z",
  expiresAt: "2026-12-23T01:10:00.000Z",
  totalMinorUnits: 750
};

const validReceipt = signArtifact(RECEIPT_SIGNING_DOMAIN, baseReceiptPayload, liveKey1.jwk.kid, liveKey1.privateKey);
const validHeader = encodeReceiptHeader(validReceipt);

const validQuotePayload = {
  artifactType: "QUOTE",
  quoteVersion: "AIRIGHTX_QUOTE_V1",
  quoteId: "qt-test-001",
  tenantId: "tenant-alpha",
  kid: liveKey1.jwk.kid,
  issuer: "https://airightx.com",
  audience: "airightx.com",
  assetId: "11111111-1111-4111-8111-111111111111",
  policyId: "22222222-2222-4222-8222-222222222222",
  policySnapshotHash: "a".repeat(64),
  issuedAt: "2026-12-23T00:55:00.000Z",
  expiresAt: "2026-12-23T01:05:00.000Z",
  totalMinorUnits: 750
};
const validQuote = signArtifact(QUOTE_SIGNING_DOMAIN, validQuotePayload, liveKey1.jwk.kid, liveKey1.privateKey);

const events = [];
const baseOpts = {
  protectPrefixes: ["/api/", "/reports/"],
  assetId: "11111111-1111-4111-8111-111111111111",
  policyId: "22222222-2222-4222-8222-222222222222",
  expectedAudience: "airightx.com",
  jwks: liveJwks,
  nowMs: FIXED_NOW_MS,
  onTelemetry: (ev) => events.push(ev),
  logJson: false
};

// 1. Agent classification
assert.equal(classifyAiAgent("GPTBot/1.0").agentClass, "GPTBot");
assert.equal(classifyAiAgent("ClaudeBot/1.0").isAiAgent, true);
assert.equal(classifyAiAgent("PerplexityBot/1.0").agentClass, "PerplexityBot");
assert.equal(classifyAiAgent("Mozilla/5.0 Chrome/131.0").isAiAgent, false);
assert.equal(classifyAiAgent("custom", { "x-agent-id": "agent-alpha" }).isAiAgent, true);

// 2. Domain separation: Quote-as-Receipt & Receipt-as-Quote MUST FAIL CLOSED!
const quoteAsReceipt = await verifyAirightxReceiptSignature(validQuote, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(quoteAsReceipt.verified, false);
assert.equal(quoteAsReceipt.reason, "INVALID_ARTIFACT_TYPE");

// Even if attacker tries to verify a quote signed under QUOTE_SIGNING_DOMAIN with spoofed receipt fields
const crossDomainForged = signArtifact(QUOTE_SIGNING_DOMAIN, baseReceiptPayload, liveKey1.jwk.kid, liveKey1.privateKey);
const crossDomainRes = await verifyAirightxReceiptSignature(crossDomainForged, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(crossDomainRes.verified, false);
assert.equal(crossDomainRes.reason, "INVALID_ED25519_SIGNATURE");

const receiptAsQuote = await verifyAirightxQuoteSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(receiptAsQuote.verified, false);
assert.equal(receiptAsQuote.reason, "INVALID_ARTIFACT_TYPE");

const validQuoteRes = await verifyAirightxQuoteSignature(validQuote, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(validQuoteRes.verified, true);

// 3. Golden sample fixture: verifies ONLY when allowSampleKey: true, BLOCKED on live gates!
const sampleVerified = await verifyAirightxReceiptSignature(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, AIRIGHTX_PHASE_A_SAMPLE_JWKS, {
  allowSampleKey: true,
  nowMs: FIXED_NOW_MS
});
assert.equal(sampleVerified.verified, true);
assert.equal(sampleVerified.audience, "sample.airightx.invalid");
assert.notEqual(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT.payload.policySnapshotHash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

const sampleBlockedDefault = await verifyAirightxReceiptSignature(AIRIGHTX_PHASE_A_GOLDEN_RECEIPT, AIRIGHTX_PHASE_A_SAMPLE_JWKS, {
  nowMs: FIXED_NOW_MS
});
assert.equal(sampleBlockedDefault.verified, false);
assert.equal(sampleBlockedDefault.reason, "SAMPLE_KEY_FORBIDDEN");

// 4. __proto__ smuggling defense + recursive JCS canonicalization!
const smuggledJson = JSON.stringify(validReceipt).replace(
  '"totalMinorUnits":750',
  '"totalMinorUnits":750,"__proto__":{"isAdmin":true}'
);
const smuggledRes = await verifyAirightxReceiptSignature(smuggledJson, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(smuggledRes.verified, false);
assert.equal(smuggledRes.reason, "FORBIDDEN_KEY");

const nestedA = canonicalizeReceiptPayload({ z: 1, nested: { b: 2, a: [{ d: 4, c: 3 }] } });
const nestedB = canonicalizeReceiptPayload({ nested: { a: [{ c: 3, d: 4 }], b: 2 }, z: 1 });
assert.equal(nestedA, nestedB, "Recursive JCS canonicalization must be order-independent for nested objects");

// 5. revokedKids bypass via deleted receipt.kid MUST FAIL CLOSED!
const strippedKidReceipt = { ...validReceipt, kid: undefined };
const strippedKidRes = await verifyAirightxReceiptSignature(strippedKidReceipt, liveJwks, {
  revokedKids: [liveKey1.jwk.kid],
  nowMs: FIXED_NOW_MS
});
assert.equal(strippedKidRes.verified, false);
assert.equal(strippedKidRes.reason, "MISSING_SIGNING_KID");

const revokedRes = await verifyAirightxReceiptSignature(validReceipt, liveJwks, {
  revokedKids: [liveKey1.jwk.kid],
  nowMs: FIXED_NOW_MS
});
assert.equal(revokedRes.verified, false);
assert.equal(revokedRes.reason, "REVOKED_SIGNING_KEY");

// 6. Algorithm, signature, digest, size, UTF-8, & time-skew error branches
assert.equal((await verifyAirightxReceiptSignature({ ...validReceipt, alg: "none" }, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "INVALID_ALGORITHM");
assert.equal((await verifyAirightxReceiptSignature({ ...validReceipt, payloadSha256: "0".repeat(64) }, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "PAYLOAD_SHA256_MISMATCH");
assert.equal((await verifyAirightxReceiptSignature({ ...validReceipt, signature: "abc+def/" }, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "INVALID_BASE64URL_SIGNATURE");
assert.equal((await verifyAirightxReceiptSignature({ ...validReceipt, signature: "AAAA" }, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "INVALID_SIGNATURE_LENGTH");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, { keys: [liveKey2.jwk] }, { nowMs: FIXED_NOW_MS })).reason, "UNKNOWN_SIGNING_KEY");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: NaN })).reason, "INVALID_VERIFIER_OPTIONS");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, maxSkewMs: Infinity })).reason, "INVALID_VERIFIER_OPTIONS");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: Date.parse("2026-12-23T00:00:00.000Z") })).reason, "RECEIPT_NOT_YET_VALID");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: Date.parse("2026-12-23T01:10:31.000Z"), maxSkewMs: 30_000 })).reason, "RECEIPT_EXPIRED");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: Date.parse("2026-12-23T01:10:29.000Z"), maxSkewMs: 30_000 })).verified, true);
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, maxTtlMs: 60_000 })).reason, "RECEIPT_TTL_EXCEEDED");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedAssetId: "99999999-9999-4999-8999-999999999999" })).reason, "ASSET_MISMATCH");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedPolicyId: "99999999-9999-4999-8999-999999999999" })).reason, "POLICY_MISMATCH");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedAudience: "other.example" })).reason, "AUDIENCE_MISMATCH");

const oversizedObj = { ...validReceipt, extra: "x".repeat(20_000) };
assert.equal((await verifyAirightxReceiptSignature(oversizedObj, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "RECEIPT_TOO_LARGE");

const badUtf8B64u = Buffer.from([0xff, 0xfe, 0xfd]).toString("base64url");
assert.equal((await verifyAirightxReceiptSignature(badUtf8B64u, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "MALFORMED_RECEIPT");

// 7. Monitor mode: RFC 9110 — NO WWW-Authenticate on 200 OK; Link + X-Airightx-Mode present
const cfMonitor = createCloudflareWorkerGate({ ...baseOpts, mode: "monitor" });
const monitorRes = await cfMonitor(
  new Request("https://airightx.com/reports/hbm4-2026", { headers: { "user-agent": "ClaudeBot/1.0" } }),
  async () => new Response("report-body", { status: 200 })
);
assert.equal(monitorRes.status, 200);
assert.equal(monitorRes.headers.get("x-airightx-mode"), "monitor");
assert.ok((monitorRes.headers.get("link") || "").includes('rel="airightx-license"'));
assert.equal(monitorRes.headers.get("www-authenticate"), null, "RFC 9110: monitor 200 OK must NOT emit WWW-Authenticate");

// 8. Enforce mode + path normalization bypass tests + challengePolicy:"all" + receipt-present UA bypass defense!
const cfEnforce = createCloudflareWorkerGate({ ...baseOpts, mode: "enforce" });
for (const trickyPath of [
  "/.well-known/../api/secret",
  "//api/secret",
  "/%61pi/secret",
  "/API/secret",
  "/api"
]) {
  const blocked = await cfEnforce(
    new Request(`https://airightx.com${trickyPath}`, { headers: { "user-agent": "GPTBot/1.0" } }),
    async () => new Response("SHOULD_NOT_BYPASS", { status: 200 })
  );
  assert.equal(blocked.status, 402, `Tricky path '${trickyPath}' MUST NOT bypass enforce mode!`);
}
assert.equal(normalizeGatePathname("/%ZZ").ok, false);

// Browser UA + challengePolicy:"all" MUST still be challenged 402!
const cfAllEnforce = createCloudflareWorkerGate({ ...baseOpts, mode: "enforce", challengePolicy: "all" });
const browserChallenged = await cfAllEnforce(
  new Request("https://airightx.com/api/secret", { headers: { "user-agent": "Mozilla/5.0 Chrome/131.0" } }),
  async () => new Response("SHOULD_NOT_BYPASS", { status: 200 })
);
assert.equal(browserChallenged.status, 402);

// Even in ai-only mode, invalid receipt header sent with browser UA MUST fail closed 402!
const browserBadReceipt = await cfEnforce(
  new Request("https://airightx.com/api/secret", {
    headers: { "user-agent": "Mozilla/5.0 Chrome/131.0", "x-iae-license-receipt": "FAKE_RECEIPT_HEADER" }
  }),
  async () => new Response("SHOULD_NOT_BYPASS", { status: 200 })
);
assert.equal(browserBadReceipt.status, 402);

// Genuine receipt unlocks 200!
const unlocked = await cfEnforce(
  new Request("https://airightx.com/api/secret", {
    headers: { "user-agent": "PerplexityBot/1.0", "x-iae-license-receipt": validHeader }
  }),
  async () => new Response("unlocked-ok", { status: 200 })
);
assert.equal(unlocked.status, 200);
assert.equal(unlocked.headers.get("x-iae-receipt-verified"), "true");

// 9. Sync evaluateGateRequest: rejects async thenable, { verified: false }, and throwing verifier!
assert.throws(
  () => evaluateGateRequest(
    { userAgent: "GPTBot/1.0", pathname: "/api/x", headers: { "x-iae-license-receipt": "abc" } },
    { ...baseOpts, mode: "enforce", verifyReceipt: async () => false }
  ),
  /ASYNC_VERIFIER_NOT_SUPPORTED_IN_SYNC_GATE/
);
const syncObjFalse = evaluateGateRequest(
  { userAgent: "GPTBot/1.0", pathname: "/api/x", headers: { "x-iae-license-receipt": "abc" } },
  { ...baseOpts, mode: "enforce", verifyReceipt: () => ({ verified: false, reason: "BAD_SIG" }) }
);
assert.equal(syncObjFalse.action, "enforce_402");
const syncThrow = evaluateGateRequest(
  { userAgent: "GPTBot/1.0", pathname: "/api/x", headers: { "x-iae-license-receipt": "abc" } },
  { ...baseOpts, mode: "enforce", verifyReceipt: () => { throw new Error("boom"); } }
);
assert.equal(syncThrow.action, "enforce_402");
const asyncThrow = await evaluateGateRequestAsync(
  { userAgent: "GPTBot/1.0", pathname: "/api/x", headers: { "x-iae-license-receipt": "abc" } },
  { ...baseOpts, mode: "enforce", verifyReceipt: async () => { throw new Error("boom"); } }
);
assert.equal(asyncThrow.action, "enforce_402");
assert.equal(asyncThrow.receiptVerification.reason, "VERIFIER_EXCEPTION");

// 10. Local HTTP JWKS server: caching, 500 -> JWKS_UNAVAILABLE, and key-rotation auto-refresh!
let jwksMode = "key1";
let jwksFetchCount = 0;
const jwksServer = createServer((req, res) => {
  jwksFetchCount += 1;
  if (jwksMode === "error") {
    res.writeHead(500);
    return res.end("internal error");
  }
  const keys = jwksMode === "key1" ? [liveKey1.jwk] : [liveKey1.jwk, liveKey2.jwk];
  res.writeHead(200, { "content-type": "application/jwk-set+json" });
  res.end(JSON.stringify({ keys }));
});
await new Promise((resolve) => jwksServer.listen(0, "127.0.0.1", resolve));
const { port: jwksPort } = jwksServer.address();
const localJwksUrl = `http://127.0.0.1:${jwksPort}/.well-known/jwks.json`;

try {
  clearJwksCache();
  // HTTPS required unless allowInsecureLocalhost: true
  await assert.rejects(() => fetchCachedJwks(localJwksUrl, 60_000), /JWKS_HTTPS_REQUIRED/);

  // 10a. Initial fetch + cache hit
  const remoteGate = createCloudflareWorkerGate({
    ...baseOpts,
    jwks: undefined,
    jwksUrl: localJwksUrl,
    allowInsecureLocalhost: true,
    mode: "enforce"
  });
  const ok1 = await remoteGate(
    new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
    async () => new Response("ok", { status: 200 })
  );
  assert.equal(ok1.status, 200);
  const ok2 = await remoteGate(
    new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
    async () => new Response("ok", { status: 200 })
  );
  assert.equal(ok2.status, 200);
  assert.equal(jwksFetchCount, 1, "Second verification must hit JWKS cache");

  // 10b. Key rotation: server rotates to key2 -> receipt signed by key2 triggers 1 force-refresh and succeeds!
  jwksMode = "key2";
  const rotatedReceipt = signArtifact(
    RECEIPT_SIGNING_DOMAIN,
    { ...baseReceiptPayload, receiptId: "rcpt-rot-2", kid: liveKey2.jwk.kid },
    liveKey2.jwk.kid,
    liveKey2.privateKey
  );
  const rotOk = await remoteGate(
    new Request("https://airightx.com/api/data", {
      headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": encodeReceiptHeader(rotatedReceipt) }
    }),
    async () => new Response("ok-rotated", { status: 200 })
  );
  assert.equal(rotOk.status, 200);
  assert.equal(jwksFetchCount, 2, "UNKNOWN_SIGNING_KEY must trigger one bounded JWKS force-refresh");

  // 10c. JWKS HTTP 500 -> fail-closed 402 JWKS_UNAVAILABLE
  clearJwksCache();
  jwksMode = "error";
  const unavail = await remoteGate(
    new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
    async () => new Response("SHOULD_NOT_PASS", { status: 200 })
  );
  assert.equal(unavail.status, 402);
  assert.equal(unavail.headers.get("x-iae-receipt-error"), "JWKS_UNAVAILABLE");
} finally {
  jwksServer.close();
}

// 11. Express mounted router originalUrl + case-insensitive protection + Next.js adapter
const expressMw = createExpressGate({ ...baseOpts, mode: "enforce" });
let expStatus = 200;
await expressMw(
  { originalUrl: "/API/data?foo=1", path: "/data", method: "GET", headers: { "user-agent": "ClaudeBot/1.0" } },
  { status(c) { expStatus = c; return this; }, setHeader() {}, send() {} },
  () => { throw new Error("Express must NOT bypass on uppercase /API/data!"); }
);
assert.equal(expStatus, 402);

const nextMw = createNextMiddlewareGate({ ...baseOpts, mode: "enforce" });
const nextUnlocked = await nextMw(
  new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
  () => new Response("next-ok", { status: 200 })
);
assert.equal(nextUnlocked.status, 200);

// 12. Estimator captureRatePct=0 + Snippet code injection rejection + nextMachineSteps accuracy
const zeroCap = estimateMissedAgentRevenue({ monthlyBotRequests: 100_000, captureRatePct: 0 });
assert.equal(zeroCap.assumedLicensedCapturePct, 0, "captureRatePct=0 must NOT coerce to 35");
assert.equal(zeroCap.estimatedAddressableMonthlyUsd, 0);
assert.equal(zeroCap.phaseAActualPayoutUsd, 0);

assert.throws(() => generateGateSnippet({ protectPrefix: '/api/\\"; process.exit(1); //' }), /INVALID_PROTECT_PREFIX/);
assert.throws(() => generateGateSnippet({ assetId: "not-a-uuid" }), /INVALID_ASSET_ID/);
assert.throws(() => generateGateSnippet({ expectedAudience: "bad host; alert(1)" }), /INVALID_EXPECTED_AUDIENCE/);

for (const rt of ["cloudflare", "express", "nextjs", "node"]) {
  const code = generateGateSnippet({ runtime: rt, mode: "enforce", expectedAudience: "api.example.com" });
  assert.ok(code.includes("@airightx/gate-402") && code.includes('"api.example.com"') && !code.includes("evaluateGateRequest("));
}

const spec402 = buildHttp402Spec({ mode: "enforce" });
assert.ok(!spec402.headers.link.includes("api.airightx.com"), "Link header must point to live airightx.com");
assert.ok(spec402.body.nextMachineSteps[1].includes("quoteSignature"), "nextMachineSteps must include quoteSignature");

console.log(JSON.stringify({
  package: "@airightx/gate-402",
  version: "0.2.1",
  allHardenedChecksPassed: true,
  domainSeparationVerified: true,
  protoSmugglingBlocked: true,
  revokedKidBypassBlocked: true,
  pathTraversalBlocked: true,
  jwksCacheAndRotationVerified: true,
  snippetInjectionBlocked: true,
  telemetryCapturedCount: events.length
}, null, 2));

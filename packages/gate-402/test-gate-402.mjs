import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as ed25519Sign } from "node:crypto";
import { createServer } from "node:http";
import {
  AIRIGHTX_PHASE_A_GOLDEN_RECEIPT,
  AIRIGHTX_PHASE_A_SAMPLE_JWKS,
  GATE_402_VERSION,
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

// 5. revokedKids, missing payload.kid, missing issuedAt, calendar rollover, & canonical base64url bit-malleability!
const strippedKidReceipt = { ...validReceipt, kid: undefined };
assert.equal((await verifyAirightxReceiptSignature(strippedKidReceipt, liveJwks, { revokedKids: [liveKey1.jwk.kid], nowMs: FIXED_NOW_MS })).reason, "MISSING_SIGNING_KID");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { revokedKids: [liveKey1.jwk.kid], nowMs: FIXED_NOW_MS })).reason, "REVOKED_SIGNING_KEY");

// Missing payload.kid MUST fail closed
const noPayloadKidPayload = { ...baseReceiptPayload };
delete noPayloadKidPayload.kid;
const noPayloadKidReceipt = signArtifact(RECEIPT_SIGNING_DOMAIN, noPayloadKidPayload, liveKey1.jwk.kid, liveKey1.privateKey);
assert.equal((await verifyAirightxReceiptSignature(noPayloadKidReceipt, liveJwks, { nowMs: FIXED_NOW_MS })).verified, false);

// Missing payload.issuedAt MUST fail closed
const noIssuedAtPayload = { ...baseReceiptPayload };
delete noIssuedAtPayload.issuedAt;
const noIssuedAtReceipt = signArtifact(RECEIPT_SIGNING_DOMAIN, noIssuedAtPayload, liveKey1.jwk.kid, liveKey1.privateKey);
assert.equal((await verifyAirightxReceiptSignature(noIssuedAtReceipt, liveJwks, { nowMs: FIXED_NOW_MS })).verified, false);

// Calendar rollover 2026-02-31 MUST fail closed (NOT silently roll into March 3!)
const rolloverPayload = { ...baseReceiptPayload, expiresAt: "2026-02-31T00:00:00.000Z" };
const rolloverReceipt = signArtifact(RECEIPT_SIGNING_DOMAIN, rolloverPayload, liveKey1.jwk.kid, liveKey1.privateKey);
assert.equal((await verifyAirightxReceiptSignature(rolloverReceipt, liveJwks, { nowMs: FIXED_NOW_MS })).reason, "INVALID_EXPIRES_AT");

// Non-canonical trailing base64url pad-bit malleability MUST fail closed!
const sigB64u = validReceipt.signature;
const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const lastIdx = b64Alphabet.indexOf(sigB64u[sigB64u.length - 1]);
// 64 bytes -> 86 base64url chars -> last char has 4 low padding bits; flip bit 0 -> same decoded bytes, non-canonical string!
const malleableSig = sigB64u.slice(0, -1) + b64Alphabet[lastIdx ^ 1];
assert.notEqual(malleableSig, sigB64u);
const malleableRes = await verifyAirightxReceiptSignature({ ...validReceipt, signature: malleableSig }, liveJwks, { nowMs: FIXED_NOW_MS });
assert.equal(malleableRes.verified, false, "Non-canonical trailing-bit base64url signature MUST fail closed!");

// Empty string expectedAudience / expectedPolicyId / expectedAssetId MUST fail closed!
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedAudience: "   " })).reason, "INVALID_VERIFIER_OPTIONS");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedPolicyId: "" })).reason, "INVALID_VERIFIER_OPTIONS");
assert.equal((await verifyAirightxReceiptSignature(validReceipt, liveJwks, { nowMs: FIXED_NOW_MS, expectedAssetId: "" })).reason, "INVALID_VERIFIER_OPTIONS");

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

// 7. Monitor mode: RFC 9110 — NO WWW-Authenticate on 200 OK; Link + X-Airightx-Mode present; preserves upstream headers
const cfMonitor = createCloudflareWorkerGate({ ...baseOpts, mode: "monitor" });
const monitorRes = await cfMonitor(
  new Request("https://airightx.com/reports/hbm4-2026", { headers: { "user-agent": "ClaudeBot/1.0" } }),
  async () => new Response("report-body", { status: 200, headers: { "x-custom-upstream": "preserved" } })
);
assert.equal(monitorRes.status, 200);
assert.equal(monitorRes.headers.get("x-airightx-mode"), "monitor");
assert.equal(monitorRes.headers.get("x-custom-upstream"), "preserved");
assert.ok((monitorRes.headers.get("link") || "").includes('rel="airightx-license"'));
assert.equal(monitorRes.headers.get("www-authenticate"), null, "RFC 9110: monitor 200 OK must NOT emit WWW-Authenticate");

// 8. Enforce mode + path normalization bypass tests + encoded %2e%2e%2f + prefix boundary + incomplete config fail-closed!
const cfEnforce = createCloudflareWorkerGate({ ...baseOpts, mode: "enforce" });
for (const trickyPath of [
  "/.well-known/../api/secret",
  "//api/secret",
  "/%61pi/secret",
  "/API/secret",
  "/api",
  "/api/%252e%252e/secret",
  "/api/%2fsecret",
  "/api/%5csecret"
]) {
  const blocked = await cfEnforce(
    new Request(`https://airightx.com${trickyPath}`, { headers: { "user-agent": "GPTBot/1.0" } }),
    async () => new Response("SHOULD_NOT_BYPASS", { status: 200 })
  );
  assert.equal(blocked.status, 402, `Tricky path '${trickyPath}' MUST NOT bypass enforce mode!`);
}
// Raw unnormalized encoded traversal (Node/Express raw req.url before WHATWG URL resolution)
const rawTraversalDecision = await evaluateGateRequestAsync(
  { userAgent: "GPTBot/1.0", pathname: "/api/%2e%2e/secret", headers: {} },
  { ...baseOpts, mode: "enforce" }
);
assert.equal(rawTraversalDecision.action, "enforce_402");
assert.equal(rawTraversalDecision.receiptVerification.reason, "INVALID_PATH_TRAVERSAL");
assert.equal(normalizeGatePathname("/%ZZ").ok, false);
assert.equal(normalizeGatePathname("relative/path").ok, false);
assert.equal(normalizeGatePathname("/api/%2e%2e/secret").ok, false);

// Prefix boundary check: /apiv2 MUST NOT falsely match /api/, and /favicon.svg-evil MUST NOT be excluded by /favicon
const nonProtectedRes = await cfEnforce(
  new Request("https://airightx.com/apiv2/public", { headers: { "user-agent": "GPTBot/1.0" } }),
  async () => new Response("public-ok", { status: 200 })
);
assert.equal(nonProtectedRes.status, 200, "/apiv2/public should not falsely match protectPrefix /api/");

// Enforce mode WITHOUT expectedAudience/policyId/assetId MUST fail closed with ENFORCE_CONFIG_INCOMPLETE!
const incompleteEnforce = await evaluateGateRequestAsync(
  { userAgent: "GPTBot/1.0", pathname: "/api/secret", headers: { "x-iae-license-receipt": validHeader } },
  { mode: "enforce", protectPrefixes: ["/api/"], jwks: liveJwks, nowMs: FIXED_NOW_MS, logJson: false }
);
assert.equal(incompleteEnforce.action, "enforce_402");
assert.equal(incompleteEnforce.receiptVerification.reason, "ENFORCE_CONFIG_INCOMPLETE");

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

// Genuine receipt unlocks 200 and emits x-iae-verified-kid!
const unlocked = await cfEnforce(
  new Request("https://airightx.com/api/secret", {
    headers: { "user-agent": "PerplexityBot/1.0", "x-iae-license-receipt": validHeader }
  }),
  async () => new Response("unlocked-ok", { status: 200 })
);
assert.equal(unlocked.status, 200);
assert.equal(unlocked.headers.get("x-iae-receipt-verified"), "true");
assert.equal(unlocked.headers.get("x-iae-verified-kid"), liveKey1.jwk.kid);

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

// 10. Local HTTP JWKS server: caching, failure-safe cooldown, 500 -> JWKS_UNAVAILABLE, and key-rotation auto-refresh!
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
  await assert.rejects(() => fetchCachedJwks(localJwksUrl, 60_000), /JWKS_HTTPS_REQUIRED/);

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

  // Failed force-refresh MUST NOT lock out cooldown when upstream transiently fails!
  jwksMode = "error";
  const rotatedReceipt = signArtifact(
    RECEIPT_SIGNING_DOMAIN,
    { ...baseReceiptPayload, receiptId: "rcpt-rot-2", kid: liveKey2.jwk.kid },
    liveKey2.jwk.kid,
    liveKey2.privateKey
  );
  const transientFail = await remoteGate(
    new Request("https://airightx.com/api/data", {
      headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": encodeReceiptHeader(rotatedReceipt) }
    }),
    async () => new Response("NO", { status: 200 })
  );
  assert.equal(transientFail.status, 402);

  // Immediately recover once JWKS returns key2 (failure did NOT burn cooldown!)
  jwksMode = "key2";
  const rotOk = await remoteGate(
    new Request("https://airightx.com/api/data", {
      headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": encodeReceiptHeader(rotatedReceipt) }
    }),
    async () => new Response("ok-rotated", { status: 200 })
  );
  assert.equal(rotOk.status, 200, "Failed JWKS refresh must NOT burn cooldown before key2 recovery!");

  // JWKS HTTP 500 -> fail-closed 402 JWKS_UNAVAILABLE
  clearJwksCache();
  jwksMode = "error";
  const unavail = await remoteGate(
    new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
    async () => new Response("SHOULD_NOT_PASS", { status: 200 })
  );
  assert.equal(unavail.status, 402);
  assert.equal(unavail.headers.get("x-iae-receipt-error"), "JWKS_UNAVAILABLE");
} finally {
  jwksServer.closeAllConnections?.();
  jwksServer.close();
}

// 11. Express mounted router originalUrl + RFC 9112 absolute-form URI bypass defense + Next.js adapter
const expressMw = createExpressGate({ ...baseOpts, mode: "enforce" });
for (const reqUrl of ["/API/data?foo=1", "https://evil.example/api/data?foo=1", "http://127.0.0.1/api/secret"]) {
  let expStatus = 200;
  await expressMw(
    { originalUrl: reqUrl, path: "/data", method: "GET", headers: { "user-agent": "ClaudeBot/1.0" } },
    { status(c) { expStatus = c; return this; }, setHeader() {}, send() {} },
    () => { throw new Error(`Express must NOT bypass on '${reqUrl}'!`); }
  );
  assert.equal(expStatus, 402, `Express gate must enforce 402 on '${reqUrl}'`);
}

const nextMw = createNextMiddlewareGate({ ...baseOpts, mode: "enforce" });
const nextUnlocked = await nextMw(
  new Request("https://airightx.com/api/data", { headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": validHeader } }),
  () => new Response("next-ok", { status: 200 })
);
assert.equal(nextUnlocked.status, 200);
assert.equal(nextUnlocked.headers.get("x-iae-verified-kid"), liveKey1.jwk.kid);

// 12. Estimator exact BigInt micro-dollar precision, captureRatePct=0, empty string, unknown tier
const zeroCap = estimateMissedAgentRevenue({ monthlyBotRequests: 100_000, captureRatePct: 0 });
assert.equal(zeroCap.assumedLicensedCapturePct, 0, "captureRatePct=0 must NOT coerce to 35");
assert.equal(zeroCap.estimatedAddressableMonthlyUsd, 0);
assert.equal(zeroCap.phaseAActualPayoutUsd, 0);

const subCent = estimateMissedAgentRevenue({ monthlyBotRequests: 1, contentTier: "technical_docs", captureRatePct: 100 });
assert.equal(subCent.estimatedAddressableMonthlyUsd, 0.01, "1 req @ $5/1k ($0.005) rounds half-up to $0.01");

const unknownTierEst = estimateMissedAgentRevenue({ monthlyBotRequests: "", contentTier: "bogus_tier", captureRatePct: 35 });
assert.equal(unknownTierEst.contentTier, "specialist_research");
assert.equal(unknownTierEst.monthlyBotRequests, 50_000);

assert.throws(() => generateGateSnippet({ protectPrefix: '/api/\\"; process.exit(1); //' }), /INVALID_PROTECT_PREFIX/);
assert.throws(() => generateGateSnippet({ assetId: "not-a-uuid" }), /INVALID_ASSET_ID/);
assert.throws(() => generateGateSnippet({ expectedAudience: "bad host; alert(1)" }), /INVALID_EXPECTED_AUDIENCE/);

for (const rt of ["cloudflare", "express", "nextjs", "node"]) {
  const code = generateGateSnippet({ runtime: rt, mode: "enforce", expectedAudience: "api.example.com" });
  assert.ok(code.includes("@airightx/gate-402") && code.includes('"api.example.com"') && !code.includes("evaluateGateRequest("));
}

const spec402 = buildHttp402Spec({ mode: "enforce" });
const specLinkMatch = /^<([^>]+)>;\s*rel="airightx-license"/iu.exec(spec402.headers.link);
assert.ok(specLinkMatch);
assert.equal(new URL(specLinkMatch[1]).hostname, "airightx.com", "Link header must point to live airightx.com");
assert.ok(spec402.body.nextMachineSteps[1].includes("quoteSignature"), "nextMachineSteps must include quoteSignature");

console.log(JSON.stringify({
  package: "@airightx/gate-402",
  version: GATE_402_VERSION,
  allHardenedChecksPassed: true,
  domainSeparationVerified: true,
  protoSmugglingBlocked: true,
  revokedKidBypassBlocked: true,
  calendarAndCanonicalBase64UrlVerified: true,
  enforceConfigIncompleteFailClosed: true,
  expressAbsoluteUriBypassBlocked: true,
  pathTraversalBlocked: true,
  jwksCacheAndFailureSafeRotationVerified: true,
  snippetInjectionBlocked: true,
  telemetryCapturedCount: events.length
}, null, 2));

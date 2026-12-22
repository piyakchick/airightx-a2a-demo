/**
 * Comprehensive Worker Remote MCP (All 8 Tools), HTTP/JSON-RPC Fuzz, LRM Property Fuzz, & Route Suite
 * Runs directly against real worker/app.js (zero external deps, fully portable).
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import workerApp, { InMemoryTenantLedgerStore, allocateLargestRemainder, renderTrustBadgeSvg } from "../worker/app.js";

const kp = generateKeyPairSync("ed25519");
const privJwk = { ...kp.privateKey.export({ format: "jwk" }), kid: "airightx-mcp-test-v2", alg: "EdDSA", use: "sig" };
const env = {
  SANDBOX_ED25519_PRIVATE_JWK: JSON.stringify(privJwk),
  __localLedgerStore: new InMemoryTenantLedgerStore()
};

async function wFetch(path, init = {}) {
  return workerApp.fetch(new Request(`https://airightx.com${path}`, init), env);
}

async function mcpRpc(body, headers = {}) {
  const res = await wFetch("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body)
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
}

// 1. MCP Streamable HTTP 2025-03-26 protocol matrix
assert.equal((await wFetch("/mcp", { method: "GET", headers: { accept: "text/event-stream, application/json" } })).status, 405);
assert.equal((await wFetch("/mcp", { method: "GET", headers: { accept: "application/json" } })).status, 200);
assert.equal((await wFetch("/mcp/", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) })).status, 200);
assert.equal((await wFetch("/mcp", { method: "DELETE" })).status, 204);
assert.equal((await wFetch("/mcp", { method: "PUT" })).status, 405);
assert.equal((await mcpRpc("{broken")).status, 400);
assert.equal((await mcpRpc({ jsonrpc: "1.0", id: 1 })).status, 400);
assert.equal((await mcpRpc({ jsonrpc: "2.0", id: 1, result: {} })).status, 202, "Client JSON-RPC response -> 202");
assert.equal((await mcpRpc({ jsonrpc: "2.0", method: "tools/list" })).status, 202, "Notification without id -> 202");
assert.equal((await mcpRpc([])).status, 400, "Empty batch -> 400");
assert.equal((await mcpRpc(Array.from({ length: 21 }, (_, i) => ({ jsonrpc: "2.0", id: i, method: "ping" })))).status, 400);
assert.equal((await mcpRpc({ jsonrpc: "2.0", id: 1, method: "ping" }, { "content-type": "text/plain" })).status, 415);
assert.equal((await mcpRpc({ jsonrpc: "2.0", id: 1, method: "ping" }, { "mcp-protocol-version": "1999-01-01" })).status, 400);
assert.equal((await mcpRpc({ jsonrpc: "2.0", id: 1, method: "ping", pad: "x".repeat(70_000) })).status, 413, ">64 KiB MCP body -> 413");

// 2. initialize & tools/list (all 8 tools)
const init = await mcpRpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } });
assert.equal(init.json.result.protocolVersion, "2025-03-26");
const list = await mcpRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
assert.equal(list.json.result.tools.length, 8);

// 3. Test ALL 8 Remote MCP Tools + Runtime Schema Validation (-32602)
// 3a. airightx_discover_exchange
const disc = await mcpRpc({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "airightx_discover_exchange", arguments: {} } });
assert.equal(disc.json.result.isError, false);
assert.ok(disc.json.result.structuredContent.endpoints.publicJwks.includes("/.well-known/jwks.json"));
assert.ok(disc.json.result.structuredContent.endpoints.demoApproveBoundary.includes("/api/demo/approve"));

// 3b. airightx_list_seed_catalog
const cat = await mcpRpc({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "airightx_list_seed_catalog", arguments: { type: "DATASET" } } });
assert.equal(cat.json.result.isError, false);
assert.equal(cat.json.result.structuredContent.count, 3);
const assetIds = new Set(cat.json.result.structuredContent.assets.map((a) => a.assetId));
assert.equal(assetIds.size, 3, "Every catalog asset MUST have a unique assetId!");

// 3c. airightx_probe_http_402 (self-probe + SSRF trailing dot + self-origin block + unknown key -32602)
const selfProbe = await mcpRpc({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "airightx_probe_http_402", arguments: {} } });
assert.equal(selfProbe.json.result.isError, false);
assert.ok(!selfProbe.json.result.structuredContent.exchange.includes("api.airightx.com"));
assert.ok(selfProbe.json.result.structuredContent.wwwAuthenticate.startsWith("Airightx "));

for (const ssrfUrl of [
  "https://localhost./",
  "https://metadata.google.internal./",
  "https://169.254.169.254/latest",
  "https://[::1]/",
  "https://airightx.com/mcp",
  "https://api.airightx.com/"
]) {
  const blocked = await mcpRpc({ jsonrpc: "2.0", id: 13, method: "tools/call", params: { name: "airightx_probe_http_402", arguments: { targetUrl: ssrfUrl } } });
  assert.equal(blocked.json.result.isError, true, `Worker SSRF guard MUST block ${ssrfUrl}`);
}

const typoKey = await mcpRpc({ jsonrpc: "2.0", id: 14, method: "tools/call", params: { name: "airightx_probe_http_402", arguments: { url: "https://example.com" } } });
assert.equal(typoKey.json.error.code, -32602, "Unknown key 'url' MUST return -32602 instead of silently probing default!");

// 3d. airightx_evaluate_marketbench_score (no ""/null coercion to 0!)
const mbOk = await mcpRpc({
  jsonrpc: "2.0", id: 15, method: "tools/call",
  params: { name: "airightx_evaluate_marketbench_score", arguments: { realizedPassRatePct: 80.6, statedConfidencePct: 76.5, actualToEstimatedCostRatio: 2.42 } }
});
assert.equal(mbOk.json.result.structuredContent.qualityScore, 71);
assert.equal(mbOk.json.result.structuredContent.tier, "TIER B");
assert.equal(mbOk.json.result.structuredContent.calibratedEscrowPct, 15);

const mbBadNull = await mcpRpc({
  jsonrpc: "2.0", id: 16, method: "tools/call",
  params: { name: "airightx_evaluate_marketbench_score", arguments: { realizedPassRatePct: null, statedConfidencePct: "" } }
});
assert.equal(mbBadNull.json.error.code, -32602);

// 3e. airightx_simulate_pinned_quote (409 defense + unknown assetCode -32602)
const quote409 = await mcpRpc({
  jsonrpc: "2.0", id: 17, method: "tools/call",
  params: { name: "airightx_simulate_pinned_quote", arguments: { assetCode: "SEMI-HBM4-SUPPLY", simulateSellerPriceHike: true } }
});
assert.equal(quote409.json.result.structuredContent.httpStatus, 409);
const quoteUnknown = await mcpRpc({
  jsonrpc: "2.0", id: 18, method: "tools/call",
  params: { name: "airightx_simulate_pinned_quote", arguments: { assetCode: "UNKNOWN-CODE" } }
});
assert.equal(quoteUnknown.json.error.code, -32602);

// 3f. airightx_simulate_lrm_clearing + Fuzz & Property-Based Conservation Matrix!
const lrmOk = await mcpRpc({
  jsonrpc: "2.0", id: 19, method: "tools/call",
  params: {
    name: "airightx_simulate_lrm_clearing",
    arguments: {
      totalMinorUnits: 10001,
      currency: "USD",
      splits: [
        { beneficiaryId: "ben-a", weightPpm: 333333 },
        { beneficiaryId: "ben-b", weightPpm: 333333 },
        { beneficiaryId: "ben-c", weightPpm: 333334 }
      ]
    }
  }
});
assert.equal(lrmOk.json.result.structuredContent.debitMinorUnits, 10001);
assert.equal(lrmOk.json.result.structuredContent.creditMinorUnits, 10001);
assert.equal(lrmOk.json.result.structuredContent.roundingDriftMinorUnits, 0);

// Negative weight money-printing attack MUST FAIL!
assert.throws(() => allocateLargestRemainder(1, [
  { beneficiaryId: "a", weightPpm: 2200000 },
  { beneficiaryId: "b", weightPpm: -400000 },
  { beneficiaryId: "c", weightPpm: -400000 },
  { beneficiaryId: "d", weightPpm: -400000 }
]), /INVALID_WEIGHT_PPM/);

// Duplicate beneficiaryId Sybil penny-skimming attack MUST FAIL!
assert.throws(() => allocateLargestRemainder(10, [
  { beneficiaryId: "alice", weightPpm: 166667 },
  { beneficiaryId: "alice", weightPpm: 166667 },
  { beneficiaryId: "bob", weightPpm: 666666 }
]), /DUPLICATE_BENEFICIARY_ID/);

// Float weight & non-ASCII beneficiary MUST FAIL!
assert.throws(() => allocateLargestRemainder(100, [{ beneficiaryId: "a", weightPpm: 500000.5 }, { beneficiaryId: "b", weightPpm: 499999.5 }]), /INVALID_WEIGHT_PPM/);
assert.throws(() => allocateLargestRemainder(100, [{ beneficiaryId: "유니코드", weightPpm: 1000000 }]), /INVALID_BENEFICIARY_ID/);

// 50 randomized property-based conservation tests
for (let trial = 0; trial < 50; trial++) {
  const k = (trial % 7) + 2;
  const total = ((trial + 1) * 7919) % 10_000_000 + 1;
  let rem = 1_000_000;
  const splits = [];
  for (let i = 0; i < k - 1; i++) {
    const w = Math.max(1, Math.floor(rem / (k - i)));
    splits.push({ beneficiaryId: `ben-${trial}-${i}`, weightPpm: w });
    rem -= w;
  }
  splits.push({ beneficiaryId: `ben-${trial}-${k - 1}`, weightPpm: rem });
  const out = allocateLargestRemainder(total, splits);
  assert.equal(out.debitMinorUnits, total);
  assert.equal(out.creditMinorUnits, total);
  assert.equal(out.roundingDriftMinorUnits, 0);
  for (const a of out.allocations) {
    assert.ok(a.allocatedMinorUnits >= 0 && a.allocatedMinorUnits <= total);
  }
}

// 3g. airightx_generate_402_gate (accepts expectedAudience & blocks code injection!)
const gateOk = await mcpRpc({
  jsonrpc: "2.0", id: 20, method: "tools/call",
  params: { name: "airightx_generate_402_gate", arguments: { runtime: "node", mode: "enforce", expectedAudience: "api.customer.com", challengePolicy: "all" } }
});
assert.equal(gateOk.json.result.isError, false);
assert.ok(gateOk.json.result.structuredContent.codeSnippet.includes('"api.customer.com"'));
assert.ok(gateOk.json.result.structuredContent.codeSnippet.includes("evaluateGateRequestAsync"));

const gateInject = await mcpRpc({
  jsonrpc: "2.0", id: 21, method: "tools/call",
  params: { name: "airightx_generate_402_gate", arguments: { runtime: "node", protectPrefix: '/api/\\"; hacked(); //' } }
});
assert.equal(gateInject.json.result.isError, true);

// 3h. airightx_verify_usage_receipt: forged string MUST FAIL + genuine LIVE receipt MUST PASS (env threaded!) + untrusted publicJwk labeled!
const forgedStr = await mcpRpc({
  jsonrpc: "2.0", id: 22, method: "tools/call",
  params: { name: "airightx_verify_usage_receipt", arguments: { receipt: "forged-garbage-string" } }
});
assert.equal(forgedStr.json.result.structuredContent.verified, false, "Forged string MUST NOT silently verify golden sample!");

// Mint a genuine live receipt and verify it via MCP airightx_verify_usage_receipt!
const qLive = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 1, territory: "US" })
})).json();
const rLive = await (await wFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": `mcp-ver-${randomUUID()}` },
  body: JSON.stringify({ kid: qLive.kid, quote: qLive.quote, quoteSignature: qLive.quoteSignature, expectedPolicySnapshotHash: qLive.quote.policySnapshotHash })
})).json();
const mcpVerLive = await mcpRpc({
  jsonrpc: "2.0", id: 23, method: "tools/call",
  params: { name: "airightx_verify_usage_receipt", arguments: { receipt: rLive.receiptHeader, expectedAudience: "airightx.com" } }
});
assert.equal(mcpVerLive.json.result.structuredContent.verified, true, "Genuine live receipt MUST pass via MCP airightx_verify_usage_receipt!");
assert.equal(mcpVerLive.json.result.structuredContent.trustedByAirightx, true);

// Caller-supplied untrusted publicJwk MUST set trustedByAirightx: false and omit jwksEndpoint!
const attackerKp = generateKeyPairSync("ed25519");
const attackerPubJwk = { kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "attacker-key", x: attackerKp.publicKey.export({ format: "jwk" }).x };
const untrustedVerify = await (await wFetch("/api/verify", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ receipt: rLive.receipt, publicJwk: attackerPubJwk })
})).json();
assert.equal(untrustedVerify.trustAnchor, "caller-supplied-untrusted-jwk");
assert.equal(untrustedVerify.trustedByAirightx, false);
assert.equal(untrustedVerify.jwksEndpoint, undefined);

// 4. Other Worker Routes & Fuzz Checks
// POST /api/demo/quotes with JSON null MUST NOT crash 500!
assert.equal((await wFetch("/api/demo/quotes", { method: "POST", headers: { "content-type": "application/json" }, body: "null" })).status, 400);
assert.equal((await wFetch("/api/demo/quotes", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ assetCode: "NO-SUCH-ASSET" }) })).status, 404);
assert.equal((await wFetch("/api/demo/quotes", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ callCount: -5 }) })).status, 400);
assert.equal((await wFetch("/api/verify", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ pad: "x".repeat(40_000) }) })).status, 413);
assert.equal((await wFetch("/api/verify", { method: "GET" })).status, 405);

const pubMetrics = await (await wFetch("/api/metrics/public")).json();
assert.equal(pubMetrics.edgeStatus, "healthy");
const pubSpec = await (await wFetch("/publishers.json")).json();
assert.equal(pubSpec.schemaVersion, "airightx-gate-402/v0.2.1");
const estZero = await (await wFetch("/api/publishers/estimate?monthlyBotRequests=100000&captureRatePct=0")).json();
assert.equal(estZero.assumedLicensedCapturePct, 0);

// /badges/live.svg XML/XSS escaping + default non-authoritative label
const xssBadge = await (await wFetch("/badges/live.svg?score=999&label=%3Cscript%3Ealert(1)%3C/script%3E")).text();
assert.ok(!xssBadge.includes("<script>"));
assert.ok(xssBadge.includes("self-reported demo"));
assert.ok(renderTrustBadgeSvg(-5, "bad\u0000ctrl").includes("0/100"));

// 404 when env.ASSETS missing
assert.equal((await wFetch("/nonexistent-route")).status, 404);

console.log(JSON.stringify({
  suite: "WORKER_MCP_8_TOOLS_AND_FUZZ",
  all8McpToolsVerified: true,
  lrmPropertyFuzzTrials: 50,
  httpAndJsonRpcFuzzVerified: true,
  liveReceiptVerifiedViaMcp: true,
  forgedStringRejectedViaMcp: true,
  untrustedJwkIsolated: true
}, null, 2));

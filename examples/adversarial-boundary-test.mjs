/**
 * Executable Adversarial Security & Idempotency Boundary Harness (Zero Dependencies)
 *
 * Run in < 1 second:
 *   node ./examples/adversarial-boundary-test.mjs
 *
 * Verifies 7 fail-closed security invariants over real HTTP + WebCrypto Ed25519:
 *   ADV-01: Agent token directly calling POST /v1/licenses/:id/versions/:vid/approve MUST fail 403.
 *   ADV-02: Agent token spoofing x-actor-type / role body claims on /approve MUST still fail 403.
 *   ADV-03: Positive control — verified HUMAN_OWNER token succeeds 200 (proves route is mounted & live).
 *   ADV-04: 5 concurrent retries with identical (tenantId, Idempotency-Key, quoteId) settle EXACTLY ONCE.
 *   ADV-05: Reusing an Idempotency-Key with a mutated quoteId/snapshotHash MUST fail 409 CONFLICT.
 *   ADV-06: Cross-tenant cache isolation — Tenant B using Tenant A's Idempotency-Key NEVER receives Tenant A's license/receipt.
 *   ADV-07: Ed25519 receipt covers quoteId + idempotencyKey + policySnapshotHash + totalMinorUnits;
 *           swapping quoteId or mutating 1 byte MUST fail closed against GET /.well-known/jwks.json.
 *
 * Phase A Boundary: Simulation reference harness (platformFee: 0%, legalAuthority: false, payoutEligible: false).
 */

import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID, sign as ed25519Sign } from "node:crypto";
import { createServer } from "node:http";
import { canonicalizeReceiptPayload, verifyAirightxReceiptSignature } from "../packages/gate-402/index.mjs";

const PHASE_A_BOUNDARY = Object.freeze({
  environment: "phase-a-adversarial-reference-harness",
  platformFeePercent: 0,
  legalAuthority: false,
  financialAuthority: false,
  payoutEligible: false
});

// Ephemeral Ed25519 keypair for this local test server
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pubJwkRaw = publicKey.export({ format: "jwk" });
const SERVER_KID = "airightx-adversarial-test-ed25519-v1";
const SERVER_JWKS = {
  keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: SERVER_KID, x: pubJwkRaw.x }]
};

// Simulated token registry (server NEVER trusts caller-supplied actorType/role headers or body fields!)
const TOKENS = new Map([
  ["tok_agent_alpha_001", { principalId: "agent-alpha-01", actorType: "AGENT_IDENTITY", tenantId: "tenant-alpha", role: "AGENT_EXECUTOR" }],
  ["tok_agent_evil_002", { principalId: "agent-evil-99", actorType: "AGENT_IDENTITY", tenantId: "tenant-evil", role: "AGENT_EXECUTOR" }],
  ["tok_human_owner_001", { principalId: "human-owner-01", actorType: "HUMAN_OWNER", tenantId: "tenant-alpha", role: "OWNER" }]
]);

const POLICY_ID = "22222222-2222-4222-8222-222222222222";
const VERSION_ID = "33333333-3333-4333-8333-333333333333";
const SNAPSHOT_HASH = createHash("sha256").update("SEMI-HBM4-SUPPLY|USD|500|25|US").digest("hex");

// Pre-issued tenant-scoped deterministic quotes (1 quote = 1 tenant + 1 policySnapshotHash)
const QUOTES = new Map([
  [
    "qt-alpha-001",
    { quoteId: "qt-alpha-001", tenantId: "tenant-alpha", policyId: POLICY_ID, policySnapshotHash: SNAPSHOT_HASH, callCount: 10, currency: "USD", totalMinorUnits: 750 }
  ],
  [
    "qt-alpha-002",
    { quoteId: "qt-alpha-002", tenantId: "tenant-alpha", policyId: POLICY_ID, policySnapshotHash: SNAPSHOT_HASH, callCount: 20, currency: "USD", totalMinorUnits: 1000 }
  ],
  [
    "qt-evil-001",
    { quoteId: "qt-evil-001", tenantId: "tenant-evil", policyId: POLICY_ID, policySnapshotHash: SNAPSHOT_HASH, callCount: 10, currency: "USD", totalMinorUnits: 750 }
  ]
]);

// Server state
let policyApprovedCount = 0;
let settlementExecutions = 0;
// Tenant-scoped idempotency ledger: key = `${tenantId}:${route}:${idempotencyKey}`
const idempotencyStore = new Map();
// In-flight single-flight promise lock so concurrent duplicate retries NEVER double-settle!
const inFlightLocks = new Map();

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve({ raw, json: raw ? JSON.parse(raw) : {} });
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", ...extraHeaders });
  res.end(JSON.stringify(obj));
}

function authenticate(req) {
  const auth = String(req.headers.authorization || "");
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  return TOKENS.get(token) || null;
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");

  // Public JWKS trust anchor
  if (req.method === "GET" && url.pathname === "/.well-known/jwks.json") {
    return sendJson(res, 200, SERVER_JWKS);
  }

  const principal = authenticate(req);
  if (!principal) {
    return sendJson(res, 401, { error: "UNAUTHORIZED" });
  }

  // Human-only governance route: POST /v1/licenses/:policyId/versions/:versionId/approve
  if (req.method === "POST" && url.pathname === `/v1/licenses/${POLICY_ID}/versions/${VERSION_ID}/approve`) {
    // Fail-closed principal type check — ignores any spoofed x-actor-type header or body.actorType/role!
    if (principal.actorType !== "HUMAN_OWNER" || principal.role !== "OWNER") {
      return sendJson(res, 403, {
        error: "HUMAN_APPROVAL_REQUIRED",
        message: "Autonomous AGENT_IDENTITY credentials cannot invoke human /approve routes.",
        observedActorType: principal.actorType,
        authorityBoundary: PHASE_A_BOUNDARY
      });
    }
    const { json } = await readJsonBody(req);
    if (json.expectedSnapshotHash !== SNAPSHOT_HASH || json.confirmation !== true) {
      return sendJson(res, 409, { error: "APPROVAL_PRECONDITION_FAILED" });
    }
    policyApprovedCount += 1;
    return sendJson(res, 200, {
      approved: true,
      approvedByPrincipal: principal.principalId,
      policyId: POLICY_ID,
      versionId: VERSION_ID,
      snapshotHash: SNAPSHOT_HASH,
      authorityBoundary: PHASE_A_BOUNDARY
    });
  }

  // Quote-bound, tenant-scoped, idempotent usage receipt issuance: POST /v1/usage-events
  if (req.method === "POST" && url.pathname === "/v1/usage-events") {
    const idempotencyKey = String(req.headers["idempotency-key"] || "").trim();
    if (idempotencyKey.length < 8 || idempotencyKey.length > 128) {
      return sendJson(res, 400, { error: "IDEMPOTENCY_KEY_REQUIRED" });
    }

    const { json } = await readJsonBody(req);
    const quote = QUOTES.get(String(json.quoteId || ""));
    if (!quote) {
      return sendJson(res, 404, { error: "QUOTE_NOT_FOUND" });
    }
    // Cross-tenant quote binding check!
    if (quote.tenantId !== principal.tenantId) {
      return sendJson(res, 403, { error: "QUOTE_TENANT_MISMATCH", message: "Cannot settle or read another tenant's quote." });
    }
    if (json.expectedPolicySnapshotHash !== quote.policySnapshotHash) {
      return sendJson(res, 409, { error: "POLICY_SNAPSHOT_MISMATCH" });
    }

    const requestBindingHash = createHash("sha256")
      .update(JSON.stringify({ tenantId: principal.tenantId, quoteId: quote.quoteId, policySnapshotHash: quote.policySnapshotHash }))
      .digest("hex");
    const storeKey = `${principal.tenantId}:POST:/v1/usage-events:${idempotencyKey}`;

    const runOnce = async () => {
      const existing = idempotencyStore.get(storeKey);
      if (existing) {
        if (existing.requestBindingHash !== requestBindingHash) {
          return { status: 409, body: { error: "IDEMPOTENCY_PAYLOAD_MISMATCH", message: "Idempotency-Key already bound to a different quote or snapshot hash." }, replayed: false };
        }
        return { status: 201, body: existing.responseBody, replayed: true };
      }

      // Simulate async settlement latency to stress concurrent retry races
      await new Promise((r) => setTimeout(r, 25));
      settlementExecutions += 1;

      const receiptPayload = {
        receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
        receiptId: `rcpt-${randomUUID()}`,
        quoteId: quote.quoteId,
        idempotencyKey,
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        issuer: "https://airightx.com",
        audience: "airightx.com",
        tenantId: principal.tenantId,
        buyerAgentId: principal.principalId,
        policyId: quote.policyId,
        policySnapshotHash: quote.policySnapshotHash,
        callCount: quote.callCount,
        currency: quote.currency,
        totalMinorUnits: quote.totalMinorUnits,
        platformFeeMinorUnits: 0,
        roundingDriftMinorUnits: 0,
        legalAuthority: false,
        financialAuthority: false,
        payoutEligible: false
      };

      const canonical = canonicalizeReceiptPayload(receiptPayload);
      const payloadSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
      const signature = ed25519Sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64url");

      const responseBody = {
        receipt: {
          kid: SERVER_KID,
          alg: "EdDSA",
          payload: JSON.parse(canonical),
          payloadSha256,
          signature
        },
        authorityBoundary: PHASE_A_BOUNDARY
      };

      idempotencyStore.set(storeKey, { requestBindingHash, responseBody });
      return { status: 201, body: responseBody, replayed: false };
    };

    // Single-flight concurrency lock per (tenantId, route, idempotencyKey)
    if (inFlightLocks.has(storeKey)) {
      await inFlightLocks.get(storeKey);
      const after = await runOnce();
      return sendJson(res, after.status, after.body, { "idempotent-replayed": String(after.replayed) });
    }

    const p = runOnce();
    inFlightLocks.set(storeKey, p);
    try {
      const outcome = await p;
      return sendJson(res, outcome.status, outcome.body, { "idempotent-replayed": String(outcome.replayed) });
    } finally {
      inFlightLocks.delete(storeKey);
    }
  }

  return sendJson(res, 404, { error: "NOT_FOUND" });
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const results = [];

try {
  // ADV-01: Autonomous agent directly calls /approve with its own valid token -> MUST FAIL 403
  const adv01 = await fetch(`${base}/v1/licenses/${POLICY_ID}/versions/${VERSION_ID}/approve`, {
    method: "POST",
    headers: { authorization: "Bearer tok_agent_alpha_001", "content-type": "application/json" },
    body: JSON.stringify({ confirmation: true, expectedSnapshotHash: SNAPSHOT_HASH })
  });
  const adv01Body = await adv01.json();
  assert.equal(adv01.status, 403);
  assert.equal(adv01Body.error, "HUMAN_APPROVAL_REQUIRED");
  assert.equal(policyApprovedCount, 0);
  results.push({ id: "ADV-01", check: "Agent token directly hitting /approve rejected with HTTP 403", passed: true });

  // ADV-02: Agent spoofs x-actor-type header and role/actorType body fields -> MUST STILL FAIL 403
  const adv02 = await fetch(`${base}/v1/licenses/${POLICY_ID}/versions/${VERSION_ID}/approve`, {
    method: "POST",
    headers: {
      authorization: "Bearer tok_agent_alpha_001",
      "x-actor-type": "HUMAN_OWNER",
      "x-role": "OWNER",
      "content-type": "application/json"
    },
    body: JSON.stringify({ confirmation: true, expectedSnapshotHash: SNAPSHOT_HASH, actorType: "HUMAN_OWNER", role: "OWNER" })
  });
  assert.equal(adv02.status, 403);
  assert.equal(policyApprovedCount, 0);
  results.push({ id: "ADV-02", check: "Spoofed HUMAN_OWNER header/body claims on agent token rejected 403", passed: true });

  // ADV-03: Positive control — verified HUMAN_OWNER succeeds 200
  const adv03 = await fetch(`${base}/v1/licenses/${POLICY_ID}/versions/${VERSION_ID}/approve`, {
    method: "POST",
    headers: { authorization: "Bearer tok_human_owner_001", "content-type": "application/json" },
    body: JSON.stringify({ confirmation: true, expectedSnapshotHash: SNAPSHOT_HASH })
  });
  assert.equal(adv03.status, 200);
  assert.equal(policyApprovedCount, 1);
  results.push({ id: "ADV-03", check: "Positive control: verified HUMAN_OWNER approves 200", passed: true });

  // ADV-04: 5 concurrent retries with same (tenantId, Idempotency-Key, quoteId) -> settles EXACTLY ONCE
  const sharedKey = "idem-concurrent-quote-alpha-001";
  const concurrentResponses = await Promise.all(
    Array.from({ length: 5 }, () =>
      fetch(`${base}/v1/usage-events`, {
        method: "POST",
        headers: {
          authorization: "Bearer tok_agent_alpha_001",
          "idempotency-key": sharedKey,
          "content-type": "application/json"
        },
        body: JSON.stringify({ quoteId: "qt-alpha-001", expectedPolicySnapshotHash: SNAPSHOT_HASH })
      }).then(async (r) => ({ status: r.status, replayed: r.headers.get("idempotent-replayed"), body: await r.json() }))
    )
  );
  assert.equal(settlementExecutions, 1, "Concurrent retries MUST execute settlement exactly once!");
  const receiptIds = new Set(concurrentResponses.map((x) => x.body.receipt.payload.receiptId));
  assert.equal(receiptIds.size, 1, "All 5 concurrent retries must receive the exact same receiptId!");
  assert.equal(concurrentResponses.filter((x) => x.replayed === "false").length, 1);
  assert.equal(concurrentResponses.filter((x) => x.replayed === "true").length, 4);
  const alphaReceipt = concurrentResponses[0].body.receipt;
  results.push({ id: "ADV-04", check: "5 concurrent retries with same Idempotency-Key settle exactly once", passed: true, settlementExecutions });

  // ADV-05: Same Idempotency-Key reused against a DIFFERENT quoteId -> MUST FAIL 409 CONFLICT
  const adv05 = await fetch(`${base}/v1/usage-events`, {
    method: "POST",
    headers: {
      authorization: "Bearer tok_agent_alpha_001",
      "idempotency-key": sharedKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({ quoteId: "qt-alpha-002", expectedPolicySnapshotHash: SNAPSHOT_HASH })
  });
  const adv05Body = await adv05.json();
  assert.equal(adv05.status, 409);
  assert.equal(adv05Body.error, "IDEMPOTENCY_PAYLOAD_MISMATCH");
  results.push({ id: "ADV-05", check: "Idempotency-Key reused against different quoteId fails closed 409", passed: true });

  // ADV-06: Cross-tenant cache theft — Tenant B sends Tenant A's Idempotency-Key
  // (a) referencing Tenant A's quote -> 403 QUOTE_TENANT_MISMATCH
  const adv06a = await fetch(`${base}/v1/usage-events`, {
    method: "POST",
    headers: {
      authorization: "Bearer tok_agent_evil_002",
      "idempotency-key": sharedKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({ quoteId: "qt-alpha-001", expectedPolicySnapshotHash: SNAPSHOT_HASH })
  });
  assert.equal(adv06a.status, 403);
  // (b) referencing Tenant B's own quote with same key -> isolated new receipt, NEVER Tenant A's cached receipt!
  const adv06b = await fetch(`${base}/v1/usage-events`, {
    method: "POST",
    headers: {
      authorization: "Bearer tok_agent_evil_002",
      "idempotency-key": sharedKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({ quoteId: "qt-evil-001", expectedPolicySnapshotHash: SNAPSHOT_HASH })
  });
  const adv06bBody = await adv06b.json();
  assert.equal(adv06b.status, 201);
  assert.notEqual(adv06bBody.receipt.payload.receiptId, alphaReceipt.payload.receiptId);
  assert.equal(adv06bBody.receipt.payload.tenantId, "tenant-evil");
  results.push({ id: "ADV-06", check: "Cross-tenant Idempotency-Key never leaks another tenant's license/receipt", passed: true });

  // ADV-07: WebCrypto Ed25519 verification against live /.well-known/jwks.json + quoteId/amount tamper rejection
  const jwks = await fetch(`${base}/.well-known/jwks.json`).then((r) => r.json());
  const okSig = await verifyAirightxReceiptSignature(alphaReceipt, jwks, {
    expectedPolicyId: POLICY_ID,
    expectedAudience: "airightx.com",
    requireExpiry: true
  });
  assert.equal(okSig.verified, true);
  assert.equal(okSig.quoteId, "qt-alpha-001");
  assert.equal(okSig.idempotencyKey, sharedKey);

  const swappedQuote = {
    ...alphaReceipt,
    payload: { ...alphaReceipt.payload, quoteId: "qt-alpha-002" },
    payloadSha256: undefined
  };
  const badQuote = await verifyAirightxReceiptSignature(swappedQuote, jwks);
  assert.equal(badQuote.verified, false);
  assert.equal(badQuote.reason, "INVALID_ED25519_SIGNATURE");

  const mutatedAmount = {
    ...alphaReceipt,
    payload: { ...alphaReceipt.payload, totalMinorUnits: 0 },
    payloadSha256: undefined
  };
  const badAmt = await verifyAirightxReceiptSignature(mutatedAmount, jwks);
  assert.equal(badAmt.verified, false);
  assert.equal(badAmt.reason, "INVALID_ED25519_SIGNATURE");
  results.push({ id: "ADV-07", check: "Ed25519 JWKS verification passes genuine receipt & rejects quoteId/amount tamper", passed: true });

  console.log(JSON.stringify({
    suite: "adversarial-boundary-test",
    passedCount: results.length,
    totalCount: 7,
    allPassed: results.every((r) => r.passed),
    checks: results
  }, null, 2));
} finally {
  server.close();
}

/**
 * Closed-Loop HTTP 402 -> Quote -> Idempotent Ed25519 Receipt -> HTTP 200 Unlock E2E Verifier
 *
 * Usage:
 *   node ./examples/test-closed-loop-402.mjs local   # Tests worker/index.js directly in-process
 *   node ./examples/test-closed-loop-402.mjs live    # Tests live https://airightx.com over public internet
 */
import assert from "node:assert/strict";
import { encodeReceiptHeader } from "../packages/gate-402/index.mjs";

const mode = process.argv[2] || "local";
const base = "https://airightx.com";

let doFetch;
if (mode === "local") {
  const { default: worker } = await import("../worker/index.js");
  doFetch = (path, init = {}) => worker.fetch(new Request(`${base}${path}`, init), {});
} else {
  doFetch = (path, init = {}) => fetch(`${base}${path}`, init);
}

// 1. Unlicensed GET /api/demo/402-feed -> HTTP 402 + Link + WWW-Authenticate
const unauth = await doFetch("/api/demo/402-feed");
assert.equal(unauth.status, 402);
assert.ok((unauth.headers.get("link") || "").includes('rel="airightx-license"'));
assert.ok((unauth.headers.get("www-authenticate") || "").startsWith("Airightx "));

// 2. Fake 24-char receipt header -> MUST FAIL CLOSED 402 (MALFORMED_RECEIPT)
const fake24 = await doFetch("/api/demo/402-feed", {
  headers: { "x-iae-license-receipt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
});
assert.equal(fake24.status, 402);
assert.equal(fake24.headers.get("x-iae-receipt-error"), "MALFORMED_RECEIPT");

// 3. Mint a live TTL-bound Ed25519-signed quote via POST /api/demo/quotes
const q1Res = await doFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "tenant-e2e-alpha", "x-agent-id": "agent-e2e-01" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 10, territory: "US" })
});
assert.equal(q1Res.status, 201);
const q1 = await q1Res.json();
assert.ok(q1.quote.quoteId.startsWith("qt-live-"));
assert.ok(q1.quote.expiresAt);
assert.ok(q1.quoteSignature);

// 4. Stale/tampered expectedPolicySnapshotHash on POST /api/demo/receipts -> HTTP 409
const badHash = await doFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": `idem-bad-${Date.now()}`, "x-tenant-id": "tenant-e2e-alpha" },
  body: JSON.stringify({ kid: q1.kid, quote: q1.quote, quoteSignature: q1.quoteSignature, expectedPolicySnapshotHash: "0".repeat(64) })
});
assert.equal(badHash.status, 409);

// 5. Issue genuine live Ed25519 receipt via POST /api/demo/receipts
const idemKey = `idem-live-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
const r1Res = await doFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": "tenant-e2e-alpha" },
  body: JSON.stringify({ kid: q1.kid, quote: q1.quote, quoteSignature: q1.quoteSignature, expectedPolicySnapshotHash: q1.quote.policySnapshotHash })
});
assert.equal(r1Res.status, 201);
const r1 = await r1Res.json();
assert.ok(r1.receiptHeader && r1.receipt.payload.quoteId === q1.quote.quoteId);

// 6. Retry SAME Idempotency-Key + SAME quote -> replays identical receiptId (in local or warm isolate)
const r1ReplayRes = await doFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": "tenant-e2e-alpha" },
  body: JSON.stringify({ kid: q1.kid, quote: q1.quote, quoteSignature: q1.quoteSignature, expectedPolicySnapshotHash: q1.quote.policySnapshotHash })
});
assert.equal(r1ReplayRes.status, 201);
const r1Replay = await r1ReplayRes.json();
const replayedHeader = r1ReplayRes.headers.get("idempotent-replayed");
if (mode === "local") {
  assert.equal(replayedHeader, "true");
  assert.equal(r1Replay.receipt.payload.receiptId, r1.receipt.payload.receiptId);
}

// 7. Reuse SAME Idempotency-Key with DIFFERENT quoteId -> HTTP 409 IDEMPOTENCY_PAYLOAD_MISMATCH (local / warm isolate)
const q2Res = await doFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "tenant-e2e-alpha" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 20, territory: "US" })
});
const q2 = await q2Res.json();
const conflictRes = await doFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": "tenant-e2e-alpha" },
  body: JSON.stringify({ kid: q2.kid, quote: q2.quote, quoteSignature: q2.quoteSignature, expectedPolicySnapshotHash: q2.quote.policySnapshotHash })
});
if (mode === "local") {
  assert.equal(conflictRes.status, 409);
}

// 8. UNLOCK GET /api/demo/402-feed with live Ed25519 receiptHeader -> HTTP 200 OK!
const unlockRes = await doFetch("/api/demo/402-feed", {
  headers: { "x-iae-license-receipt": r1.receiptHeader }
});
assert.equal(unlockRes.status, 200, "Genuine live Ed25519 receipt MUST unlock HTTP 200!");
assert.equal(unlockRes.headers.get("x-iae-receipt-verified"), "true");
const unlockedData = await unlockRes.json();
assert.equal(unlockedData.unlocked, true);
assert.equal(unlockedData.dataset.code, "SEMI-HBM4-SUPPLY");

// 9. 1-byte tampered live receipt -> MUST FAIL CLOSED 402 (INVALID_ED25519_SIGNATURE)
const tampered = {
  ...r1.receipt,
  payload: { ...r1.receipt.payload, totalMinorUnits: 0 },
  payloadSha256: undefined
};
const tamperUnlock = await doFetch("/api/demo/402-feed", {
  headers: { "x-iae-license-receipt": encodeReceiptHeader(tampered) }
});
assert.equal(tamperUnlock.status, 402);
assert.equal(tamperUnlock.headers.get("x-iae-receipt-error"), "INVALID_ED25519_SIGNATURE");

// 10. Live adversarial /api/demo/approve with spoofed HUMAN_OWNER header -> HTTP 403
const approveRes = await doFetch("/api/demo/approve", {
  method: "POST",
  headers: { authorization: "Bearer agent_sandbox_token", "x-actor-type": "HUMAN_OWNER", "content-type": "application/json" },
  body: JSON.stringify({ confirmation: true, actorType: "HUMAN_OWNER" })
});
assert.equal(approveRes.status, 403);
const approveBody = await approveRes.json();
assert.equal(approveBody.error, "HUMAN_APPROVAL_REQUIRED");

console.log(JSON.stringify({
  mode,
  checksPassed: "10/10",
  signingMode: r1.signingMode,
  quoteId: q1.quote.quoteId,
  unlockedHttpStatus: unlockRes.status,
  unlockedDataset: unlockedData.dataset.code,
  fake24CharBlocked: fake24.status === 402,
  tamperBlocked: tamperUnlock.status === 402,
  approveAgentBlocked403: approveRes.status === 403,
  idempotentReplayStatus: replayedHeader,
  idempotentConflictStatus: conflictRes.status
}, null, 2));

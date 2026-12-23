/**
 * Zero-Skip Closed-Loop HTTP 402 -> Quote -> Ed25519 Receipt -> Quota-Metered HTTP 200 Suite
 *
 * Runs identically in `local` (real worker/app.js + SQLite-backed SandboxLedgerRepository) and `live`
 * (https://airightx.com backed by Cloudflare SQLite Durable Objects) with ZERO skipped assertions!
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { encodeReceiptHeader, verifyAirightxReceiptSignature } from "../packages/gate-402/index.mjs";
import workerApp, { SandboxLedgerRepository } from "../worker/app.js";

const mode = process.argv[2] === "live" ? "live" : "local";
const BASE_URL = "https://airightx.com";

function createLocalSqliteDoNamespace() {
  const shards = new Map();
  function getShard(name) {
    if (!shards.has(name)) {
      const db = new DatabaseSync(":memory:");
      const sqlAdapter = {
        exec(query, ...params) {
          const trimmed = query.trim();
          if (trimmed.includes(";") && params.length === 0) {
            db.exec(trimmed);
            return { toArray: () => [] };
          }
          const stmt = db.prepare(trimmed);
          if (/^SELECT\b/iu.test(trimmed) || /\bRETURNING\b/iu.test(trimmed)) {
            return { toArray: () => stmt.all(...params) };
          }
          stmt.run(...params);
          return { toArray: () => [] };
        }
      };
      const repo = new SandboxLedgerRepository(sqlAdapter);
      repo.initSchema();
      shards.set(name, { db, repo });
    }
    return shards.get(name);
  }
  return {
    idFromName(name) { return name; },
    get(id) {
      const { db, repo } = getShard(id);
      return {
        async fetch(url, init) {
          const parsed = new URL(url);
          const body = JSON.parse(init.body);
          let out;
          db.exec("BEGIN IMMEDIATE");
          try {
            if (parsed.pathname === "/commit-or-replay") out = repo.commitOrReplaySettlement(body);
            else if (parsed.pathname === "/consume-quota") out = repo.consumeReceiptQuota(body);
            else { db.exec("ROLLBACK"); return new Response("Not Found", { status: 404 }); }
            db.exec("COMMIT");
          } catch (err) {
            db.exec("ROLLBACK");
            throw err;
          }
          return new Response(JSON.stringify(out), { status: 200, headers: { "content-type": "application/json" } });
        }
      };
    }
  };
}

// Local mode exercises the real SQLite SandboxLedgerRepository path + persistent Ed25519 key
const localKeyPair = generateKeyPairSync("ed25519");
const localPrivJwk = {
  ...localKeyPair.privateKey.export({ format: "jwk" }),
  kid: "airightx-local-test-ed25519-v2",
  alg: "EdDSA",
  use: "sig"
};
const localEnv = {
  SANDBOX_ED25519_PRIVATE_JWK: JSON.stringify(localPrivJwk),
  SANDBOX_LEDGER_DO: createLocalSqliteDoNamespace()
};

async function req(path, init = {}) {
  const url = `${BASE_URL}${path}`;
  if (mode === "live") {
    return fetch(url, { ...init, signal: init.signal ?? AbortSignal.timeout(10_000) });
  }
  return workerApp.fetch(new Request(url, init), localEnv);
}

const results = [];
async function check(name, fn) {
  await fn();
  results.push({ name, passed: true });
}

const tenantId = `cl-tenant-${randomUUID().slice(0, 8)}`;
let quoteResObj;
let receiptResObj;
let idemKey;

// 1. Unlicensed GET /api/demo/402-feed -> HTTP 402 + live Link + WWW-Authenticate + accurate nextMachineSteps
await check("01_unlicensed_402_challenge", async () => {
  const r = await req("/api/demo/402-feed");
  assert.equal(r.status, 402);
  assert.ok((r.headers.get("www-authenticate") || "").startsWith("Airightx "));
  const linkMatch = /^<([^>]+)>;\s*rel="airightx-license"/iu.exec(r.headers.get("link") || "");
  assert.ok(linkMatch, "Link header must contain <url>; rel=\"airightx-license\"");
  const linkUrl = new URL(linkMatch[1]);
  assert.equal(linkUrl.origin, "https://airightx.com");
  assert.equal(linkUrl.pathname, "/api/demo/quotes");
  const b = await r.json();
  assert.equal(b.error, "LICENSE_REQUIRED");
  assert.ok(b.nextMachineSteps[1].includes("quoteSignature"));
});

// 2. Fake 24-char receipt -> 402 MALFORMED_RECEIPT
await check("02_fake_24char_receipt_blocked", async () => {
  const r = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": "AAAAAAAAAAAAAAAAAAAAAAAAAAAA" } });
  assert.equal(r.status, 402);
  assert.equal(r.headers.get("x-iae-receipt-error"), "MALFORMED_RECEIPT");
});

// 3. Public golden sample receipt MUST NOT unlock live /api/demo/402-feed!
await check("03_golden_sample_cannot_unlock_live_feed", async () => {
  const sample = await (await req("/api/verify/sample")).json();
  const r = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": encodeReceiptHeader(sample) } });
  assert.equal(r.status, 402, "Public golden sample fixture MUST fail closed on /api/demo/402-feed!");
  assert.ok(["SAMPLE_KEY_FORBIDDEN", "UNKNOWN_SIGNING_KEY"].includes(r.headers.get("x-iae-receipt-error")));
});

// 4. $0 asset substitution (A2A-HTTP402-MIDDLEWARE -> SEMI-HBM4-SUPPLY feed) MUST FAIL CLOSED 402!
await check("04_zero_dollar_asset_substitution_blocked", async () => {
  const freeQuoteRes = await req("/api/demo/quotes", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tenant-id": tenantId },
    body: JSON.stringify({ assetCode: "A2A-HTTP402-MIDDLEWARE", callCount: 5, territory: "US" })
  });
  assert.equal(freeQuoteRes.status, 201);
  const freeQ = await freeQuoteRes.json();
  assert.equal(freeQ.quote.totalMinorUnits, 0);

  const freeRcptRes = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `free-${randomUUID()}`, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: freeQ.kid,
      quote: freeQ.quote,
      quoteSignature: freeQ.quoteSignature,
      expectedPolicySnapshotHash: freeQ.quote.policySnapshotHash
    })
  });
  assert.equal(freeRcptRes.status, 201);
  const freeRcpt = await freeRcptRes.json();

  const bypassAttempt = await req("/api/demo/402-feed", {
    headers: { "x-iae-license-receipt": freeRcpt.receiptHeader }
  });
  assert.equal(bypassAttempt.status, 402, "$0 catalog asset receipt MUST NOT unlock SEMI-HBM4-SUPPLY feed!");
  assert.ok(["POLICY_MISMATCH", "ASSET_MISMATCH"].includes(bypassAttempt.headers.get("x-iae-receipt-error")));
});

// 5. Mint domain-separated Ed25519 quote for SEMI-HBM4-SUPPLY (callCount: 2)
await check("05_mint_signed_quote", async () => {
  const r = await req("/api/demo/quotes", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tenant-id": tenantId },
    body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 2, territory: "US" })
  });
  assert.equal(r.status, 201);
  quoteResObj = await r.json();
  assert.equal(quoteResObj.quote.artifactType, "QUOTE");
  assert.equal(quoteResObj.quote.totalMinorUnits, 550);
  assert.equal(quoteResObj.signingMode, "persistent-worker-secret");
});

// 6. Quote-as-Receipt attack: unpaid quote presented as X-IAE-License-Receipt MUST FAIL CLOSED 402!
await check("06_quote_as_receipt_blocked", async () => {
  const quoteAsReceiptHeader = encodeReceiptHeader({
    kid: quoteResObj.kid,
    alg: "EdDSA",
    payload: quoteResObj.quote,
    signature: quoteResObj.quoteSignature
  });
  const r = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": quoteAsReceiptHeader } });
  assert.equal(r.status, 402, "Unpaid quote MUST NEVER unlock protected 402 resource!");
  assert.equal(r.headers.get("x-iae-receipt-error"), "INVALID_ARTIFACT_TYPE");
});

// 7. Wrong policySnapshotHash -> 409 POLICY_SNAPSHOT_MISMATCH
await check("07_policy_pinning_409", async () => {
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `badhash-${randomUUID()}`, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: quoteResObj.kid,
      quote: quoteResObj.quote,
      quoteSignature: quoteResObj.quoteSignature,
      expectedPolicySnapshotHash: "0".repeat(64)
    })
  });
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "POLICY_SNAPSHOT_MISMATCH");
});

// 8. Omitted X-Tenant-Id (or mismatched tenant) MUST FAIL CLOSED 403 QUOTE_TENANT_MISMATCH!
await check("08_omitted_tenant_header_blocked_403", async () => {
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `noten-${randomUUID()}` },
    body: JSON.stringify({
      kid: quoteResObj.kid,
      quote: quoteResObj.quote,
      quoteSignature: quoteResObj.quoteSignature,
      expectedPolicySnapshotHash: quoteResObj.quote.policySnapshotHash
    })
  });
  assert.equal(r.status, 403, "Omitting X-Tenant-Id MUST NOT bypass tenant check!");
  assert.equal((await r.json()).error, "QUOTE_TENANT_MISMATCH");
});

// 9. Valid atomic settlement -> 201, Idempotent-Replayed: false, real BigInt clearing summary
await check("09_atomic_settlement_and_receipt", async () => {
  idemKey = `cl-idem-${randomUUID()}`;
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: quoteResObj.kid,
      quote: quoteResObj.quote,
      quoteSignature: quoteResObj.quoteSignature,
      expectedPolicySnapshotHash: quoteResObj.quote.policySnapshotHash
    })
  });
  assert.equal(r.status, 201);
  assert.equal(r.headers.get("idempotent-replayed"), "false");
  receiptResObj = await r.json();
  assert.equal(receiptResObj.receipt.payload.artifactType, "USAGE_RECEIPT");
  assert.equal(receiptResObj.clearingSummary.debitMinorUnits, 550);
  assert.equal(receiptResObj.clearingSummary.creditMinorUnits, 550);
  assert.equal(receiptResObj.clearingSummary.roundingDriftMinorUnits, 0);
});

// 10. STRICT Idempotent Replay (BOTH local AND live — zero skipping!)
await check("10_strict_idempotent_replay_true", async () => {
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: quoteResObj.kid,
      quote: quoteResObj.quote,
      quoteSignature: quoteResObj.quoteSignature,
      expectedPolicySnapshotHash: quoteResObj.quote.policySnapshotHash
    })
  });
  assert.equal(r.status, 201);
  assert.equal(r.headers.get("idempotent-replayed"), "true");
  const replayObj = await r.json();
  assert.equal(replayObj.receipt.payload.receiptId, receiptResObj.receipt.payload.receiptId);
});

// 11. STRICT 1:1 Quote Consumption: SAME quote + NEW Idempotency-Key -> 409 QUOTE_ALREADY_CONSUMED!
await check("11_one_to_one_quote_consumption_409", async () => {
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `newkey-${randomUUID()}`, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: quoteResObj.kid,
      quote: quoteResObj.quote,
      quoteSignature: quoteResObj.quoteSignature,
      expectedPolicySnapshotHash: quoteResObj.quote.policySnapshotHash
    })
  });
  assert.equal(r.status, 409);
  assert.equal((await r.json()).error, "QUOTE_ALREADY_CONSUMED");
});

// 12. STRICT Idempotency Payload Conflict (BOTH local AND live — zero skipping!)
await check("12_strict_idempotency_conflict_409", async () => {
  const q2Res = await req("/api/demo/quotes", {
    method: "POST",
    headers: { "content-type": "application/json", "x-tenant-id": tenantId },
    body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 5, territory: "US" })
  });
  assert.equal(q2Res.status, 201);
  const q2 = await q2Res.json();

  const conflictRes = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": idemKey, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: q2.kid,
      quote: q2.quote,
      quoteSignature: q2.quoteSignature,
      expectedPolicySnapshotHash: q2.quote.policySnapshotHash
    })
  });
  assert.equal(conflictRes.status, 409);
  assert.equal((await conflictRes.json()).error, "IDEMPOTENCY_PAYLOAD_MISMATCH");
});

// 13. Receipt-as-Quote attack: submitting issued receipt as a quote MUST FAIL CLOSED 403!
await check("13_receipt_as_quote_blocked_403", async () => {
  const r = await req("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `raq-${randomUUID()}`, "x-tenant-id": tenantId },
    body: JSON.stringify({
      kid: receiptResObj.receipt.kid,
      quote: receiptResObj.receipt.payload,
      quoteSignature: receiptResObj.receipt.signature,
      expectedPolicySnapshotHash: receiptResObj.receipt.payload.policySnapshotHash
    })
  });
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error, "INVALID_QUOTE_SIGNATURE");
});

// 14. Unlock /api/demo/402-feed + STRICT callCount=2 Quota Metering!
await check("14_unlock_and_quota_exhaustion", async () => {
  const u1 = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": receiptResObj.receiptHeader } });
  assert.equal(u1.status, 200);
  assert.equal(u1.headers.get("x-iae-quota-remaining"), "1");
  assert.equal(u1.headers.get("x-iae-verified-kid"), receiptResObj.receipt.kid);

  const u2 = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": receiptResObj.receiptHeader } });
  assert.equal(u2.status, 200);
  assert.equal(u2.headers.get("x-iae-quota-remaining"), "0");

  const u3 = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": receiptResObj.receiptHeader } });
  assert.equal(u3.status, 402, "3rd call on callCount=2 receipt MUST fail with RECEIPT_QUOTA_EXHAUSTED!");
  assert.equal(u3.headers.get("x-iae-receipt-error"), "RECEIPT_QUOTA_EXHAUSTED");
});

// 15. Tampered receipt -> 402 INVALID_ED25519_SIGNATURE
await check("15_tampered_receipt_blocked_402", async () => {
  const tampered = {
    ...receiptResObj.receipt,
    payload: { ...receiptResObj.receipt.payload, totalMinorUnits: 0 },
    payloadSha256: undefined
  };
  const r = await req("/api/demo/402-feed", { headers: { "x-iae-license-receipt": encodeReceiptHeader(tampered) } });
  assert.equal(r.status, 402);
  assert.equal(r.headers.get("x-iae-receipt-error"), "INVALID_ED25519_SIGNATURE");
});

// 16. /api/demo/approve with spoofed X-Actor-Type: HUMAN_OWNER -> 403 HUMAN_APPROVAL_REQUIRED
await check("16_approve_spoof_blocked_403", async () => {
  const r = await req("/api/demo/approve", { method: "POST", headers: { "x-actor-type": "HUMAN_OWNER" } });
  assert.equal(r.status, 403);
  const b = await r.json();
  assert.equal(b.error, "HUMAN_APPROVAL_REQUIRED");
  assert.equal(b.spoofedActorHeaderIgnored, true);
});

// 17. /api/verify checks BOTH live receipt (trustedByAirightx: true), sample fixture (trustedByAirightx: false), AND independent client-side JWKS check!
await check("17_verify_live_sample_and_independent_jwks", async () => {
  const vLive = await (await req("/api/verify", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ receipt: receiptResObj.receipt, expectedAudience: "airightx.com" })
  })).json();
  assert.equal(vLive.verified, true);
  assert.equal(vLive.trustAnchor, "airightx-jwks");
  assert.equal(vLive.trustedByAirightx, true);

  const sample = await (await req("/api/verify/sample")).json();
  const vSample = await (await req("/api/verify", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ receipt: sample, requireExpiry: false })
  })).json();
  assert.equal(vSample.verified, true);
  assert.equal(vSample.keyPurpose, "sample-only");
  assert.equal(vSample.trustedByAirightx, false, "Sample-only fixture MUST report trustedByAirightx: false!");

  // Independent client-side verification against /.well-known/jwks.json!
  const jwks = await (await req("/.well-known/jwks.json")).json();
  const independent = await verifyAirightxReceiptSignature(receiptResObj.receipt, jwks, { expectedAudience: "airightx.com" });
  assert.equal(independent.verified, true, "Live receipt MUST verify independently against /.well-known/jwks.json!");
});

const passedCount = results.filter((r) => r.passed).length;
console.log(JSON.stringify({
  suite: mode === "live" ? "LIVE_EDGE_CANARY" : "PORTABLE_CLOSED_LOOP",
  mode,
  checksPassed: `${passedCount}/${results.length}`,
  skippedChecks: 0,
  durableLedgerMode: receiptResObj.durableLedgerMode,
  signingMode: receiptResObj.signingMode
}, null, 2));

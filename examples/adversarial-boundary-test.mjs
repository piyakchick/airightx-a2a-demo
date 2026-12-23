/**
 * Real-Code Adversarial Boundary, Concurrency Race & SQLite Durable Object Repository Suite
 *
 * ZERO throwaway mock HTTP servers: tests the ACTUAL worker/app.js fetch handler AND executes
 * the ACTUAL SandboxLedgerRepository SQL queries against Node 24's built-in node:sqlite DatabaseSync!
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import workerApp, { InMemoryTenantLedgerStore, SandboxLedgerRepository } from "../worker/app.js";

const keyPair = generateKeyPairSync("ed25519");
const privJwk = {
  ...keyPair.privateKey.export({ format: "jwk" }),
  kid: "airightx-adv-test-ed25519-v2",
  alg: "EdDSA",
  use: "sig"
};

/**
 * Wraps Node's built-in node:sqlite DatabaseSync with the exact Cloudflare Durable Object
 * `ctx.storage.sql.exec(query, ...params)` cursor contract (including RETURNING clauses!) + DO Stub `fetch` interface!
 */
export function createSqliteBackedDoNamespace() {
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
            const rows = stmt.all(...params);
            return { toArray: () => rows };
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
            if (parsed.pathname === "/commit-or-replay") {
              out = repo.commitOrReplaySettlement(body);
            } else if (parsed.pathname === "/consume-quota") {
              out = repo.consumeReceiptQuota(body);
            } else {
              db.exec("ROLLBACK");
              return new Response(JSON.stringify({ error: "NOT_FOUND" }), { status: 404 });
            }
            db.exec("COMMIT");
          } catch (err) {
            db.exec("ROLLBACK");
            throw err;
          }
          return new Response(JSON.stringify(out), { status: 200, headers: { "content-type": "application/json" } });
        }
      };
    },
    getRepo(tenantId) {
      return getShard(`tenant:${tenantId}`).repo;
    }
  };
}

const doNs = createSqliteBackedDoNamespace();
const env = {
  SANDBOX_ED25519_PRIVATE_JWK: JSON.stringify(privJwk),
  SANDBOX_LEDGER_DO: doNs
};

async function wFetch(path, init = {}) {
  return workerApp.fetch(new Request(`https://airightx.com${path}`, init), env);
}

// =========================================================================
// ADV-01: /api/demo/approve fail-closed on POST + rejects GET 405
// =========================================================================
const approveSpoof = await wFetch("/api/demo/approve", {
  method: "POST",
  headers: { "x-actor-type": "HUMAN_OWNER", "content-type": "application/json" },
  body: JSON.stringify({ approve: true })
});
assert.equal(approveSpoof.status, 403);
assert.equal((await approveSpoof.json()).error, "HUMAN_APPROVAL_REQUIRED");
const approveGet = await wFetch("/api/demo/approve", { method: "GET" });
assert.equal(approveGet.status, 405);

// =========================================================================
// ADV-02: 10-way concurrent identical Idempotency-Key race against REAL worker/app.js + SQLite DO!
// =========================================================================
const tenantA = "tenant-race-alpha";
const qRaceRes = await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": tenantA },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 5, territory: "US" })
});
assert.equal(qRaceRes.status, 201);
const qRace = await qRaceRes.json();

const raceIdemKey = `race-idem-${randomUUID()}`;
const race10 = await Promise.all(
  Array.from({ length: 10 }, () =>
    wFetch("/api/demo/receipts", {
      method: "POST",
      headers: { "content-type": "application/json", "idempotency-key": raceIdemKey, "x-tenant-id": tenantA },
      body: JSON.stringify({
        kid: qRace.kid,
        quote: qRace.quote,
        quoteSignature: qRace.quoteSignature,
        expectedPolicySnapshotHash: qRace.quote.policySnapshotHash
      })
    }).then(async (r) => ({ status: r.status, replayed: r.headers.get("idempotent-replayed"), body: await r.json() }))
  )
);
assert.equal(race10.every((x) => x.status === 201), true);
assert.equal(new Set(race10.map((x) => x.body.receipt.payload.receiptId)).size, 1);
assert.equal(race10.filter((x) => x.replayed === "false").length, 1);
assert.equal(race10.filter((x) => x.replayed === "true").length, 9);

// =========================================================================
// ADV-02b: 10-way concurrent GET /api/demo/402-feed quota race (callCount = 5 -> EXACTLY 5 HTTP 200 + 5 HTTP 402)!
// =========================================================================
const receiptHdrForQuotaRace = race10[0].body.receiptHeader;
const quotaRace10 = await Promise.all(
  Array.from({ length: 10 }, () =>
    wFetch("/api/demo/402-feed", { headers: { "x-iae-license-receipt": receiptHdrForQuotaRace } })
      .then((r) => ({ status: r.status, err: r.headers.get("x-iae-receipt-error") }))
  )
);
assert.equal(quotaRace10.filter((x) => x.status === 200).length, 5, "Exactly 5 of 10 concurrent feed unlocks may succeed for callCount=5!");
assert.equal(quotaRace10.filter((x) => x.status === 402 && x.err === "RECEIPT_QUOTA_EXHAUSTED").length, 5);

// =========================================================================
// ADV-03: 5-way concurrent distinct-Idempotency-Key race against ONE quote (1:1 consumption)!
// =========================================================================
const qOne = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": tenantA },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 3, territory: "US" })
})).json();
const quoteRace5 = await Promise.all(
  Array.from({ length: 5 }, (_, i) =>
    wFetch("/api/demo/receipts", {
      method: "POST",
      headers: { "content-type": "application/json", "idempotency-key": `q1-key-${i}-${randomUUID()}`, "x-tenant-id": tenantA },
      body: JSON.stringify({
        kid: qOne.kid,
        quote: qOne.quote,
        quoteSignature: qOne.quoteSignature,
        expectedPolicySnapshotHash: qOne.quote.policySnapshotHash
      })
    }).then(async (r) => ({ status: r.status, body: await r.json() }))
  )
);
assert.equal(quoteRace5.filter((x) => x.status === 201).length, 1);
assert.equal(quoteRace5.filter((x) => x.status === 409 && x.body.error === "QUOTE_ALREADY_CONSUMED").length, 4);

// =========================================================================
// ADV-04: Concurrent conflicting-payload race (same Idempotency-Key, 2 distinct quotes)!
// =========================================================================
const qC1 = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": tenantA },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 2, territory: "US" })
})).json();
const qC2 = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": tenantA },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 4, territory: "US" })
})).json();
const conflictIdem = `conflict-race-${randomUUID()}`;
const [cRes1, cRes2] = await Promise.all([
  wFetch("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": conflictIdem, "x-tenant-id": tenantA },
    body: JSON.stringify({ kid: qC1.kid, quote: qC1.quote, quoteSignature: qC1.quoteSignature, expectedPolicySnapshotHash: qC1.quote.policySnapshotHash })
  }),
  wFetch("/api/demo/receipts", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": conflictIdem, "x-tenant-id": tenantA },
    body: JSON.stringify({ kid: qC2.kid, quote: qC2.quote, quoteSignature: qC2.quoteSignature, expectedPolicySnapshotHash: qC2.quote.policySnapshotHash })
  })
]);
assert.deepEqual([cRes1.status, cRes2.status].sort((a, b) => a - b), [201, 409]);

// =========================================================================
// ADV-05: Cross-tenant isolation (including identical Idempotency-Key across two tenants!), omitted-header, & ':' block!
// =========================================================================
const sharedIdemAcrossTenants = `shared-idem-${randomUUID()}`;
const qTen1 = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "tenant-iso-one" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 1, territory: "US" })
})).json();
const qTen2 = await (await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "tenant-iso-two" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 2, territory: "US" })
})).json();
const rTen1 = await wFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": sharedIdemAcrossTenants, "x-tenant-id": "tenant-iso-one" },
  body: JSON.stringify({ kid: qTen1.kid, quote: qTen1.quote, quoteSignature: qTen1.quoteSignature, expectedPolicySnapshotHash: qTen1.quote.policySnapshotHash })
});
const rTen2 = await wFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": sharedIdemAcrossTenants, "x-tenant-id": "tenant-iso-two" },
  body: JSON.stringify({ kid: qTen2.kid, quote: qTen2.quote, quoteSignature: qTen2.quoteSignature, expectedPolicySnapshotHash: qTen2.quote.policySnapshotHash })
});
assert.equal(rTen1.status, 201);
assert.equal(rTen2.status, 201, "Distinct tenants using identical Idempotency-Key MUST be isolated!");
assert.notEqual((await rTen1.json()).receipt.payload.receiptId, (await rTen2.json()).receipt.payload.receiptId);

const badColonTenant = await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "foo:bar" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY" })
});
assert.equal(badColonTenant.status, 400);

const crossTenant = await wFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": `steal-${randomUUID()}`, "x-tenant-id": "tenant-attacker" },
  body: JSON.stringify({ kid: qOne.kid, quote: qOne.quote, quoteSignature: qOne.quoteSignature, expectedPolicySnapshotHash: qOne.quote.policySnapshotHash })
});
assert.equal(crossTenant.status, 403);

const omittedTenant = await wFetch("/api/demo/receipts", {
  method: "POST",
  headers: { "content-type": "application/json", "idempotency-key": `omit-${randomUUID()}` },
  body: JSON.stringify({ kid: qOne.kid, quote: qOne.quote, quoteSignature: qOne.quoteSignature, expectedPolicySnapshotHash: qOne.quote.policySnapshotHash })
});
assert.equal(omittedTenant.status, 403);

// =========================================================================
// ADV-06: SQLite SandboxLedgerRepository Replay-After-Expiry, Replay-After-Catalog-Mismatch, getNextExpiryMs & pruneExpiredBatch!
// =========================================================================
const repoA = doNs.getRepo(tenantA);
const now = Date.now();
const commitFirst = repoA.commitOrReplaySettlement({
  storeKey: "sk-exp-recovery",
  tenantId: tenantA,
  quoteId: "qt-exp-recovery",
  idempotencyKey: "ik-exp-recovery",
  bindingHash: "bh-exp-recovery",
  quoteExpired: false,
  quoteExpiresAtMs: now + 300_000,
  candidateReceiptId: "rcpt-exp-recovery",
  candidateMaxCalls: 1,
  candidateExpiresAtMs: now + 600_000,
  candidateResponseJson: JSON.stringify({ ok: true, receiptId: "rcpt-exp-recovery" }),
  nowMs: now
});
assert.equal(commitFirst.status, "COMMITTED");

// Retry AFTER quote expired OR catalog mutated MUST STILL REPLAY committed receipt!
const replayAfterQuoteExp = repoA.commitOrReplaySettlement({
  storeKey: "sk-exp-recovery",
  tenantId: tenantA,
  quoteId: "qt-exp-recovery",
  idempotencyKey: "ik-exp-recovery",
  bindingHash: "bh-exp-recovery",
  quoteExpired: true,
  policySnapshotMismatch: true,
  candidateReceiptId: "rcpt-should-not-use",
  candidateMaxCalls: 1,
  candidateExpiresAtMs: now + 600_000,
  candidateResponseJson: JSON.stringify({ ok: false }),
  nowMs: now + 310_000
});
assert.equal(replayAfterQuoteExp.status, "REPLAY");
assert.equal(JSON.parse(replayAfterQuoteExp.responseJson).receiptId, "rcpt-exp-recovery");

// Brand-new Idempotency-Key with expired quote MUST return QUOTE_EXPIRED!
const brandNewExpired = repoA.commitOrReplaySettlement({
  storeKey: "sk-brand-new-exp",
  tenantId: tenantA,
  quoteId: "qt-brand-new-exp",
  idempotencyKey: "ik-brand-new-exp",
  bindingHash: "bh-brand-new-exp",
  quoteExpired: true,
  candidateReceiptId: "rcpt-nope",
  candidateMaxCalls: 1,
  candidateExpiresAtMs: now + 600_000,
  candidateResponseJson: "{}",
  nowMs: now + 310_000
});
assert.equal(brandNewExpired.status, "QUOTE_EXPIRED");

// Direct HTTP 410 QUOTE_EXPIRED via SandboxLedgerRepository
assert.equal(repoA.consumeReceiptQuota({ tenantId: tenantA, receiptId: "rcpt-exp-recovery", nowMs: now }).allowed, true);
assert.equal(repoA.consumeReceiptQuota({ tenantId: tenantA, receiptId: "rcpt-exp-recovery", nowMs: now }).reason, "RECEIPT_QUOTA_EXHAUSTED");

// Verify getNextExpiryMs() and alarm-driven pruneExpiredBatch(future, 250, true) clean up expired SQLite rows cleanly!
const nextExp = repoA.getNextExpiryMs();
assert.ok(Number.isFinite(nextExp) && nextExp > now);
repoA.pruneExpiredBatch(now + 10_000_000, 250, true);
assert.equal(repoA.getNextExpiryMs(), null, "All expired SQLite DO rows MUST be pruned when past max TTL!");

// Verify InMemoryTenantLedgerStore non-evicting read & capacity fail-closed
const memStore = new InMemoryTenantLedgerStore();
assert.equal(
  memStore.commitOrReplaySettlement({
    storeKey: "m1", tenantId: "t1", quoteId: "q1", idempotencyKey: "i1", bindingHash: "b1",
    quoteExpired: false, candidateReceiptId: "r1", candidateMaxCalls: 1, candidateExpiresAtMs: now + 60_000,
    candidateResponseJson: '{"id":"r1"}', nowMs: now
  }).status,
  "COMMITTED"
);
// Reading unknown tenant quota MUST NOT allocate/evict buckets!
for (let i = 0; i < 300; i++) {
  assert.equal(memStore.consumeReceiptQuota({ tenantId: `nonexistent-${i}`, receiptId: "r-none", nowMs: now }).reason, "RECEIPT_NOT_ISSUED");
}
// Original tenant t1 MUST STILL BE INTACT (not evicted by read-only DoS!)
assert.equal(memStore.consumeReceiptQuota({ tenantId: "t1", receiptId: "r1", nowMs: now }).allowed, true);
assert.equal(memStore.consumeReceiptQuota({ tenantId: "t1", receiptId: "r1", nowMs: now }).reason, "RECEIPT_QUOTA_EXHAUSTED");

console.log(JSON.stringify({
  suite: "REAL_WORKER_AND_SQLITE_DO_ADVERSARIAL",
  mockServerLinesExecuted: 0,
  approveSpoofBlocked403: true,
  concurrent10WayIdempotencySingleReceipt: true,
  concurrent10WayQuotaRaceExact5of10: true,
  concurrent5WayQuoteOneToOneEnforced: true,
  concurrentConflict201And409: true,
  crossTenantIdenticalIdempotencyIsolated: true,
  expiredAndCatalogDriftReplayRecoveryVerified: true,
  sqliteDoAlarmPruneAndNonEvictingReadVerified: true
}, null, 2));

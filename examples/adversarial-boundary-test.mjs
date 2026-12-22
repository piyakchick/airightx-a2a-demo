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
 * `ctx.storage.sql.exec(query, ...params)` cursor contract + DO Stub `fetch` interface!
 */
function createSqliteBackedDoNamespace() {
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
          if (/^SELECT\b/iu.test(trimmed)) {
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
const uniqueReceiptIds = new Set(race10.map((x) => x.body.receipt.payload.receiptId));
assert.equal(uniqueReceiptIds.size, 1, "10 concurrent retries MUST yield exactly ONE unique receiptId!");
assert.equal(race10.filter((x) => x.replayed === "false").length, 1, "Exactly 1 request must commit");
assert.equal(race10.filter((x) => x.replayed === "true").length, 9, "Exactly 9 requests must replay");

// =========================================================================
// ADV-03: 5-way concurrent distinct-Idempotency-Key race against ONE quote (1:1 consumption)!
// =========================================================================
const qOneRes = await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": tenantA },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 3, territory: "US" })
});
const qOne = await qOneRes.json();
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
assert.equal(quoteRace5.filter((x) => x.status === 201).length, 1, "Exactly 1 settlement may consume a quote!");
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
const conflictStatuses = [cRes1.status, cRes2.status].sort((a, b) => a - b);
assert.deepEqual(conflictStatuses, [201, 409], "Concurrent conflicting payloads MUST produce exactly [201, 409]!");

// =========================================================================
// ADV-05: Cross-tenant isolation, omitted-header bypass, & ':' delimiter collision attack!
// =========================================================================
const badColonTenant = await wFetch("/api/demo/quotes", {
  method: "POST",
  headers: { "content-type": "application/json", "x-tenant-id": "foo:bar" },
  body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY" })
});
assert.equal(badColonTenant.status, 400, "':' in X-Tenant-Id MUST be rejected fail-closed!");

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
assert.equal(omittedTenant.status, 403, "Omitted X-Tenant-Id MUST fail closed on non-default tenant quote!");

// =========================================================================
// ADV-06: Quote-expiry-after-commit recovery in REAL SQLite SandboxLedgerRepository!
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
  candidateReceiptId: "rcpt-exp-recovery",
  candidateMaxCalls: 1,
  candidateExpiresAtMs: now + 600_000,
  candidateResponseJson: JSON.stringify({ ok: true, receiptId: "rcpt-exp-recovery" }),
  nowMs: now
});
assert.equal(commitFirst.status, "COMMITTED");

// Retry AFTER quote expired (quoteExpired: true) MUST STILL REPLAY the committed receipt!
const replayAfterQuoteExp = repoA.commitOrReplaySettlement({
  storeKey: "sk-exp-recovery",
  tenantId: tenantA,
  quoteId: "qt-exp-recovery",
  idempotencyKey: "ik-exp-recovery",
  bindingHash: "bh-exp-recovery",
  quoteExpired: true,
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

// Quota metering directly in SQLite: call 1 allowed, call 2 exhausted
assert.equal(repoA.consumeReceiptQuota({ receiptId: "rcpt-exp-recovery", nowMs: now }).allowed, true);
const qEx = repoA.consumeReceiptQuota({ receiptId: "rcpt-exp-recovery", nowMs: now });
assert.equal(qEx.allowed, false);
assert.equal(qEx.reason, "RECEIPT_QUOTA_EXHAUSTED");

// Also verify InMemoryTenantLedgerStore parity
const memStore = new InMemoryTenantLedgerStore();
assert.equal(
  memStore.commitOrReplaySettlement({
    storeKey: "m1", tenantId: "t1", quoteId: "q1", idempotencyKey: "i1", bindingHash: "b1",
    quoteExpired: false, candidateReceiptId: "r1", candidateMaxCalls: 1, candidateExpiresAtMs: now + 60_000,
    candidateResponseJson: '{"id":"r1"}', nowMs: now
  }).status,
  "COMMITTED"
);
assert.equal(memStore.consumeReceiptQuota({ tenantId: "t1", receiptId: "r1", nowMs: now }).allowed, true);
assert.equal(memStore.consumeReceiptQuota({ tenantId: "t1", receiptId: "r1", nowMs: now }).reason, "RECEIPT_QUOTA_EXHAUSTED");

console.log(JSON.stringify({
  suite: "REAL_WORKER_AND_SQLITE_DO_ADVERSARIAL",
  mockServerLinesExecuted: 0,
  approveSpoofBlocked403: true,
  concurrent10WayIdempotencySingleReceipt: true,
  concurrent5WayQuoteOneToOneEnforced: true,
  concurrentConflict201And409: true,
  crossTenantAndColonCollisionBlocked: true,
  expiredQuoteReplayRecoveryVerified: true,
  sqliteDurableObjectRepoVerified: true
}, null, 2));

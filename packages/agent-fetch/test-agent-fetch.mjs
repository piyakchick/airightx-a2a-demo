import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import workerApp, { InMemoryTenantLedgerStore } from "../../worker/app.js";
import {
  AirightxSpendGuardError,
  createAirightxFetch,
  getAgentScorecard,
  registerAgentIdentity
} from "./index.mjs";

const kp = generateKeyPairSync("ed25519");
const privJwk = { ...kp.privateKey.export({ format: "jwk" }), kid: "airightx-af-test-v1", alg: "EdDSA", use: "sig" };
const env = {
  SANDBOX_ED25519_PRIVATE_JWK: JSON.stringify(privJwk),
  __localLedgerStore: new InMemoryTenantLedgerStore()
};

const inProcessFetch = (input, init) => {
  const req = input instanceof Request ? new Request(input, init) : new Request(String(input), init);
  return workerApp.fetch(req, env);
};

// 1. Zero-touch BYO-Ed25519 self-registration
const reg = await registerAgentIdentity({
  agentId: "agent-fetch-e2e-01",
  framework: "airightx-agent-fetch-test",
  fetchImpl: inProcessFetch
});
assert.equal(reg.agentId, "agent-fetch-e2e-01");
assert.equal(reg.registration.status, "REGISTERED");
assert.equal(reg.registration.agent.scorecard.tier, "UNSCORED_NEW");

// 2. 1-line HTTP 402 automatic negotiation + receipt quota reuse on 2nd call!
const agentFetch = createAirightxFetch({
  fetchImpl: inProcessFetch,
  agentId: "agent-fetch-e2e-01",
  tenantId: "tenant-af-e2e",
  defaultCallCount: 3,
  spendGuard: {
    maxSingleTxMinor: 1_000n,
    maxDaily24hMinor: 2_000n,
    allowedHosts: ["airightx.com"]
  }
});

const call1 = await agentFetch("https://airightx.com/api/demo/402-feed");
assert.equal(call1.status, 200);
const body1 = await call1.json();
assert.equal(body1.unlocked, true);
assert.equal(body1.quotaMetering.remainingCalls, 2);

// Second call reuses cached receipt (zero new quote/receipt spend!)
const call2 = await agentFetch("https://airightx.com/api/demo/402-feed");
assert.equal(call2.status, 200);
const body2 = await call2.json();
assert.equal(body2.quotaMetering.remainingCalls, 1);
assert.equal(agentFetch.getStats().spendEvents24h, 1);

// 3. Observed BYO-Ed25519 scorecard automatically updated!
const sc = await getAgentScorecard({ agentId: "agent-fetch-e2e-01", fetchImpl: inProcessFetch });
assert.equal(sc.ok, true);
assert.equal(sc.body.agent.observedMetrics.completedReceipts, 1);
assert.equal(sc.body.agent.observedMetrics.unlockedCalls, 2);
assert.equal(sc.body.agent.scorecard.tier, "TIER_A");
assert.equal(sc.body.agent.scorecard.reliabilityScore, 100);

// 4. Local Spend-Guard blocks over-cap quote BEFORE committing!
const tightFetch = createAirightxFetch({
  fetchImpl: inProcessFetch,
  agentId: "agent-tight-cap",
  tenantId: "tenant-tight",
  defaultCallCount: 10,
  spendGuard: { maxSingleTxMinor: 100n, maxDaily24hMinor: 100n }
});
await assert.rejects(
  () => tightFetch("https://airightx.com/api/demo/402-feed"),
  (err) => err instanceof AirightxSpendGuardError && err.code === "SINGLE_TX_CAP_EXCEEDED"
);

// 5. Host allowlist blocks unapproved hosts
const hostGuarded = createAirightxFetch({
  fetchImpl: inProcessFetch,
  spendGuard: { allowedHosts: ["airightx.com"] }
});
await assert.rejects(
  () => hostGuarded("https://evil.example/api/data"),
  /HOST_NOT_ALLOWLISTED/u
);

console.log(JSON.stringify({ suite: "AGENT_FETCH_SDK_TESTS", status: "PASS", tests: 5 }));

/**
 * Standalone 6-Step A2A Walkthrough (Hardened with Real Assertions & Shared BigInt LRM Clearing)
 */
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as ed25519Sign } from "node:crypto";
import {
  PHASE_A_BOUNDARY,
  RECEIPT_SIGNING_DOMAIN,
  canonicalizeReceiptPayload,
  verifyAirightxReceiptSignature
} from "../packages/gate-402/index.mjs";
import { allocateLargestRemainder } from "../worker/app.js";

async function main() {
  const mode = process.argv[2] === "live" ? "live" : "offline";
  console.log(`\n=== AI Right Exchange (airightx.com) 6-Step A2A Walkthrough (${mode}) ===`);

  // Step 1 & 2: Optional live discovery probe (with explicit 10s abort timeout)
  if (mode === "live") {
    const cardRes = await fetch("https://airightx.com/.well-known/agent-card.json", {
      signal: AbortSignal.timeout(10_000)
    });
    assert.equal(cardRes.status, 200);
    const card = await cardRes.json();
    assert.equal(card.authorityBoundary.payoutEligible, false);

    const probe = await fetch("https://airightx.com/api/demo/402-feed", {
      signal: AbortSignal.timeout(10_000)
    });
    assert.equal(probe.status, 402);
    assert.ok((probe.headers.get("www-authenticate") || "").startsWith("Airightx "));
  }

  // Step 3: Canonical SHA-256 Policy Snapshot Pinning (409 Defense)
  const pinnedTerms = {
    accessFeeMinor: 500,
    allowedUseTypes: ["ACCESS", "INFERENCE"],
    assetCode: "SEMI-HBM4-SUPPLY",
    assetId: "11111111-1111-4111-8111-111111111111",
    callFeeMinor: 25,
    currency: "USD",
    lineageSplits: [
      { beneficiaryId: "ben-derived-analyst-org", weightPpm: 600000 },
      { beneficiaryId: "ben-parent-corpus-org", weightPpm: 400000 }
    ],
    platformFeeBps: 0,
    policyId: "22222222-2222-4222-8222-222222222222",
    policyVersion: 1,
    territory: "US"
  };
  const pinnedHash = createHash("sha256").update(canonicalizeReceiptPayload(pinnedTerms), "utf8").digest("hex");
  const hikedHash = createHash("sha256").update(canonicalizeReceiptPayload({ ...pinnedTerms, accessFeeMinor: 50000 }), "utf8").digest("hex");
  assert.notEqual(pinnedHash, hikedHash, "Mid-flight seller price hike MUST invalidate policySnapshotHash");

  // Step 4 & 5: Pure BigInt Zero-Drift Largest-Remainder Clearing (DEBIT == CREDIT)
  const totalMinor = 750; // $7.50 USD
  const clearing = allocateLargestRemainder(totalMinor, pinnedTerms.lineageSplits);
  assert.equal(clearing.debitMinorUnits, 750);
  assert.equal(clearing.creditMinorUnits, 750);
  assert.equal(clearing.roundingDriftMinorUnits, 0);

  // Step 6: Domain-Separated Ed25519 Usage Receipt Signing, Verification & Tamper Rejection
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const jwks = {
    keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "standalone-demo-key", x: publicKey.export({ format: "jwk" }).x }]
  };
  const now = Date.now();
  const payload = {
    artifactType: "USAGE_RECEIPT",
    receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
    receiptId: "rcpt-standalone-001",
    quoteId: "qt-standalone-001",
    idempotencyKey: "idem-standalone-001",
    tenantId: "tenant-standalone-demo",
    buyerAgentId: "agent-standalone-buyer",
    kid: "standalone-demo-key",
    issuer: "https://airightx.com",
    audience: "airightx.com",
    assetId: pinnedTerms.assetId,
    policyId: pinnedTerms.policyId,
    policySnapshotHash: pinnedHash,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 600_000).toISOString(),
    totalMinorUnits: clearing.debitMinorUnits,
    roundingDriftMinorUnits: clearing.roundingDriftMinorUnits,
    platformFeePercent: PHASE_A_BOUNDARY.platformFeePercent,
    legalAuthority: PHASE_A_BOUNDARY.legalAuthority,
    financialAuthority: PHASE_A_BOUNDARY.financialAuthority,
    payoutEligible: PHASE_A_BOUNDARY.payoutEligible
  };
  const canonical = canonicalizeReceiptPayload(payload);
  const receipt = {
    receiptVersion: "AIRIGHTX_USAGE_RECEIPT_V1",
    kid: "standalone-demo-key",
    alg: "EdDSA",
    payload: JSON.parse(canonical),
    payloadSha256: createHash("sha256").update(canonical, "utf8").digest("hex"),
    signature: ed25519Sign(null, Buffer.from(`${RECEIPT_SIGNING_DOMAIN}${canonical}`, "utf8"), privateKey).toString("base64url")
  };
  const verify = await verifyAirightxReceiptSignature(receipt, jwks, {
    expectedAudience: "airightx.com",
    expectedAssetId: pinnedTerms.assetId,
    expectedPolicyId: pinnedTerms.policyId
  });
  assert.equal(verify.verified, true);

  // Explicit tamper rejection assertion
  const tampered = {
    ...receipt,
    payload: { ...receipt.payload, totalMinorUnits: 0 },
    payloadSha256: undefined
  };
  const tamperVerify = await verifyAirightxReceiptSignature(tampered, jwks, {
    expectedAudience: "airightx.com",
    expectedAssetId: pinnedTerms.assetId,
    expectedPolicyId: pinnedTerms.policyId
  });
  assert.equal(tamperVerify.verified, false);
  assert.equal(tamperVerify.reason, "INVALID_ED25519_SIGNATURE");

  console.log(JSON.stringify({
    suite: "STANDALONE_A2A_DEMO",
    allAssertionsPassed: true,
    tamperRejectionVerified: true,
    clearing,
    verifiedKid: verify.kid,
    authorityBoundary: PHASE_A_BOUNDARY
  }, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

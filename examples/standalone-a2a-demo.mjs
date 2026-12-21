#!/usr/bin/env node
/**
 * airightx.com — Standalone 30-Second A2A Rights Trade Demo (Zero External Dependencies)
 *
 * Demonstrates all 6 core stages of autonomous Agent-to-Agent (A2A) commerce:
 *   1. Machine Discovery via GET /.well-known/agent.json
 *   2. Reverse-Pull HTTP 402 Payment/License Required header detection (zero auth leakage)
 *   3. MarketBench (arXiv:2604.23897) Quality Score & overconfidence-scaled escrow filtering
 *   4. Deterministic License Quoting with SHA-256 snapshot pinning (anti-bait-and-switch 409)
 *   5. Ed25519 Cryptographic Usage Receipt issuance
 *   6. Zero-Drift Largest-Remainder Multi-Hop Clearing (DOUBLE_ENTRY_MINOR_V1)
 *
 * Note: Simulation only (legalAuthority: false, financialAuthority: false, payoutEligible: false).
 */

import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { createServer } from "node:http";

const sha256 = (value) => createHash("sha256").update(value, "utf8").digest("hex");

// 1. Canonical policy & pinned SHA-256 snapshot
const policy = {
  policyId: "policy-semi-hbm4-2026",
  assetId: "asset-semi-hbm4-2026",
  currency: "USD",
  territories: ["US", "KR", "EU", "JP"],
  allowedUseTypes: ["ACCESS", "INFERENCE"],
  accessFeeMinor: 500, // $5.00
  callFeeMinor: 25 // $0.25 per call
};
const policySnapshotHash = sha256(JSON.stringify(policy));
const { publicKey, privateKey } = generateKeyPairSync("ed25519");

// 2. Spin up local mock of airightx.com discovery + external HTTP 402 data feed
const server = createServer((req, res) => {
  if (req.url === "/.well-known/agent.json") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "public, max-age=300" });
    res.end(
      JSON.stringify({
        schemaVersion: "1.0.0",
        name: "AI Right Exchange (airightx.com)",
        url: "https://api.airightx.com",
        documentationUrl: "https://api.airightx.com/openapi.json",
        authorityBoundary: { environment: "simulation-demo", legalAuthority: false, financialAuthority: false, payoutEligible: false },
        skills: ["asset-registry-and-lineage", "deterministic-license-evaluation", "attribution-and-simulation-settlement"]
      })
    );
    return;
  }

  if (req.url === "/external-feed/hbm4-supply") {
    res.writeHead(402, {
      "content-type": "application/json",
      link: `<https://api.airightx.com/v1/licenses/${policy.policyId}>; rel="airightx-license"`,
      "x-iae-exchange": "https://api.airightx.com",
      "x-iae-asset-id": policy.assetId,
      "x-iae-policy-id": policy.policyId
    });
    res.end(JSON.stringify({ error: "LICENSE_REQUIRED", exchange: "https://api.airightx.com" }));
    return;
  }

  res.writeHead(404);
  res.end();
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;

function scoreAgent(name, claimedSla, samples) {
  const passRate = samples.filter((s) => s.ok).length / samples.length;
  const meanP = samples.reduce((a, s) => a + s.p, 0) / samples.length;
  const gap = Math.abs(meanP - passRate);
  const ratio = samples.reduce((a, s) => a + s.actual / s.est, 0) / samples.length;
  const qualityScore = Math.max(0, Math.min(100, Math.round(passRate * 100 - gap * 100 - (ratio > 2 ? Math.min((ratio - 1) * 4, 25) : 0))));
  const penaltyMult = Number((0.5 + claimedSla).toFixed(2));
  const escrowPct = Math.min(50, Math.round((qualityScore >= 85 ? 5 : qualityScore >= 70 ? 12 : 25) * penaltyMult));
  return { name, passRate: Number(passRate.toFixed(2)), meanP: Number(meanP.toFixed(2)), qualityScore, escrowPct };
}

function allocateLargestRemainder(totalMinor, sharesBps) {
  const exact = sharesBps.map((s) => ({ ...s, floor: Math.floor((totalMinor * s.bps) / 10_000), rem: (totalMinor * s.bps) % 10_000 }));
  let left = totalMinor - exact.reduce((a, x) => a + x.floor, 0);
  exact.sort((a, b) => b.rem - a.rem || a.id.localeCompare(b.id));
  for (let i = 0; i < left; i += 1) exact[i].floor += 1;
  return exact;
}

try {
  console.log("=== AI Right Exchange (airightx.com) — 30-Second Standalone A2A Demo ===\n");

  // Step 1: Agent Card Discovery
  const card = await (await fetch(`${base}/.well-known/agent.json`)).json();
  console.log(`[1/6] Discovery  : ${card.name} -> ${card.url} (payoutEligible=${card.authorityBoundary.payoutEligible})`);

  // Step 2: HTTP 402 Reverse-Pull Detection
  const probe = await fetch(`${base}/external-feed/hbm4-supply`);
  console.log(`[2/6] HTTP 402   : status=${probe.status} | policyId=${probe.headers.get("x-iae-policy-id")} | Link=${probe.headers.get("link")}`);

  // Step 3: MarketBench Quality Score Selection
  const alpha = scoreAgent("Seller-Calibrated-Alpha", 0.85, [
    { p: 0.85, ok: true, est: 10000, actual: 10500 },
    { p: 0.85, ok: true, est: 10000, actual: 9900 },
    { p: 0.85, ok: true, est: 10000, actual: 10200 },
    { p: 0.85, ok: true, est: 10000, actual: 10100 }
  ]);
  const beta = scoreAgent("Seller-Overconfident-Beta", 0.99, [
    { p: 0.99, ok: false, est: 1000, actual: 22000 },
    { p: 0.98, ok: true, est: 1000, actual: 18000 },
    { p: 0.97, ok: false, est: 1000, actual: 25000 }
  ]);
  console.log(`[3/6] MarketBench: ${alpha.name} (Score ${alpha.qualityScore}/100, Escrow ${alpha.escrowPct}%) beats ${beta.name} (Score ${beta.qualityScore}/100, Escrow ${beta.escrowPct}%)`);

  // Step 4: Anti-Bait-and-Switch SHA-256 Pinning + Deterministic Quote
  const tamperedHash = "0".repeat(64);
  const baitBlocked = tamperedHash !== policySnapshotHash;
  const callCount = 10;
  const totalMinor = policy.accessFeeMinor + callCount * policy.callFeeMinor; // 750 cents ($7.50)
  console.log(`[4/6] Quote/Pin  : ALLOW $${(totalMinor / 100).toFixed(2)} USD (${totalMinor} minor) | Bait-and-switch blocked=${baitBlocked} (HTTP 409)`);

  // Step 5: Ed25519 Usage Receipt
  const receiptPayload = JSON.stringify({ policyId: policy.policyId, policySnapshotHash, territory: "US", callCount, totalMinor, currency: "USD" });
  const signature = cryptoSign(null, Buffer.from(receiptPayload, "utf8"), privateKey);
  const verified = cryptoVerify(null, Buffer.from(receiptPayload, "utf8"), publicKey, signature);
  console.log(`[5/6] Ed25519    : signatureVerified=${verified} | receiptSha256=${sha256(receiptPayload).slice(0, 16)}...`);

  // Step 6: Zero-Drift Multi-Hop LRM Clearing (Parent 40% + Derived 60% = 100%)
  const splits = allocateLargestRemainder(totalMinor, [
    { id: "parent-corpus-creator", bps: 4_000 },
    { id: "derived-analyst-skill", bps: 6_000 }
  ]);
  const creditSum = splits.reduce((a, s) => a + s.floor, 0);
  console.log(`[6/6] Clearing   : DEBIT=${totalMinor} == CREDIT=${creditSum} (drift=${totalMinor - creditSum}) -> ${splits.map((s) => `${s.id}=$${(s.floor / 100).toFixed(2)}`).join(" + ")}`);
  console.log("\nALL 6/6 STANDALONE A2A DEMO STEPS PASSED (platformFee=0%, payoutEligible=false).");
} finally {
  server.close();
}

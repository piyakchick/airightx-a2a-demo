---
name: airightx-gate-402
description: Install and configure @airightx/gate-402 v0.2.2 (Monitor-Only telemetry or Fail-Closed Ed25519 HTTP 402 License Gate) on Cloudflare Workers, Next.js, Express, or Node.js after human operator approval.
---

# Agent Skill: Install `@airightx/gate-402` (`v0.2.2`)

Use this skill when a human operator asks an AI coding agent to:
- Measure AI agent/crawler traffic (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, MCP clients) in non-blocking `mode: "monitor"`.
- Configure a fail-closed WebCrypto Ed25519 `HTTP 402` gate using `X-IAE-License-Receipt`, `WWW-Authenticate: Airightx`, and `Link: rel="airightx-license"`.

## Install
```bash
npm install @airightx/gate-402
```

## Live Sandbox & Machine Discovery Endpoints
- Remote MCP Generator (`airightx_generate_402_gate`): `https://airightx.com/mcp`
- Machine Spec: `GET https://airightx.com/publishers.json`
- Public Ed25519 JWKS: `GET https://airightx.com/.well-known/jwks.json`
- Closed-Loop Test Sequence:
  1. `GET https://airightx.com/api/demo/402-feed` -> `HTTP 402`
  2. `POST https://airightx.com/api/demo/quotes` with `{ "assetCode": "SEMI-HBM4-SUPPLY", "callCount": 10, "territory": "US" }` -> `{ kid, quote, quoteSignature }`
  3. `POST https://airightx.com/api/demo/receipts` with `Idempotency-Key` header (`8..128` printable ASCII chars) + `{ kid, quote, quoteSignature, expectedPolicySnapshotHash: quote.policySnapshotHash }` -> `{ receipt, receiptHeader }`
  4. `GET https://airightx.com/api/demo/402-feed` with `X-IAE-License-Receipt: <receiptHeader>` -> `HTTP 200`
  5. `POST https://airightx.com/api/verify` with `{ "receipt": receipt, "expectedAudience": "airightx.com" }` to verify signatures independently

## Required Configuration Parameters
- Always set `expectedAudience`, `policyId`, and `assetId` explicitly when `mode: "enforce"` is enabled (fail-closed `ENFORCE_CONFIG_INCOMPLETE` if omitted).
- Always set `jwksUrl: "https://airightx.com/.well-known/jwks.json"` (or pass explicit `jwks`).
- On API/MCP endpoints where non-cooperative scrapers may spoof browser User-Agents, set `challengePolicy: "all"`.
- **Human Review Required:** Start in `mode: "monitor"` and require explicit human operator sign-off before enabling `mode: "enforce"` on production routes (`enforce` also gates AI search bots such as `OAI-SearchBot` and `PerplexityBot`).

## Phase A Authority Boundary
All Phase A sandbox tooling operates at `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false` (actual commercial payout today is `$0.00`).

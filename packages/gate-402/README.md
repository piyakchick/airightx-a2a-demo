# `@airightx/gate-402` (`v0.2.0`)

Zero-dependency **Fail-Closed HTTP 402 License Gate & WebCrypto Ed25519 Receipt Verifier** for Cloudflare Workers, Next.js Edge, Express, and Node.js.

## What's New in `v0.2.0` (Security Hardening)
- **Fail-Closed Default Ed25519 Verification**: In `mode: "enforce"`, all async adapters (`createCloudflareWorkerGate`, `createExpressGate`, `createNextMiddlewareGate`) verify `X-IAE-License-Receipt` cryptographically via WebCrypto Ed25519 against cached `/.well-known/jwks.json` by default (zero unverified string bypass).
- **Replay & Cross-Publisher Protection**: Enforces `expiresAt` TTL (`RECEIPT_EXPIRED`), `revokedKids` (`REVOKED_SIGNING_KEY`), `expectedPolicyId` (`POLICY_MISMATCH`), `expectedAssetId` (`ASSET_MISMATCH`), and `expectedAudience` (`AUDIENCE_MISMATCH`).
- **Dual HTTP 402 Discovery Headers**: Emits both RFC 8288 `Link: rel="airightx-license"` and `WWW-Authenticate: Airightx realm="...", policy="...", asset="...", mcp="...", jwks="..."`.

## Operating Modes
- **`mode: "monitor"`** *(default)* — Zero blocking, 0% human/SEO impact. Emits zero-PII JSON telemetry and passive `Link` + `WWW-Authenticate` discovery headers.
- **`mode: "enforce"`** — Passes human browsers untouched; serves `HTTP 402` to unlicensed AI agents and unlocks `HTTP 200` only when a genuine, unexpired, policy/audience-matched Ed25519 `X-IAE-License-Receipt` is supplied.
  - *Security note*: `User-Agent`-based classification is designed to protect humans/SEO from disruption while catching compliant AI agents (`GPTBot`, `ClaudeBot`, `PerplexityBot`, MCP clients). For adversarial scrapers that spoof browser User-Agents on API routes, verify `X-IAE-License-Receipt` unconditionally via `verifyAirightxReceiptSignature()`.

## Live Closed-Loop Sandbox (`$0/mo`, Phase A Simulation)
- Live 402 unlockable feed: `https://airightx.com/api/demo/402-feed`
- Public Ed25519 JWKS: `https://airightx.com/.well-known/jwks.json`
- Interactive receipt verifier: `https://airightx.com/verify`
- Remote MCP generator (`airightx_generate_402_gate`): `https://airightx.com/mcp`
- Authority boundary: `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

## Verify Locally
```bash
node ./test-gate-402.mjs
```

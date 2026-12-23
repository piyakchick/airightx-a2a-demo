# `@airightx/gate-402` (`v0.2.2`)

Zero-dependency **Fail-Closed HTTP 402 License Gate & Domain-Separated WebCrypto Ed25519 Receipt/Quote Verifier** for Cloudflare Workers, Next.js Edge, Express, and Node.js.

## Security Hardening in `v0.2.2`
- **Fail-Closed Enforce-Mode Binding & Fast Pre-Validation**: `mode: "enforce"` requires explicit non-empty `expectedAudience`, `policyId`, and `assetId` (`ENFORCE_CONFIG_INCOMPLETE` if omitted, blocking `$0` free-asset replay), and pre-validates receipt envelopes locally before fetching remote JWKS.
- **RFC 9112 & Traversal Hardening**: `createExpressGate` safely parses HTTP/1.1 absolute-form request-targets (`GET http://host/api/...`), `normalizeGatePathname` rejects `%2f`/`%5c`/`.`/`..` fail-closed, and prefix matching enforces strict path-segment boundaries.
- **Cryptographic Domain Separation & Canonical Encoding**: Usage receipts (`AIRIGHTX_USAGE_RECEIPT_V1\0`) and quotes (`AIRIGHTX_QUOTE_V1\0`) require `payload.kid === envelope.kid`, mandatory calendar-validated RFC 3339 `issuedAt`/`expiresAt`, and canonical base64url (zero padding-bit malleability).
- **Recursive Canonicalization + `__proto__` Defense**: Rejects `"__proto__"`, `"constructor"`, `"prototype"`, non-finite numbers, and >16 KiB serialized payloads (string or object) before hashing or signature verification.
- **Strict Key Selection & Revocation**: Requires explicit `kid` and `alg === "EdDSA"`, verifies `revokedKids` post-lookup, rejects sample-only keys (`airightxPurpose: "sample-only"`) on live gates unless `allowSampleKey: true`, and refreshes cached JWKS once on `UNKNOWN_SIGNING_KEY` key rotation.
- **Default Live JWKS Fetch**: When `options.jwks` is omitted, `evaluateGateRequestAsync` fetches and caches `options.jwksUrl || "https://airightx.com/.well-known/jwks.json"` over HTTPS with `redirect: "manual"`, a 5s `AbortController` timeout, and a 64 KiB cap (never silently falls back to static sample keys).
- **Path Canonicalization & `challengePolicy`**: Normalizes `..`, repeated slashes, percent-encoding, and case-insensitive Express paths before prefix checks. Supports `challengePolicy: "ai-only"` (voluntary crawler/agent matching) or `challengePolicy: "all"` (recommended for machine/API routes so spoofed browser `User-Agent` headers cannot bypass `enforce` mode). Any supplied `X-IAE-License-Receipt` on a protected route is always verified fail-closed regardless of `User-Agent`.

## Operating Modes
- **`mode: "monitor"`** *(default)* — Zero blocking. Logs zero-PII JSON telemetry and attaches passive `Link: rel="airightx-license"` + `X-Airightx-Mode: monitor` headers (does not emit `WWW-Authenticate` on `200 OK` responses).
- **`mode: "enforce"`** — Serves `HTTP 402` (`Link` + `WWW-Authenticate: Airightx`) when a valid receipt is absent, and unlocks `HTTP 200` only after Ed25519 + TTL + policy/asset/audience verification passes.
  - *Operator note*: `mode: "enforce"` with `challengePolicy: "ai-only"` also gates AI search crawlers (`OAI-SearchBot`, `PerplexityBot`, `Claude-User`), which can affect AI search visibility. Always review with a human operator before enabling `enforce`.

## Live Public Sandbox (`$0/mo`, Phase A Non-Binding)
- Live 402 unlockable feed: `https://airightx.com/api/demo/402-feed`
- Public Ed25519 JWKS: `https://airightx.com/.well-known/jwks.json`
- Interactive signature demo: `https://airightx.com/verify`
- Remote MCP server: `https://airightx.com/mcp`
- Authority boundary: `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

## Verify Locally
```bash
npm install @airightx/gate-402
node ./node_modules/@airightx/gate-402/test-gate-402.mjs
```
(Or inside this repository: `node ./packages/gate-402/test-gate-402.mjs`.)

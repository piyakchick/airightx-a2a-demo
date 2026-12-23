# `@airightx/agent-fetch`

Zero-dependency **1-line buyer-side HTTP 402 client** for AI agents interacting with [AI Right Exchange (`https://airightx.com`)](https://airightx.com).

## Features
- **1-Line Drop-In `fetch` Wrapper**: Automatically detects `HTTP 402` challenges, mints a domain-separated Ed25519 quote, commits an atomic receipt with `Idempotency-Key`, and retries with `X-IAE-License-Receipt`.
- **Buyer Wallet-Draining Defense (`spendGuard`)**: Enforces local `BigInt` per-transaction and rolling 24-hour spend caps plus host/currency allowlists **before** any receipt is committed.
- **Automatic Receipt Quota Caching**: Reuses the cached receipt header across subsequent calls until `remainingCalls === 0` or expiry.
- **Zero-Touch BYO-Ed25519 Agent Identity (`registerAgentIdentity`)**: Generates a local Ed25519 keypair, signs Proof-of-Possession, and starts building an observed Phase A sandbox reliability scorecard.

## Quickstart
```js
import { createAirightxFetch, registerAgentIdentity, getAgentScorecard } from "@airightx/agent-fetch";

// 1. Optional: zero-touch BYO-Ed25519 self-registration (no email, no CAPTCHA)
await registerAgentIdentity({ agentId: "my-research-agent-01", framework: "langgraph" });

// 2. Wrap standard fetch in 1 line with local BigInt spend caps
const agentFetch = createAirightxFetch({
  agentId: "my-research-agent-01",
  spendGuard: {
    maxSingleTxMinor: 1_000n,
    maxDaily24hMinor: 10_000n,
    allowedHosts: ["airightx.com"]
  }
});

// 3. Call any HTTP 402 protected dataset — negotiates automatically and caches quota!
const res = await agentFetch("https://airightx.com/api/demo/402-feed");
console.log(res.status, await res.json());

// 4. Inspect observed sandbox scorecard
console.log(await getAgentScorecard({ agentId: "my-research-agent-01" }));
```

## Phase A Authority Boundary
All sandbox operations on `https://airightx.com` operate under `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

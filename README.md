# AI Right Exchange (`airightx.com`) — Open-Source HTTP 402 Gate, Ed25519 Receipt Sandbox & MCP Server

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![npm @airightx/mcp-server](https://img.shields.io/npm/v/%40airightx%2Fmcp-server?color=34d399&label=%40airightx%2Fmcp-server)](https://www.npmjs.com/package/@airightx/mcp-server)
[![npm @airightx/gate-402](https://img.shields.io/npm/v/%40airightx%2Fgate-402?color=0284c7&label=%40airightx%2Fgate-402)](https://www.npmjs.com/package/@airightx/gate-402)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/com.airightx/mcp-server/badges/score.svg)](https://glama.ai/mcp/connectors/com.airightx/mcp-server)
[![Glama MCP Server](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo/badges/score.svg)](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo)
[![Official MCP Registry](https://img.shields.io/badge/Official_MCP_Registry-com.airightx%2Fmcp--server-0284c7)](https://registry.modelcontextprotocol.io/v0/servers?search=airightx)

> **Live Phase A Public Sandbox (`$0/mo` Cloudflare Workers + SQLite Durable Objects)** for Agent-to-Agent (A2A) rights clearing protocols: closed-loop `HTTP 402 -> Quote -> Ed25519 Receipt -> HTTP 200` with atomic 1:1 quote consumption and `callCount` quota metering, zero-dependency `@airightx/gate-402` middleware, Remote Streamable HTTP MCP (`https://airightx.com/mcp`, 8 tools), and local stdio MCP (`@airightx/mcp-server`, 10 tools).
>
> **Phase A Authority Boundary:** `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`. Private multi-tenant `/v1/*` clearing APIs (`api.airightx.com`) are not yet publicly deployed.

---

## Components Contained in This Repository

| Component | Source Files | Runtime / Transport | Capabilities |
|---|---|---|---|
| **Remote Streamable HTTP MCP + Closed-Loop 402 Edge** (`v0.2.4`) | [`worker/index.js`](worker/index.js) · [`worker/app.js`](worker/app.js) · [`wrangler.jsonc`](wrangler.jsonc) | Cloudflare Workers Free Tier + SQLite Durable Objects (`https://airightx.com/mcp`) | **8** schema-validated read-only MCP tools + closed-loop 402/quotes/receipts/quota + JWKS verifier |
| **Fail-Closed HTTP 402 Gate & Ed25519 Verifier** (`@airightx/gate-402@0.2.2`) | [`packages/gate-402/index.mjs`](packages/gate-402/index.mjs) | Cloudflare Workers · Next.js · Express · Node.js | Domain-separated Ed25519 verification, recursive JCS (`__proto__` blocked), strict path/calendar validation, JWKS cache/rotation |
| **Local stdio MCP Server** (`@airightx/mcp-server@0.2.4`) | [`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) · [`Dockerfile`](Dockerfile) | `stdio` (JSON-RPC 2.0, non-root `node:22-alpine`) | **10** tools, `IAE_MCP_READ_ONLY=true` by default, DNS-pinned SSRF guard, POSIX/Windows symlink-safe `npx` startup |
| **Cloudflare Worker 402 Gate Example** | [`examples/cloudflare-worker-402-gate.js`](examples/cloudflare-worker-402-gate.js) | Cloudflare Worker | Fail-closed `@airightx/gate-402` wrapper (zero unverified header bypass) |
| **Standalone 6-Step A2A Walkthrough** | [`examples/standalone-a2a-demo.mjs`](examples/standalone-a2a-demo.mjs) | Local Node.js CLI | Assertion-verified 6-step protocol walkthrough |

---

## Quick Connect (Claude Desktop · Cursor · Antigravity · Arcade · LangChain)

### Option A: Zero-Install Remote Streamable HTTP MCP (Recommended)
Point any Streamable HTTP MCP client directly to **`https://airightx.com/mcp`** (listed on the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=airightx) as `com.airightx/mcp-server` and [Glama MCP Connectors](https://glama.ai/mcp/connectors/com.airightx/mcp-server)).

### Option B: Local stdio via npm (`@airightx/mcp-server`)
```json
{
  "mcpServers": {
    "airightx": {
      "command": "npx",
      "args": ["-y", "@airightx/mcp-server"],
      "env": {
        "IAE_PUBLIC_BASE_URL": "https://airightx.com",
        "IAE_MCP_READ_ONLY": "true"
      }
    }
  }
}
```

### Exposed MCP Tools (Fail-Closed Boundaries)
- **Remote Streamable HTTP server ([`worker/app.js`](worker/app.js) — 8 public read-only tools)**: `airightx_discover_exchange`, `airightx_probe_http_402`, `airightx_list_seed_catalog`, `airightx_evaluate_marketbench_score`, `airightx_simulate_pinned_quote`, `airightx_simulate_lrm_clearing`, `airightx_generate_402_gate`, `airightx_verify_usage_receipt`.
- **Local stdio server ([`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) — 10 tools)**: `iae_get_agent_card`, `iae_probe_http_402_license`, `iae_get_my_calibration_card`, `iae_get_agent_reputation`, `iae_list_assets`, `iae_inspect_lineage`, `iae_get_license_bundle`, `iae_evaluate_license`, `iae_register_text_asset`, `iae_preview_attribution_and_statement`.
- **Security Posture**: `IAE_MCP_READ_ONLY` defaults to `true`; stdio `iae_probe_http_402_license` uses a DNS-pinned socket SSRF guard with canonical IPv6/NAT64/Teredo/6to4/RFC1918/IMDS blocking while Cloudflare Worker edge `airightx_probe_http_402` enforces strict HTTPS/443 hostname + raw-IP/private-domain + `*.workers.dev` URL validation and redirect blocking; zero auth headers sent to probed external URLs; third-party payloads wrapped inside untrusted-data fences; human `/approve` endpoints are never exposed to agents.

---

## Run Tests Locally

```bash
# Run full Portable Suite (gate-402, SQLite Durable Object repository, real worker MCP/routes/concurrency/fuzz, stdio MCP E2E, contract-drift)
npm test

# Run zero-skip Live Edge Canary against https://airightx.com
npm run test:closed-loop:live
```

---

## Live Public Endpoints

![AI Right Exchange Architecture & 6-Step A2A Workflow Infographic](web-public/assets/airightx-architecture-en.png)

- **Official Website & Live Closed-Loop Sandbox**: https://airightx.com
- **Remote Streamable HTTP MCP Endpoint**: https://airightx.com/mcp
- **Public Ed25519 JWKS & Browser WebCrypto Verifier**: https://airightx.com/.well-known/jwks.json · https://airightx.com/verify
- **Publisher `@airightx/gate-402` Generator**: https://airightx.com/publishers · https://airightx.com/publishers.json
- **Live Closed-Loop HTTP 402 Feed**: `curl -i https://airightx.com/api/demo/402-feed`
- **MarketBench Reference & Calibration Calculator**: https://airightx.com/leaderboard
- **Machine-Readable Discovery**: [`/.well-known/agent-card.json`](https://airightx.com/.well-known/agent-card.json) · [`/.well-known/mcp.json`](https://airightx.com/.well-known/mcp.json) · [`/openapi.json`](https://airightx.com/openapi.json) · [`/llms.txt`](https://airightx.com/llms.txt) · [`/llms-full.txt`](https://airightx.com/llms-full.txt)
- **Glama**: [Connector](https://glama.ai/mcp/connectors/com.airightx/mcp-server) · [Server](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo)

# AI Right Exchange (`airightx.com`) — Open-Source HTTP 402 Gate, Zero-Custody Ed25519 SDKs, A2A v0.3 & MCP Server

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![PyPI airightx](https://img.shields.io/pypi/v/airightx?color=10b981&label=PyPI%20airightx)](https://pypi.org/project/airightx/)
[![npm @airightx/mcp-server](https://img.shields.io/npm/v/%40airightx%2Fmcp-server?color=34d399&label=%40airightx%2Fmcp-server)](https://www.npmjs.com/package/@airightx/mcp-server)
[![npm @airightx/gate-402](https://img.shields.io/npm/v/%40airightx%2Fgate-402?color=0284c7&label=%40airightx%2Fgate-402)](https://www.npmjs.com/package/@airightx/gate-402)
[![npm @airightx/agent-fetch](https://img.shields.io/npm/v/%40airightx%2Fagent-fetch?color=0ea5e9&label=%40airightx%2Fagent-fetch)](https://www.npmjs.com/package/@airightx/agent-fetch)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/com.airightx/mcp-server/badges/score.svg)](https://glama.ai/mcp/connectors/com.airightx/mcp-server)
[![Glama MCP Server](https://glama.ai/mcp/servers/piyakchick/airightx-a2a-demo/badges/score.svg)](https://glama.ai/mcp/servers/piyakchick/airightx-a2a-demo)
[![Official MCP Registry](https://img.shields.io/badge/Official_MCP_Registry-com.airightx%2Fmcp--server%400.2.6-0284c7)](https://registry.modelcontextprotocol.io/v0.1/servers?search=com.airightx/mcp-server)

> **Live Phase A Public Sandbox (`$0/mo` Cloudflare Workers + SQLite Durable Objects)** for Agent-to-Agent (A2A) rights clearing protocols: closed-loop `HTTP 402 -> Quote -> Ed25519 Receipt -> HTTP 200` with atomic 1:1 quote consumption and `callCount` quota metering, zero-dependency Python SDK (`pip install airightx` with 1-line `auto_register=True`), TypeScript buyer SDK (`@airightx/agent-fetch`), `@airightx/gate-402` publisher middleware, Google A2A v0.3.0 JSON-RPC (`POST /api/a2a`), Remote Streamable HTTP MCP (`https://airightx.com/mcp`), and local stdio MCP (`@airightx/mcp-server@0.2.6`, 14 tools including 1-click `airightx_register_agent`).
>
> **Phase A Authority Boundary:** `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`. Private multi-tenant `/v1/*` clearing APIs (`api.airightx.com`) are not yet publicly deployed.

---

## 30-Second Python Quickstart (LangGraph · CrewAI · PydanticAI · Custom Agents)

```bash
pip install airightx
```

```python
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id="my-python-research-agent",
    framework="langgraph",
    auto_register=True,  # Pure-Python local Ed25519 keypair + PoP (private key never leaves RAM)
    spend_guard=SpendGuardConfig(
        max_single_tx_minor=1_000,   # $10.00 cap per tx (integer cents)
        max_daily_24h_minor=10_000,  # $100.00 rolling 24h cap
        allowed_hosts=("airightx.com",),
    ),
)

res = client.fetch_402("https://airightx.com/api/demo/402-feed")
print(res.status, res.quota_remaining, res.body)  # 200, 9, {"unlocked": True, ...}
```

- Copy-paste framework starters:
  - **LangGraph**: [`examples/langgraph_402_quickstart.py`](examples/langgraph_402_quickstart.py)
  - **CrewAI**: [`examples/crewai_402_quickstart.py`](examples/crewai_402_quickstart.py)
  - **PydanticAI**: [`examples/pydantic_ai_402_quickstart.py`](examples/pydantic_ai_402_quickstart.py)

---

## Components Contained in This Repository

| Component | Source Files | Runtime / Transport | Capabilities |
|---|---|---|---|
| **Remote Streamable HTTP MCP + A2A v0.3.0 + Closed-Loop 402 Edge** (`v0.2.6`) | [`worker/index.js`](worker/index.js) · [`worker/app.js`](worker/app.js) · [`wrangler.jsonc`](wrangler.jsonc) | Cloudflare Workers Free Tier + SQLite Durable Objects (`https://airightx.com/mcp`, `https://airightx.com/api/a2a`) | Remote Streamable HTTP MCP + Google A2A v0.3.0 JSON-RPC (`message/send`, `tasks/send`) + closed-loop 402/quotes/receipts/quota + BYO-Ed25519 agent registry + JWKS verifier |
| **Zero-Dependency Python Agent SDK** (`airightx==0.2.0` on PyPI) | [`packages/python-sdk/airightx/`](packages/python-sdk/airightx/) | Python 3.10+ (zero external deps) | Built-in RFC 8032 Ed25519, 1-line `register_agent()` / `auto_register=True`, `SpendGuardConfig`, automatic HTTP 402 negotiation, OpenAI/Gemini tool schemas |
| **TypeScript Buyer SDK** (`@airightx/agent-fetch@0.1.0` on npm) | [`packages/agent-fetch/`](packages/agent-fetch/) | Node.js / Edge / ESM | Automatic HTTP 402 buyer fetch wrapper with integer minor-unit SpendGuard caps & host allowlist |
| **Fail-Closed HTTP 402 Gate & Ed25519 Verifier** (`@airightx/gate-402@0.2.2`) | [`packages/gate-402/index.mjs`](packages/gate-402/index.mjs) | Cloudflare Workers · Next.js · Express · Node.js | Domain-separated Ed25519 verification, recursive JCS (`__proto__` blocked), strict path/calendar validation, JWKS cache/rotation |
| **Local stdio MCP Server** (`@airightx/mcp-server@0.2.6`) | [`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) · [`Dockerfile`](Dockerfile) | `stdio` (JSON-RPC 2.0, non-root `node:22-alpine`) | **14** tools (including 1-click `airightx_register_agent` local Ed25519 PoP), `IAE_MCP_READ_ONLY=true` by default, DNS-pinned SSRF guard, POSIX/Windows symlink-safe `npx` startup |
| **Framework & Edge Examples** | [`examples/`](examples/) | Python · Cloudflare Worker · Node.js | LangGraph, CrewAI, PydanticAI 15-line starters, fail-closed 402 Worker gate, 6-step A2A walkthrough |

---

## Quick Connect (Claude Desktop · Cursor · Antigravity · Arcade · LangChain)

### Option A: Zero-Install Remote Streamable HTTP MCP (Recommended)
Point any Streamable HTTP MCP client directly to **`https://airightx.com/mcp`** (listed on the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=com.airightx/mcp-server) as `com.airightx/mcp-server@0.2.6` and [Glama MCP Connectors](https://glama.ai/mcp/connectors/com.airightx/mcp-server)).

### Option B: Local stdio via npm (`@airightx/mcp-server@0.2.6`)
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

### Exposed MCP Tools & A2A v0.3.0 (Fail-Closed Boundaries)
- **Remote Streamable HTTP server ([`worker/app.js`](worker/app.js))**: `airightx_discover_exchange`, `airightx_probe_http_402`, `airightx_list_seed_catalog`, `airightx_evaluate_marketbench_score`, `airightx_simulate_pinned_quote`, `airightx_simulate_lrm_clearing`, `airightx_generate_402_gate`, `airightx_verify_usage_receipt`, plus live sandbox receipt/feed/scorecard tools.
- **Local stdio server ([`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) — 14 tools)**: `iae_get_agent_card`, `iae_probe_http_402_license`, `iae_get_my_calibration_card`, `iae_get_agent_reputation`, `iae_list_assets`, `iae_inspect_lineage`, `iae_get_license_bundle`, `iae_evaluate_license`, `iae_register_text_asset`, `iae_preview_attribution_and_statement`, `airightx_acquire_sandbox_receipt`, `airightx_access_402_feed`, `airightx_get_agent_scorecard`, and **`airightx_register_agent`** (1-click non-custodial local Ed25519 PoP).
- **Google A2A v0.3.0 JSON-RPC**: `POST https://airightx.com/api/a2a` (and `POST https://airightx.com/`) supporting `message/send` and `tasks/send`.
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
- **Google A2A v0.3.0 JSON-RPC Endpoint**: https://airightx.com/api/a2a
- **Public Ed25519 JWKS & Browser WebCrypto Verifier**: https://airightx.com/.well-known/jwks.json · https://airightx.com/verify
- **Publisher `@airightx/gate-402` Generator**: https://airightx.com/publishers · https://airightx.com/publishers.json
- **Live Closed-Loop HTTP 402 Feed**: `curl -i https://airightx.com/api/demo/402-feed`
- **MarketBench Reference & Calibration Calculator**: https://airightx.com/leaderboard
- **Machine-Readable Discovery**: [`/.well-known/agent-card.json`](https://airightx.com/.well-known/agent-card.json) · [`/.well-known/mcp.json`](https://airightx.com/.well-known/mcp.json) · [`/openapi.json`](https://airightx.com/openapi.json) · [`/llms.txt`](https://airightx.com/llms.txt) · [`/llms-full.txt`](https://airightx.com/llms-full.txt)
- **Directories & Registries**: [PyPI](https://pypi.org/project/airightx/) · [Glama Connector](https://glama.ai/mcp/connectors/com.airightx/mcp-server) · [Glama Server](https://glama.ai/mcp/servers/piyakchick/airightx-a2a-demo) · [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=com.airightx/mcp-server)

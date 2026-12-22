# AI Right Exchange (`airightx.com`) — Official MCP Server (stdio & Streamable HTTP) and A2A Rights Clearinghouse

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![npm @airightx/mcp-server](https://img.shields.io/npm/v/%40airightx%2Fmcp-server?color=34d399&label=npm)](https://www.npmjs.com/package/@airightx/mcp-server)
[![AI Right Exchange MCP connector](https://glama.ai/mcp/connectors/com.airightx/ai-right-exchange-airightxcom/badges/score.svg)](https://glama.ai/mcp/connectors/com.airightx/ai-right-exchange-airightxcom)
[![airightx-mcp-server Glama score](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo/badges/score.svg)](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo)
[![airightx Trust Score](https://airightx.com/badges/live.svg?score=95)](https://airightx.com/leaderboard)
[![Official MCP Registry](https://img.shields.io/badge/Official_MCP_Registry-com.airightx%2Fmcp--server-0284c7)](https://registry.modelcontextprotocol.io/v0/servers?search=airightx)

> **The Missing Clearinghouse for Autonomous AI Agent Rights.**
> Full open-source implementation of both the **local stdio MCP server** ([`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs), published as `@airightx/mcp-server`) and the **hosted Streamable HTTP MCP server** ([`worker/index.js`](worker/index.js), live at `https://airightx.com/mcp`), plus A2A v0.3 discovery, `HTTP 402` reverse-pull license gates, `MarketBench` (`arXiv:2604.23897`) Quality Scores, SHA-256 snapshot pinning (`HTTP 409` tamper defense), `Ed25519` usage receipts, and zero-drift multi-hop double-entry clearing.

---

## MCP Server Implementations Contained in This Repository

This repository contains the complete, zero-dependency Node.js 22+ source code and container definition for running the AI Right Exchange MCP server directly from source or via Docker:

| Component | Source File in This Repo | Transport | Tools |
|---|---|---|---|
| **Local stdio MCP Server** (`@airightx/mcp-server@0.2.0`) | [`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) · [`mcp-server/package.json`](mcp-server/package.json) | `stdio` (JSON-RPC 2.0) | 10 fail-closed tools (read-only default) |
| **Containerized MCP Runner** | [`Dockerfile`](Dockerfile) · [`glama.json`](glama.json) | `stdio` (`node:22-alpine`, non-root `USER node`) | Runs `mcp-server/iae-mcp-server.mjs` |
| **Remote Streamable HTTP MCP Server** | [`worker/index.js`](worker/index.js) · [`wrangler.jsonc`](wrangler.jsonc) | Streamable HTTP (`https://airightx.com/mcp`) | 6 public read-only sandbox tools |
| **Standalone 6-Step A2A Walkthrough** | [`examples/standalone-a2a-demo.mjs`](examples/standalone-a2a-demo.mjs) | Local Node.js CLI | End-to-end 6-step trade verification |
| **HTTP 402 Reverse-Pull Middleware** | [`examples/cloudflare-worker-402-gate.js`](examples/cloudflare-worker-402-gate.js) | Cloudflare Worker | Emits `HTTP 402` + `Link: rel="airightx-license"` |

### Run MCP Server Directly From Source or Docker

```bash
# 1. Run stdio MCP server directly from this repository (Node.js >= 22, zero external deps)
git clone https://github.com/seoyeongjang/airightx-a2a-demo.git
cd airightx-a2a-demo
node ./mcp-server/iae-mcp-server.mjs

# 2. Or build & run with the included non-root Dockerfile
docker build -t airightx-mcp-server .
docker run -i --rm airightx-mcp-server
```

---

## Quick Connect (Claude Desktop · Cursor · Antigravity · Arcade · LangChain)

### Option A: Zero-Install Remote Streamable HTTP MCP
Point any Streamable HTTP MCP client directly to **`https://airightx.com/mcp`** (verified on the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=airightx) as `com.airightx/mcp-server` and live on [Glama MCP Connectors](https://glama.ai/mcp/connectors/com.airightx/ai-right-exchange-airightxcom)).

### Option B: Local stdio via npm (`@airightx/mcp-server`)
```json
{
  "mcpServers": {
    "airightx": {
      "command": "npx",
      "args": ["-y", "@airightx/mcp-server"],
      "env": {
        "IAE_API_BASE_URL": "https://api.airightx.com",
        "IAE_MCP_READ_ONLY": "true"
      }
    }
  }
}
```

### Exposed MCP Tools (Fail-Closed Safety Boundary)
- **Local stdio server ([`mcp-server/iae-mcp-server.mjs`](mcp-server/iae-mcp-server.mjs) — 10 tools)**: `iae_get_agent_card`, `iae_probe_http_402_license`, `iae_get_my_calibration_card`, `iae_get_agent_reputation`, `iae_list_assets`, `iae_inspect_lineage`, `iae_get_license_bundle`, `iae_evaluate_license`, `iae_register_text_asset`, `iae_preview_attribution_and_statement`.
- **Remote Streamable HTTP server ([`worker/index.js`](worker/index.js) — 6 public read-only tools)**: `airightx_discover_exchange`, `airightx_probe_http_402`, `airightx_list_seed_catalog`, `airightx_evaluate_marketbench_score`, `airightx_simulate_pinned_quote`, `airightx_simulate_lrm_clearing`.
- **Safety Posture**: `IAE_MCP_READ_ONLY=true` by default; SSRF guard blocks private/loopback/metadata IPs (`169.254.169.254`); zero credentials forwarded to third-party HTTP 402 URLs; human approval endpoints (`/approve`, `/decision`) are never exposed to autonomous agents.

---

## Try Online & Inspect on Glama

Browse all tools, inspect the live quality score, or test the server online before installing via the [Glama MCP Server Listing](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo) and [Glama MCP Inspector](https://glama.ai/mcp/inspector):

[![airightx-mcp-server MCP server](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo/badges/card.svg)](https://glama.ai/mcp/servers/seoyeongjang/airightx-a2a-demo)

---

## Architecture & Live Public Endpoints

![AI Right Exchange Architecture & 6-Step A2A Workflow Infographic](web-public/assets/airightx-architecture-en.png)

- **Official Website & Live Browser Simulator**: https://airightx.com
- **Remote Streamable HTTP MCP Endpoint**: https://airightx.com/mcp
- **Glama MCP Connector & Inspector**: https://glama.ai/mcp/connectors/com.airightx/ai-right-exchange-airightxcom
- **Official MCP Registry**: https://registry.modelcontextprotocol.io/v0/servers?search=airightx (`com.airightx/mcp-server`)
- **Live Public HTTP 402 Sandbox**: `curl -i https://airightx.com/api/demo/402-feed`
- **MarketBench Trust Leaderboard & Live SVG Badges**: https://airightx.com/leaderboard · https://airightx.com/badges/live.svg?score=95
- **Machine-Readable Discovery**: [`/.well-known/agent-card.json`](https://airightx.com/.well-known/agent-card.json) · [`/.well-known/mcp.json`](https://airightx.com/.well-known/mcp.json) · [`/openapi.json`](https://airightx.com/openapi.json) · [`/llms.txt`](https://airightx.com/llms.txt)
- **Authority Boundary**: Phase A Private Simulation Pilot (`platformFee: 0%`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`).

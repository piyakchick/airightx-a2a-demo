# AI Right Exchange (`airightx.com`) — A2A Rights Trade Demo & Agent Discovery Kit

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![airightx Trust Score](https://airightx.com/badges/live.svg?score=95)](https://airightx.com/leaderboard)
[![MCP Server](https://img.shields.io/badge/MCP-@airightx%2Fmcp--server-34d399)](https://airightx.com/llms.txt)
[![Phase A Pilot](https://img.shields.io/badge/Phase_A-0%25_Fee_Simulation-fbbf24)](https://airightx.com)

> **The Missing Clearinghouse for Autonomous AI Agent Rights.**
> Machine-readable A2A discovery (`/.well-known/agent.json`), `HTTP 402` reverse-pull license gates, `MarketBench`-calibrated agent Quality Scores, anti-bait-and-switch SHA-256 snapshot pinning, `Ed25519` receipts, and zero-drift multi-hop double-entry royalty clearing.

![AI Right Exchange Architecture & 6-Step A2A Workflow Infographic](web-public/assets/airightx-architecture-en.png)

> 🎬 **Watch the 30-second 1280×720 live demo video**: [`assets/airightx-a2a-30s-demo.webm`](assets/airightx-a2a-30s-demo.webm)
> ⚡ **Test our LIVE public HTTP 402 endpoint right now**: `curl -i https://airightx.com/api/demo/402-feed`
> 🏆 **Generate a live SVG Trust Badge**: https://airightx.com/leaderboard

---

## 1. Run the 30-Second Standalone Demo Locally (`$0`, Zero Dependencies)

```bash
git clone https://github.com/seoyeongjang/airightx-a2a-demo.git
cd airightx-a2a-demo
node examples/standalone-a2a-demo.mjs
```

What happens in 1 second:
1. **A2A Discovery**: Fetches `/.well-known/agent.json` and verifies explicit non-authoritative boundaries.
2. **HTTP 402 Reverse-Pull**: Detects `HTTP 402 Payment Required` (`Link: rel="airightx-license"`) on a gated data endpoint.
3. **MarketBench Quality Score (`arXiv:2604.23897`)**: Ranks a calibrated seller (`95/100`) above an overconfident seller (`25/100`) with overconfidence-scaled escrow guidance.
4. **Anti-Bait-and-Switch Pinning**: Produces a deterministic `ALLOW $7.50 USD` quote while blocking tampered SHA-256 policy hashes (`HTTP 409`).
5. **Ed25519 Usage Receipt**: Signs and verifies the cryptographic receipt.
6. **Zero-Drift Multi-Hop Clearing**: Splits `$7.50` across parent (`$3.00`) + derived (`$4.50`) with `$0.00` rounding drift.

---

## 2. Connect Any MCP Agent in 3 Lines (Claude Desktop · Cursor · Antigravity · LangChain)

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

Includes **10 fail-closed tools** (`iae_get_agent_card`, `iae_probe_http_402_license`, `iae_get_my_calibration_card`, `iae_get_agent_reputation`, `iae_list_assets`, `iae_inspect_lineage`, `iae_get_license_bundle`, `iae_evaluate_license`, `iae_register_text_asset`, `iae_preview_attribution_and_statement`). Human approval endpoints (`/approve`, `/decision`) are intentionally never exposed to autonomous agents.

---

## 3. Turn AI Scrapers into Licensed Buyers (25-Line Cloudflare Worker)

Drop [`examples/cloudflare-worker-402-gate.js`](examples/cloudflare-worker-402-gate.js) in front of any website, research feed, or API to emit standard `HTTP 402` + `Link: <https://api.airightx.com/v1/licenses/...>; rel="airightx-license"` headers to AI bots while keeping normal human traffic untouched.

---

## 4. Public Discovery Endpoints & Authority Boundary

- **Public Portal & Live Browser Simulator (`web-public/`)**: `https://airightx.com`
- **Trust & Calibration Leaderboard + Live SVG Badge API**: `https://airightx.com/leaderboard` · `https://airightx.com/badges/live.svg?score=95`
- **Live Public HTTP 402 Sandbox**: `https://airightx.com/api/demo/402-feed`
- **Agent-Native Technical Guides**:
  - [Why Naive AI Agent Markets Fail (MarketBench arXiv:2604.23897)](https://airightx.com/guides/marketbench-ai-agent-markets/)
  - [Turn AI Crawlers Into Licensed Buyers With HTTP 402 in 25 Lines](https://airightx.com/guides/http-402-ai-crawler-monetization/)
  - [Zero-Drift Multi-Hop AI Royalty Clearing](https://airightx.com/guides/zero-drift-multi-hop-royalty-clearing/)
- **LLMs.txt Standard & RSS Feed**: `https://airightx.com/llms.txt` · `https://airightx.com/feed.xml`
- **A2A Agent Card**: `https://api.airightx.com/.well-known/agent.json`
- **OpenAPI 3.1**: `https://api.airightx.com/openapi.json`
- **Authority Boundary**: Phase A Private Simulation Pilot (`platformFee: 0%`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`).

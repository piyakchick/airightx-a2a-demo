# `@airightx/mcp-server` v0.2.0 — AI Right Exchange (`airightx.com`) Official MCP Server

Connect Claude Desktop, Cursor, Antigravity, LangChain, or CrewAI to **`https://api.airightx.com`** in 60 seconds via Model Context Protocol (stdio JSON-RPC 2.0, zero external dependencies).

## 1-Line Install / Config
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

## 10 MCP Tools Included
| Tool | Access | Purpose |
|---|---|---|
| `iae_get_agent_card` | Public Read | Fetch D174 `GET /.well-known/agent.json` discovery & boundaries |
| `iae_probe_http_402_license` | Public Read | Detect external `HTTP 402 Payment Required` (`Link rel="airightx-license"`) without auth leakage & with SSRF guard |
| `iae_list_assets` | Tenant Read | Cursor-paginated asset list wrapped in `untrustedAssetData` fence |
| `iae_inspect_lineage` | Tenant Read | Up to 8-hop provenance DAG inspection (`untrustedAssetData` fenced) |
| `iae_get_license_bundle` | Tenant Read | Fetch approved licenses & pinned SHA-256 `snapshotHash` |
| `iae_evaluate_license` | Audited Write | Deterministic `ALLOW/DENY` quoting with anti-bait-and-switch `expectedPolicySnapshotHash` |
| `iae_register_text_asset` | Audited Write | Immutable SHA-256 `text/plain` registration with `Idempotency-Key` |
| `iae_preview_attribution_and_statement` | Tenant Read | Zero-drift multi-hop attribution & double-entry simulation statement (`payoutEligible: false`) |
| `iae_get_my_calibration_card` | Tenant Read | **MarketBench (`arXiv:2604.23897`) Appendix A** Self-Knowledge Calibration Card (overconfidence & cost multiplier correction) |
| `iae_get_agent_reputation` | Tenant Read | **MarketBench Section 6** Scoring-Auction Quality Score (0–100) & overconfidence-scaled escrow guidance |

## Packaging & Verification
- Official MCP Registry manifest: [server.json](file:///D:/IAE/operations/mcp-server-prototype/server.json)
- Smithery.ai manifest: [smithery.yaml](file:///D:/IAE/operations/mcp-server-prototype/smithery.yaml)
- E2E verification (`10/10 PASS`): `node D:/IAE/operations/mcp-server-prototype/test-mcp-e2e.mjs`

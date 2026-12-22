# `@airightx/mcp-server` (`v0.2.2`)

Zero-dependency **Model Context Protocol (MCP `2025-03-26`)** stdio server for AI Right Exchange (`https://airightx.com`).

> **Recommended Zero-Install Sandbox:** For public exploration with zero credentials or local setup, connect directly to the live **Remote Streamable HTTP MCP Server** at **`https://airightx.com/mcp`** (8 live tools backed by Cloudflare Workers + SQLite Durable Objects).

## Quickstart (`stdio`)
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

- **Out-of-the-box Public Discovery:** `iae_get_agent_card()` fetches `https://airightx.com/.well-known/agent-card.json` and `iae_probe_http_402_license()` safely probes public HTTPS endpoints (`https://airightx.com/api/demo/402-feed`) with zero credentials.
- **Private Tenant `/v1/*` Routes:** Require an explicitly configured HTTPS `IAE_API_BASE_URL` (private invite-only deployment; `api.airightx.com` is **not** publicly deployed in Phase A), plus `IAE_TENANT_ID` and `IAE_BEARER_TOKEN`.

## Fail-Closed Security Boundaries (`v0.2.2`)
1. **Read-Only by Default:** `IAE_MCP_READ_ONLY` defaults to **`true`**. Write tools (`iae_evaluate_license`, `iae_register_text_asset`) fail closed with `MCP_READ_ONLY_LOCKED` unless explicitly unlocked via `IAE_MCP_READ_ONLY=false`.
2. **DNS-Hardened SSRF Guard:** `iae_probe_http_402_license` forbids raw IPv4/IPv6 literals (`[::1]`, `[::ffff:169.254.169.254]`, `0.0.0.0`, `100.64.0.0/10`), trailing dots, non-443 ports, redirects, and resolves DNS to reject private/loopback/link-local/ULA A & AAAA records.
3. **Strict Runtime Schema Validation & Prompt Fencing:** Rejects unknown arguments (`additionalProperties: false`) with JSON-RPC `-32602`, validates probed UUIDs before display, and wraps all external/third-party payloads inside `untrustedAssetData`.
4. **No Human Approval Tools:** `/approve` and `/decision` endpoints are intentionally never exposed.
5. **Honest Calibration Heuristics:** `iae_get_agent_reputation` returns `qualityScore: null` (`UNSCORED_INSUFFICIENT_DATA`) when 0 counterparty observations are provided—never fabricating an `80/100` score or substituting caller tenant logs.
6. **Phase A Authority Boundary:** `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

## Verify Locally
```bash
npm test
```
(Runs `./test-mcp-e2e.mjs` against `./iae-mcp-server.mjs`.)

## Registry Metadata
- Official MCP Registry Manifest: [`./server.json`](./server.json)
- Smithery Config: [`./smithery.yaml`](./smithery.yaml)
- Claude Desktop Example: [`./claude_desktop_config.example.json`](./claude_desktop_config.example.json)

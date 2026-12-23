# `@airightx/mcp-server` (`v0.2.4`)

Zero-dependency **Model Context Protocol (MCP `2025-03-26`)** stdio server for AI Right Exchange (`https://airightx.com`).

> **Recommended Zero-Install Sandbox:** For public exploration with zero credentials or local setup, connect directly to the live **Remote Streamable HTTP MCP Server** at **`https://airightx.com/mcp`** (8 live tools backed by Cloudflare Workers + SQLite Durable Objects). For Claude Desktop's `claude_desktop_config.json`, use `@airightx/mcp-server` over stdio or `npx -y mcp-remote https://airightx.com/mcp`.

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

## Fail-Closed Security Boundaries (`v0.2.4`)
1. **Read-Only by Default & Mandatory Idempotency:** `IAE_MCP_READ_ONLY` defaults to **`true`**. Write tools (`iae_evaluate_license`, `iae_register_text_asset`) fail closed with `MCP_READ_ONLY_LOCKED` unless explicitly unlocked via `IAE_MCP_READ_ONLY=false`, and require a caller-supplied `idempotencyKey`.
2. **DNS-Pinned SSRF Guard:** `iae_probe_http_402_license` parses IPv6 into canonical 8×16-bit hextets (blocking `0000::/8`, `::1`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, Teredo `2001::/32`, 6to4 `2002::/16`, ULA `fc00::/7`, link-local `fe80::/10`, multicast `ff00::/8`), rejects raw IPv4/IPv6 literals, RFC 1918, CGNAT, IMDS, trailing dots, non-443 ports, and redirects, and pins the resolved public IP into the socket `lookup` callback to prevent TOCTOU DNS rebinding.
3. **Strict MCP `2025-03-26` Framing & Schema Validation:** Byte-bounded `stdin` line framing (256 KiB cap before buffering), strict request `id` validation (rejecting `id: null` and notifications with `id`), `additionalProperties: false` schema enforcement (`-32602`), recursive structured secret redaction, and `untrustedAssetData` prompt fencing.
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

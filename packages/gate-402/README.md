# `@airightx/gate-402`

Zero-dependency **Agent-Native HTTP 402 License Gate & Monitor-Only AI Bot Telemetry Middleware** for Cloudflare Workers, Next.js Edge, Express, and Node.js.

- **Two-Mode Toggle**:
  - `mode: "monitor"` *(default)* — Zero blocking, zero human/SEO impact. Emits zero-PII structured JSON telemetry (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, MCP clients) and attaches passive `Link: rel="airightx-license"` discovery headers.
  - `mode: "enforce"` — Passes human browsers & standard search engines untouched; serves `HTTP 402` + `X-IAE-MCP: https://airightx.com/mcp` to unlicensed AI agents so they can evaluate pinned SHA-256 licenses automatically.
- **Built for AI Agents**:
  - Coding agents can generate customized middleware directly via remote MCP tool **`airightx_generate_402_gate`** on `https://airightx.com/mcp`, or inspect `https://airightx.com/publishers.json`.
- **Authority Boundary (Phase A)**: `platformFeePercent: 0%`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

## Quick Verification
```bash
node ./test-gate-402.mjs
```

---
name: airightx-gate-402
description: Install and configure @airightx/gate-402 (Monitor-Only telemetry or HTTP 402 License Gate) on Cloudflare Workers, Next.js, Express, or Node.js so visiting AI agents automatically route to AI Right Exchange (https://airightx.com/mcp).
---

# Agent Skill: Install `@airightx/gate-402`

Use this skill when an AI coding agent or DevOps agent is asked to:
- Measure AI bot/crawler traffic (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, MCP clients) without blocking humans or SEO.
- Replace `HTTP 403` AI scraper blocks (\$0 revenue) with machine-readable `HTTP 402 Payment/License Required` + `Link: rel="airightx-license"` headers pointing to `https://airightx.com/mcp`.

## Machine-Readable Discovery
- Remote MCP Tool: call `airightx_generate_402_gate` on `https://airightx.com/mcp`
- Live Machine Spec: `GET https://airightx.com/publishers.json`
- Live HTTP 402 Reference: `GET https://airightx.com/api/demo/402-feed`

## Recommended Rollout (2-Step Fail-Safe)
1. **Start in `mode: "monitor"`**: Zero risk — never blocks human browsers, SEO crawlers, or AI agents; logs zero-PII JSON telemetry (`event: "airightx_gate_402"`) and attaches non-intrusive `Link: rel="airightx-license"` discovery header.
2. **Switch to `mode: "enforce"`**: Returns `HTTP 402` with machine-actionable `nextMachineSteps` and `X-IAE-MCP: https://airightx.com/mcp` ONLY to unlicensed AI agents on protected prefixes (`/.well-known/*`, `/robots.txt`, `/sitemap.xml`, `/llms.txt` are excluded by default).

## Phase A Authority Boundary
All Phase A tooling operates with `platformFeePercent: 0`, `legalAuthority: false`, `financialAuthority: false`, `payoutEligible: false`.

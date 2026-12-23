/**
 * Automated Contract-Drift & Option A Truthfulness Verification Suite
 *
 * Enforces exact parity across worker/app.js, mcp-server/iae-mcp-server.mjs, packages/gate-402,
 * README.md, manifests, HTML pages, and example middleware so stale/false claims can NEVER ship.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MCP_TOOLS, WORKER_VERSION } from "../worker/app.js";
import { MCP_SERVER_VERSION, TOOLS as STDIO_TOOLS } from "../mcp-server/iae-mcp-server.mjs";
import { GATE_402_VERSION } from "../packages/gate-402/index.mjs";
import exampleGateWorker from "../examples/cloudflare-worker-402-gate.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const readJson = (rel) => JSON.parse(read(rel));

// 1. Version parity across all packages & manifests
const mcpPkg = readJson("mcp-server/package.json");
const gatePkg = readJson("packages/gate-402/package.json");
const rootServerJson = readJson("server.json");
const mcpServerJson = readJson("mcp-server/server.json");
const agentCard = readJson("web-public/.well-known/agent-card.json");
const agentRoot = readJson("web-public/.well-known/agent.json");
const mcpDiscovery = readJson("web-public/.well-known/mcp.json");
const openApi = readJson("web-public/openapi.json");

assert.equal(WORKER_VERSION, "0.2.2");
assert.equal(MCP_SERVER_VERSION, "0.2.3");
assert.equal(mcpPkg.version, MCP_SERVER_VERSION);
assert.equal(gatePkg.version, GATE_402_VERSION);
assert.equal(rootServerJson.version, MCP_SERVER_VERSION);
assert.equal(mcpServerJson.version, MCP_SERVER_VERSION);
assert.equal(rootServerJson.packages[0].version, MCP_SERVER_VERSION);
assert.equal(mcpServerJson.packages[0].version, MCP_SERVER_VERSION);
assert.equal(agentCard.version, WORKER_VERSION);
assert.equal(agentRoot.version, WORKER_VERSION);
assert.equal(mcpDiscovery.version, WORKER_VERSION);
assert.equal(openApi.info.version, WORKER_VERSION);

// 2. Exact tool count & tool name parity (8 remote + 10 stdio)
assert.equal(MCP_TOOLS.length, 8);
assert.equal(STDIO_TOOLS.length, 10);
assert.deepEqual(
  mcpDiscovery.remoteTools.map((t) => t.name),
  MCP_TOOLS.map((t) => t.name),
  "/.well-known/mcp.json remoteTools MUST exactly match worker/app.js MCP_TOOLS!"
);

// 3. Authority boundary parity across agent-card.json & agent.json (NO "environment": "production"!)
assert.equal(agentCard.authorityBoundary.environment, "phase-a-public-sandbox");
assert.equal(agentRoot.authorityBoundary.environment, "phase-a-public-sandbox");
assert.equal(agentCard.authorityBoundary.platformFeePercent, 0);
assert.equal(agentRoot.authorityBoundary.platformFeePercent, 0);
assert.equal(agentCard.url, "https://airightx.com");
assert.equal(agentRoot.url, "https://airightx.com");

// 4. OpenAPI license & live endpoint coverage parity
assert.equal(openApi.info.license.name, "Apache-2.0");
for (const requiredRoute of [
  "/mcp",
  "/.well-known/jwks.json",
  "/api/verify",
  "/api/verify/sample",
  "/api/demo/402-feed",
  "/api/demo/quotes",
  "/api/demo/receipts",
  "/api/demo/approve",
  "/publishers.json",
  "/api/publishers/estimate",
  "/api/metrics/public",
  "/llms.txt",
  "/llms-full.txt"
]) {
  assert.ok(openApi.paths[requiredRoute], `openapi.json missing live route: ${requiredRoute}`);
}
assert.ok(openApi.paths["/api/demo/402-feed"].get.responses["200"], "openapi.json /api/demo/402-feed must document 200 unlocked response");

// 5. Banned stale/false patterns across public files
const filesToScan = [
  "README.md",
  "Dockerfile",
  "mcp-server/README.md",
  "mcp-server/claude_desktop_config.example.json",
  "web-public/index.html",
  "web-public/publishers/index.html",
  "web-public/verify/index.html",
  "web-public/leaderboard/index.html",
  "web-public/llms.txt",
  "web-public/llms-full.txt",
  "web-public/openapi.json",
  "web-public/.well-known/agent.json",
  "web-public/.well-known/agent-card.json",
  "web-public/.well-known/mcp.json",
  "web-public/guides/http-402-ai-crawler-monetization/index.html",
  "web-public/guides/marketbench-ai-agent-markets/index.html",
  "web-public/guides/zero-drift-multi-hop-royalty-clearing/index.html"
];

const bannedPatterns = [
  { re: /AWS\s+(?:US\s+East|us-east-1)/iu, label: "Undeployed AWS us-east-1 claim" },
  { re: /app\.airightx\.com/iu, label: "Undeployed app.airightx.com claim" },
  { re: /D:\/IAE\//iu, label: "Leaked local Windows path D:/IAE/" },
  { re: /x-iae-usage-receipt/iu, label: "Obsolete unverified header name" },
  { re: /airightx-Anchor-Calibrated-v1/u, label: "Fabricated #1 leaderboard row" },
  { re: /ai-right-exchange-airightxcom/u, label: "Stale Glama slug" },
  { re: /"environment"\s*:\s*"production"/u, label: "False production environment claim" },
  { re: /MIT \(Public Demo/u, label: "License contradiction (MIT vs Apache-2.0)" }
];

for (const rel of filesToScan) {
  const content = read(rel);
  for (const { re, label } of bannedPatterns) {
    assert.equal(re.test(content), false, `Found banned pattern (${label}) in ${rel}`);
  }
}

// 6. /publishers/index.html MUST NOT emit sync evaluateGateRequest(
assert.equal(read("web-public/publishers/index.html").includes("evaluateGateRequest("), false);
assert.ok(read("web-public/publishers/index.html").includes("evaluateGateRequestAsync"));

// 7. examples/cloudflare-worker-402-gate.js MUST reject fake 1-char receipt headers with 402!
const exBlocked = await exampleGateWorker.fetch(
  new Request("https://api.publisher.example/api/secret", {
    headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": "1" }
  }),
  { AIRIGHTX_GATE_MODE: "enforce", AIRIGHTX_EXPECTED_AUDIENCE: "api.publisher.example" }
);
assert.equal(exBlocked.status, 402, "examples/cloudflare-worker-402-gate.js MUST fail closed 402 on fake receipt header!");

console.log(JSON.stringify({
  suite: "CONTRACT_DRIFT_AND_OPTION_A_PARITY",
  filesScanned: filesToScan.length,
  bannedPatternsChecked: bannedPatterns.length,
  workerVersion: WORKER_VERSION,
  mcpServerVersion: MCP_SERVER_VERSION,
  gate402Version: GATE_402_VERSION,
  remoteToolCount: MCP_TOOLS.length,
  stdioToolCount: STDIO_TOOLS.length,
  exampleWorkerFailClosed402: true
}, null, 2));

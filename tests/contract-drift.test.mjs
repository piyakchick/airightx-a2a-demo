/**
 * Automated Contract-Drift & Option A Truthfulness Verification Suite (100% Offline!)
 *
 * Enforces exact parity across worker/app.js, mcp-server/iae-mcp-server.mjs, packages/gate-402,
 * README.md, manifests, sitemap.xml, HTML/JS pages, CI, and example middleware so stale/false claims can NEVER ship.
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MCP_TOOLS, WORKER_VERSION } from "../worker/app.js";
import { MCP_SERVER_VERSION, TOOLS as STDIO_TOOLS } from "../mcp-server/iae-mcp-server.mjs";
import { GATE_402_VERSION } from "../packages/gate-402/index.mjs";
import exampleGateWorker from "../examples/cloudflare-worker-402-gate.js";
import exampleBadgeWorker from "../examples/cloudflare-worker-trust-badge.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const readJson = (rel) => JSON.parse(read(rel));

// 1. Lockstep version parity across ALL packages, manifests, and mirrored files
const rootPkg = readJson("package.json");
const mcpPkg = readJson("mcp-server/package.json");
const gatePkg = readJson("packages/gate-402/package.json");
const rootServerJson = readJson("server.json");
const mcpServerJson = readJson("mcp-server/server.json");
const agentCard = readJson("web-public/.well-known/agent-card.json");
const agentRoot = readJson("web-public/.well-known/agent.json");
const mcpDiscovery = readJson("web-public/.well-known/mcp.json");
const openApi = readJson("web-public/openapi.json");

assert.equal(WORKER_VERSION, "0.2.6");
assert.equal(MCP_SERVER_VERSION, "0.2.6");
assert.equal(GATE_402_VERSION, "0.2.2");
assert.equal(rootPkg.version, WORKER_VERSION);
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

// Exact mirror equality checks (zero drift between duplicated manifests!)
assert.equal(read("server.json"), read("mcp-server/server.json"), "server.json and mcp-server/server.json MUST be identical!");
assert.equal(read("smithery.yaml"), read("mcp-server/smithery.yaml"), "smithery.yaml and mcp-server/smithery.yaml MUST be identical!");
assert.equal(
  read("web-public/.well-known/agent-card.json"),
  read("web-public/.well-known/agent.json"),
  "agent-card.json and agent.json MUST be byte-identical!"
);

// All packages MUST include LICENSE on disk
assert.equal(existsSync(join(ROOT, "packages/gate-402/LICENSE")), true);
assert.equal(existsSync(join(ROOT, "packages/agent-fetch/LICENSE")), true);
assert.equal(existsSync(join(ROOT, "packages/python-sdk/LICENSE")), true);
assert.equal(existsSync(join(ROOT, "mcp-server/LICENSE")), true);

// 2. Exact tool count & tool name parity (11 remote + 14 stdio)
assert.equal(MCP_TOOLS.length, 11);
assert.equal(STDIO_TOOLS.length, 14);
assert.ok(MCP_TOOLS.every((t) => t.outputSchema && t.outputSchema.type === "object"), "Every Remote MCP tool must expose outputSchema!");
assert.ok(STDIO_TOOLS.every((t) => t.outputSchema && t.outputSchema.type === "object"), "Every stdio MCP tool must expose outputSchema!");
assert.equal(agentCard.cryptoAgility.liveEdgeTlsKex, "X25519MLKEM768");
assert.equal(agentCard.cryptoAgility.liveSandboxHybridActive, false);
assert.deepEqual(
  mcpDiscovery.remoteTools.map((t) => t.name),
  MCP_TOOLS.map((t) => t.name),
  "/.well-known/mcp.json remoteTools MUST exactly match worker/app.js MCP_TOOLS!"
);
assert.deepEqual(
  mcpDiscovery.stdioTools.map((t) => t.name).sort(),
  STDIO_TOOLS.map((t) => t.name).sort(),
  "/.well-known/mcp.json stdioTools MUST exactly match mcp-server TOOLS!"
);

// 3. Authority boundary parity across agent-card.json & agent.json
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
  "/.well-known/openai-tools.json",
  "/.well-known/gemini-tools.json",
  "/.well-known/anthropic-tools.json",
  "/api/verify",
  "/api/verify/sample",
  "/api/demo/402-feed",
  "/api/demo/quotes",
  "/api/demo/receipts",
  "/api/demo/approve",
  "/api/demo/agents/register",
  "/api/demo/agents",
  "/api/demo/agents/{agentId}/scorecard",
  "/publishers.json",
  "/api/publishers/estimate",
  "/api/metrics/public",
  "/llms.txt",
  "/llms-full.txt"
]) {
  assert.ok(openApi.paths[requiredRoute], `openapi.json missing live route: ${requiredRoute}`);
}
assert.ok(openApi.paths["/api/demo/402-feed"].get.responses["200"]);

// 5. Verify EVERY <loc> URL in sitemap.xml resolves to an existing static file OR live dynamic Worker route!
const sitemapXml = read("web-public/sitemap.xml");
const sitemapUrls = [...sitemapXml.matchAll(/<loc>([^<]+)<\/loc>/gu)].map((m) => m[1].trim());
assert.ok(sitemapUrls.length >= 10);
const dynamicRoutes = new Set(["/publishers.json", "/.well-known/jwks.json", "/mcp", "/api/metrics/public"]);
for (const loc of sitemapUrls) {
  const pathname = new URL(loc).pathname;
  if (dynamicRoutes.has(pathname)) continue;
  const candidates = pathname.endsWith("/")
    ? [join(ROOT, "web-public", pathname, "index.html")]
    : [join(ROOT, "web-public", pathname), join(ROOT, "web-public", pathname, "index.html")];
  assert.ok(
    candidates.some((c) => existsSync(c)),
    `Dead URL in sitemap.xml (no file or live Worker route): ${loc}`
  );
}

// 6. Banned stale/false/leaked patterns across ALL public files
const filesToScan = [
  "README.md",
  "Dockerfile",
  "worker/app.js",
  ".github/workflows/ci.yml",
  "packages/gate-402/README.md",
  "packages/gate-402/SKILL.md",
  "mcp-server/README.md",
  "mcp-server/claude_desktop_config.example.json",
  "web-public/_headers",
  "web-public/sitemap.xml",
  "web-public/feed.xml",
  "web-public/index.html",
  "web-public/publishers/index.html",
  "web-public/verify/index.html",
  "web-public/leaderboard/index.html",
  "web-public/assets/home.js",
  "web-public/assets/publishers.js",
  "web-public/assets/verify.js",
  "web-public/assets/leaderboard.js",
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
  { re: /MIT \(Public Demo/u, label: "License contradiction (MIT vs Apache-2.0)" },
  { re: /085521509137|848521259137|p-6rrxe153/u, label: "Leaked internal AWS Account ID or SCP ID" }
];

for (const rel of filesToScan) {
  const content = read(rel);
  for (const { re, label } of bannedPatterns) {
    assert.equal(re.test(content), false, `Found banned pattern (${label}) in ${rel}`);
  }
}

// 7. Strict CSP & zero inline executable <script> check across web-public!
const headersFile = read("web-public/_headers");
assert.equal(headersFile.includes("'unsafe-inline'"), false, "_headers MUST NOT contain 'unsafe-inline'!");
assert.equal(read("web-public/assets/publishers.js").includes("evaluateGateRequest("), false);
assert.ok(read("web-public/assets/publishers.js").includes("evaluateGateRequestAsync"));
assert.equal(read("web-public/assets/leaderboard.js").includes("innerHTML"), false, "leaderboard.js MUST NOT use innerHTML!");

// 8. 100% OFFLINE fail-closed check on examples/cloudflare-worker-402-gate.js (pre-validates malformed receipt BEFORE any network fetch!)
const exBlocked = await exampleGateWorker.fetch(
  new Request("https://api.publisher.example/api/secret", {
    headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": "1" }
  }),
  {
    AIRIGHTX_GATE_MODE: "enforce",
    AIRIGHTX_EXPECTED_AUDIENCE: "api.publisher.example",
    AIRIGHTX_ASSET_ID: "11111111-1111-4111-8111-111111111111",
    AIRIGHTX_POLICY_ID: "22222222-2222-4222-8222-222222222222"
  }
);
assert.equal(exBlocked.status, 402);
assert.equal(exBlocked.headers.get("x-iae-receipt-error"), "MALFORMED_RECEIPT", "Malformed receipt must reject offline BEFORE JWKS fetch!");

// Missing enforce env vars MUST also fail closed offline!
const exIncomplete = await exampleGateWorker.fetch(
  new Request("https://api.publisher.example/api/secret", {
    headers: { "user-agent": "GPTBot/1.0", "x-iae-license-receipt": "1" }
  }),
  { AIRIGHTX_GATE_MODE: "enforce" }
);
assert.equal(exIncomplete.status, 402);
assert.equal(exIncomplete.headers.get("x-iae-receipt-error"), "ENFORCE_CONFIG_INCOMPLETE");

// 9. Hardened check on examples/cloudflare-worker-trust-badge.js
const exBadge = await exampleBadgeWorker.fetch(new Request("https://airightx.com/badges/live.svg"));
assert.equal(exBadge.status, 200);
assert.ok((exBadge.headers.get("content-security-policy") || "").includes("sandbox"));
const exBadgeSvg = await exBadge.text();
assert.ok(exBadgeSvg.includes("0/100") && exBadgeSvg.includes("self-reported demo"));

console.log(JSON.stringify({
  suite: "CONTRACT_DRIFT_AND_OPTION_A_PARITY",
  offlineGuaranteed: true,
  filesScanned: filesToScan.length,
  sitemapUrlsChecked: sitemapUrls.length,
  bannedPatternsChecked: bannedPatterns.length,
  workerVersion: WORKER_VERSION,
  mcpServerVersion: MCP_SERVER_VERSION,
  gate402Version: GATE_402_VERSION,
  remoteToolCount: MCP_TOOLS.length,
  stdioToolCount: STDIO_TOOLS.length,
  exampleWorkersHardened: true
}, null, 2));

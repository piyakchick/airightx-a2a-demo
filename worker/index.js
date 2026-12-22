/**
 * Cloudflare Worker for https://airightx.com (Free Tier — $0/mo)
 *
 * Routes:
 *   1. GET /badges/live.svg?score=95&label=airightx+trust  -> Live dynamic MarketBench SVG Trust Badge
 *   2. GET /api/demo/402-feed                              -> Live public HTTP 402 Payment/License Required sandbox endpoint
 *   3. Everything else                                     -> Static assets in ./web-public (index.html, /leaderboard, /.well-known/agent.json, /llms.txt, etc.)
 */

function escapeXml(value) {
  return String(value)
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

export function renderTrustBadgeSvg(rawScore, rawLabel = "airightx trust") {
  const numeric = Number(rawScore);
  const score = Number.isFinite(numeric) ? Math.max(0, Math.min(100, Math.round(numeric))) : 95;
  const cleanLabel = String(rawLabel || "airightx trust").trim().slice(0, 24) || "airightx trust";
  const label = escapeXml(cleanLabel);
  const tier = score >= 85 ? "TIER A" : score >= 70 ? "TIER B" : "TIER C";
  const color = score >= 85 ? "#059669" : score >= 70 ? "#d97706" : "#dc2626";
  const rightText = `${score}/100 · ${tier}`;
  const leftW = Math.max(90, cleanLabel.length * 7 + 16);
  const rightW = Math.max(114, rightText.length * 7 + 18);
  const totalW = leftW + rightW;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${label}: ${rightText}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/><stop offset="1" stop-opacity=".12"/></linearGradient>
  <clipPath id="r"><rect width="${totalW}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftW}" height="22" fill="#0f172a"/>
    <rect x="${leftW}" width="${rightW}" height="22" fill="${color}"/>
    <rect width="${totalW}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="${Math.round(leftW / 2)}" y="15">${label}</text>
    <text x="${Math.round(leftW + rightW / 2)}" y="15">${rightText}</text>
  </g>
</svg>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. Dynamic MarketBench Trust Badge SVG API
    if (request.method === "GET" && url.pathname === "/badges/live.svg") {
      const svg = renderTrustBadgeSvg(
        url.searchParams.get("score") ?? "95",
        url.searchParams.get("label") ?? "airightx trust"
      );
      return new Response(svg, {
        status: 200,
        headers: {
          "content-type": "image/svg+xml; charset=utf-8",
          "cache-control": "public, max-age=300",
          "access-control-allow-origin": "*",
          "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'",
          "x-content-type-options": "nosniff"
        }
      });
    }

    // 2. Live Public HTTP 402 Payment/License Required Sandbox Endpoint (for MCP & agent testing)
    if (request.method === "GET" && url.pathname === "/api/demo/402-feed") {
      const assetId = "11111111-1111-4111-8111-111111111111";
      const policyId = "22222222-2222-4222-8222-222222222222";
      return new Response(
        JSON.stringify(
          {
            error: "LICENSE_REQUIRED",
            message:
              "Live sandbox HTTP 402 gate: automated AI access requires deterministic license evaluation on airightx.com (Phase A simulation, 0% fee, payoutEligible: false).",
            exchange: "https://api.airightx.com",
            agentCard: "https://airightx.com/.well-known/agent.json",
            mcpInstall: "npx -y @airightx/mcp-server",
            assetId,
            policyId,
            sampleAssetCode: "SEMI-HBM4-SUPPLY",
            provisionalQuoteUsd: "7.50",
            authorityBoundary: {
              environment: "phase-a-public-sandbox",
              legalAuthority: false,
              financialAuthority: false,
              payoutEligible: false
            }
          },
          null,
          2
        ),
        {
          status: 402,
          headers: {
            "content-type": "application/json; charset=utf-8",
            link: `<https://api.airightx.com/v1/licenses/${policyId}>; rel="airightx-license"`,
            "x-iae-exchange": "https://api.airightx.com",
            "x-iae-asset-id": assetId,
            "x-iae-policy-id": policyId,
            "access-control-allow-origin": "*",
            "access-control-expose-headers": "Link, X-IAE-Exchange, X-IAE-Asset-Id, X-IAE-Policy-Id",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff"
          }
        }
      );
    }

    // 3. Static asset pass-through (preserves web-public/* and _headers)
    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not Found", { status: 404 });
  }
};

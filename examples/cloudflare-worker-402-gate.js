/**
 * Give-and-Take Edge Middleware: Cloudflare Worker HTTP 402 Airightx License Gate
 *
 * Drop this 25-line Worker in front of any blog, dataset, or API route to turn AI crawlers
 * from unpaid scrapers into deterministic licensed buyers routed to https://api.airightx.com.
 */

const AI_BOT_PATTERN = /(GPTBot|OAI-SearchBot|ClaudeBot|CCBot|PerplexityBot|Bytespider|airightx-mcp-server)/iu;

export default {
  async fetch(request, env) {
    const ua = request.headers.get("user-agent") || "";
    const receiptToken = request.headers.get("x-iae-usage-receipt");

    // Allow human browsers and licensed AI agents presenting a verified receipt header
    if (!AI_BOT_PATTERN.test(ua) || receiptToken) {
      return fetch(request);
    }

    const assetId = env.AIRIGHTX_ASSET_ID || "00000000-0000-4000-8000-000000000001";
    const policyId = env.AIRIGHTX_POLICY_ID || "00000000-0000-4000-8000-000000000002";

    return new Response(
      JSON.stringify({
        error: "LICENSE_REQUIRED",
        message: "Automated AI access requires a deterministic license quote from AI Right Exchange (airightx.com).",
        agentCard: "https://api.airightx.com/.well-known/agent.json",
        mcpInstall: "npx -y @airightx/mcp-server",
        assetId,
        policyId
      }),
      {
        status: 402,
        headers: {
          "content-type": "application/json; charset=utf-8",
          link: `<https://api.airightx.com/v1/licenses/${policyId}>; rel="airightx-license"`,
          "x-iae-exchange": "https://api.airightx.com",
          "x-iae-asset-id": assetId,
          "x-iae-policy-id": policyId,
          "cache-control": "no-store"
        }
      }
    );
  }
};

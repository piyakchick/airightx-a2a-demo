/**
 * Fail-Closed Cloudflare Worker HTTP 402 License Gate Example
 *
 * Uses @airightx/gate-402 (v0.2.1) with real WebCrypto Ed25519 verification against
 * https://airightx.com/.well-known/jwks.json, TTL checks, expectedAudience binding,
 * path canonicalization, and zero unverified-header bypass.
 */
import { createCloudflareWorkerGate } from "../packages/gate-402/index.mjs";

export default {
  async fetch(request, env) {
    const gate = createCloudflareWorkerGate({
      // Start in "monitor" (telemetry only) and require human operator review before enabling "enforce"
      mode: env.AIRIGHTX_GATE_MODE === "enforce" ? "enforce" : "monitor",
      // Use "all" on API/MCP endpoints so spoofed browser User-Agents cannot bypass enforce mode
      challengePolicy: env.AIRIGHTX_CHALLENGE_POLICY === "all" ? "all" : "ai-only",
      protectPrefixes: ["/api/", "/reports/"],
      assetId: env.AIRIGHTX_ASSET_ID || "11111111-1111-4111-8111-111111111111",
      policyId: env.AIRIGHTX_POLICY_ID || "22222222-2222-4222-8222-222222222222",
      expectedAudience: env.AIRIGHTX_EXPECTED_AUDIENCE || "api.publisher.example",
      jwksUrl: env.AIRIGHTX_JWKS_URL || "https://airightx.com/.well-known/jwks.json"
    });
    return gate(request, (req) => fetch(req));
  }
};

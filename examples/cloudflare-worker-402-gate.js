/**
 * Fail-Closed Cloudflare Worker HTTP 402 License Gate Example
 *
 * Uses @airightx/gate-402 (v0.2.2) with real WebCrypto Ed25519 verification against
 * https://airightx.com/.well-known/jwks.json, TTL checks, expectedAudience binding,
 * path canonicalization, and zero unverified-header bypass.
 *
 * Fail-closed enforce invariant: when AIRIGHTX_GATE_MODE === "enforce", the operator MUST
 * supply real AIRIGHTX_EXPECTED_AUDIENCE, AIRIGHTX_ASSET_ID, and AIRIGHTX_POLICY_ID env vars;
 * leaving them unset fails closed with ENFORCE_CONFIG_INCOMPLETE.
 */
import { createCloudflareWorkerGate } from "../packages/gate-402/index.mjs";

export default {
  async fetch(request, env = {}) {
    const mode = env.AIRIGHTX_GATE_MODE === "enforce" ? "enforce" : "monitor";
    const gate = createCloudflareWorkerGate({
      // Start in "monitor" (telemetry only) and require human operator review before enabling "enforce"
      mode,
      // Use "all" on API/MCP endpoints so spoofed browser User-Agents cannot bypass enforce mode
      challengePolicy: env.AIRIGHTX_CHALLENGE_POLICY === "all" ? "all" : "ai-only",
      protectPrefixes: ["/api/", "/reports/"],
      assetId: env.AIRIGHTX_ASSET_ID || (mode === "monitor" ? "11111111-1111-4111-8111-111111111111" : undefined),
      policyId: env.AIRIGHTX_POLICY_ID || (mode === "monitor" ? "22222222-2222-4222-8222-222222222222" : undefined),
      expectedAudience: env.AIRIGHTX_EXPECTED_AUDIENCE || (mode === "monitor" ? "api.publisher.example" : undefined),
      jwksUrl: env.AIRIGHTX_JWKS_URL || "https://airightx.com/.well-known/jwks.json"
    });
    return gate(request, (req) => fetch(req));
  }
};

/**
 * Cloudflare Worker: Dynamic Self-Reported Demo SVG Badge Endpoint
 * Route: GET https://airightx.com/badges/live.svg?score=92&label=self-reported%20demo
 *
 * Delegates canonical WCAG AA SVG rendering to worker/app.js renderTrustBadgeSvg
 * and enforces strict security headers + sandboxed SVG CSP.
 */
import { renderTrustBadgeSvg } from "../worker/app.js";

export { renderTrustBadgeSvg };

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const svg = renderTrustBadgeSvg(
      url.searchParams.get("score") ?? "0",
      url.searchParams.get("label") ?? "self-reported demo"
    );
    return new Response(svg, {
      status: 200,
      headers: {
        "content-type": "image/svg+xml; charset=utf-8",
        "cache-control": "public, max-age=300",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
        "content-security-policy": "default-src 'none'; sandbox; frame-ancestors 'none'"
      }
    });
  }
};

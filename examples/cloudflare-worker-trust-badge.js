/**
 * Cloudflare Worker: Dynamic MarketBench SVG Trust Badge Endpoint
 * Route: GET https://airightx.com/badges/live.svg?score=95
 *
 * Security: strict numeric bounds, XML escaping, no script tags, CSP sandboxed SVG.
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
  const score = Math.max(0, Math.min(100, Math.round(Number(rawScore) || 0)));
  const label = escapeXml(String(rawLabel).slice(0, 24));
  const tier = score >= 85 ? "TIER A" : score >= 70 ? "TIER B" : "TIER C";
  const color = score >= 85 ? "#059669" : score >= 70 ? "#d97706" : "#dc2626";
  const rightText = `${score}/100 · ${tier}`;
  const leftW = Math.max(88, label.length * 7 + 16);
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
  async fetch(request) {
    const url = new URL(request.url);
    const svg = renderTrustBadgeSvg(url.searchParams.get("score") ?? "95", url.searchParams.get("label") ?? "airightx trust");
    return new Response(svg, {
      status: 200,
      headers: {
        "content-type": "image/svg+xml; charset=utf-8",
        "cache-control": "public, max-age=300",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'",
        "x-content-type-options": "nosniff"
      }
    });
  }
};

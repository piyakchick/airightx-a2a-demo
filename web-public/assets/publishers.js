(function () {
  "use strict";

  const RATES_USD_PER_1K = {
    specialist_research: 25,
    regulatory_compliance: 20,
    api_skill_tool: 15,
    technical_docs: 5
  };
  const PREFIX_RE = /^\/[A-Za-z0-9._~:/-]{0,63}$/;
  const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

  let currentMode = "monitor";
  let currentRuntime = "cloudflare";

  // Exact BigInt micro-dollar arithmetic matching @airightx/gate-402 estimateMissedAgentRevenue()
  function estimateUsdExact(monthlyBotRequests, contentTier, captureRatePct) {
    const reqs = BigInt(Math.max(0, Math.min(1_000_000_000, Math.trunc(Number(monthlyBotRequests) || 0))));
    const rate = BigInt(RATES_USD_PER_1K[contentTier] || 25);
    const cap = BigInt(Math.max(0, Math.min(100, Math.trunc(Number(captureRatePct) || 0))));
    // micro-dollars = reqs * (rate * 1_000_000) / 1000 = reqs * rate * 1000
    const grossMicro = reqs * rate * 1000n;
    const monthlyMicro = (grossMicro * cap + 50n) / 100n;
    const monthlyCents = (monthlyMicro + 5000n) / 10000n;
    const annualCents = monthlyCents * 12n;
    return {
      monthlyUsd: Number(monthlyCents) / 100,
      annualUsd: Number(annualCents) / 100
    };
  }

  function formatUsd(val) {
    return val.toLocaleString("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function validateInputs(prefix, audience) {
    const prefixInput = document.getElementById("protectPrefix");
    const audInput = document.getElementById("expectedAudience");
    const prefixErr = document.getElementById("prefixError");
    const audErr = document.getElementById("audienceError");

    const trimmedPrefix = String(prefix || "").trim();
    const prefixValid = PREFIX_RE.test(trimmedPrefix) && !trimmedPrefix.includes("..");
    if (prefixInput) prefixInput.setAttribute("aria-invalid", prefixValid ? "false" : "true");
    if (prefixErr) prefixErr.textContent = prefixValid ? "" : "Must start with '/' and exclude '..' — preview falls back to '/api/'.";

    const trimmedAud = String(audience || "").trim().toLowerCase();
    const audValid = HOST_RE.test(trimmedAud);
    if (audInput) audInput.setAttribute("aria-invalid", audValid ? "false" : "true");
    if (audErr) audErr.textContent = audValid ? "" : "Enter a valid hostname (e.g. api.publisher.example) — preview uses fallback.";

    return {
      safePrefix: prefixValid ? trimmedPrefix : "/api/",
      safeAud: audValid ? trimmedAud : "api.publisher.example"
    };
  }

  function buildSnippet(rt, mode, prefix, audience, challengePolicy) {
    const { safePrefix, safeAud } = validateInputs(prefix, audience);
    const safeChallenge = challengePolicy === "all" ? "all" : "ai-only";
    const litMode = JSON.stringify(mode === "enforce" ? "enforce" : "monitor");
    const litChallenge = JSON.stringify(safeChallenge);
    const litPrefix = JSON.stringify(safePrefix);
    const litAud = JSON.stringify(safeAud);
    const litAsset = JSON.stringify("REPLACE_WITH_YOUR_ASSET_UUID");
    const litPolicy = JSON.stringify("REPLACE_WITH_YOUR_POLICY_UUID");
    const litJwks = JSON.stringify("https://airightx.com/.well-known/jwks.json");

    if (rt === "express") {
      return `import express from "express";\nimport { createExpressGate } from "@airightx/gate-402";\n\nconst app = express();\napp.use(createExpressGate({\n  mode: ${litMode}, // "monitor" (telemetry only) <-> "enforce" (fail-closed WebCrypto Ed25519 HTTP 402)\n  challengePolicy: ${litChallenge},\n  protectPrefixes: [${litPrefix}],\n  assetId: ${litAsset},\n  policyId: ${litPolicy},\n  expectedAudience: ${litAud},\n  jwksUrl: ${litJwks}\n}));`;
    }
    if (rt === "nextjs") {
      return `import { NextResponse } from "next/server";\nimport { createNextMiddlewareGate } from "@airightx/gate-402";\n\nconst gate = createNextMiddlewareGate({\n  mode: ${litMode}, // "monitor" <-> "enforce" (fail-closed Ed25519 + TTL + audience)\n  challengePolicy: ${litChallenge},\n  protectPrefixes: [${litPrefix}],\n  assetId: ${litAsset},\n  policyId: ${litPolicy},\n  expectedAudience: ${litAud},\n  jwksUrl: ${litJwks}\n});\n\nexport function middleware(request) {\n  return gate(request, () => NextResponse.next());\n}`;
    }
    if (rt === "node") {
      return `import { createServer } from "node:http";\nimport { evaluateGateRequestAsync } from "@airightx/gate-402";\n\ncreateServer(async (req, res) => {\n  const pathname = new URL(req.url || "/", "http://localhost").pathname;\n  const decision = await evaluateGateRequestAsync(\n    { userAgent: req.headers["user-agent"], pathname, method: req.method, headers: req.headers },\n    {\n      mode: ${litMode},\n      challengePolicy: ${litChallenge},\n      protectPrefixes: [${litPrefix}],\n      assetId: ${litAsset},\n      policyId: ${litPolicy},\n      expectedAudience: ${litAud},\n      jwksUrl: ${litJwks}\n    }\n  );\n  if (decision.action === "enforce_402") {\n    res.writeHead(402, decision.spec.headers);\n    return res.end(JSON.stringify(decision.spec.body, null, 2));\n  }\n  const headers = { "content-type": "application/json", ...(decision.discoveryHeaders || {}) };\n  res.writeHead(200, headers);\n  res.end(JSON.stringify({ ok: true, mode: ${litMode}, receiptVerified: Boolean(decision.receiptVerification?.verified) }));\n}).listen(3000);`;
    }
    return `import { createCloudflareWorkerGate } from "@airightx/gate-402";\n\nconst gate = createCloudflareWorkerGate({\n  mode: ${litMode}, // "monitor" (telemetry only) <-> "enforce" (fail-closed Ed25519 HTTP 402)\n  challengePolicy: ${litChallenge},\n  protectPrefixes: [${litPrefix}],\n  assetId: ${litAsset},\n  policyId: ${litPolicy},\n  expectedAudience: ${litAud},\n  jwksUrl: ${litJwks}\n});\n\nexport default {\n  fetch(request) {\n    return gate(request, (req) => fetch(req));\n  }\n};`;
  }

  function updateEstimate() {
    const reqs = Number(document.getElementById("botReqRange")?.value || 100000);
    const tier = document.getElementById("contentTier")?.value || "specialist_research";
    const cap = Number(document.getElementById("capturePct")?.value || 35);
    const reqLabel = document.getElementById("botReqLabel");
    const capLabel = document.getElementById("captureLabel");
    const estMonthly = document.getElementById("estMonthly");
    const estAnnual = document.getElementById("estAnnual");
    const estApiLink = document.getElementById("estApiLink");

    if (reqLabel) reqLabel.textContent = reqs.toLocaleString("en-US");
    if (capLabel) capLabel.textContent = `${cap}%`;
    const { monthlyUsd, annualUsd } = estimateUsdExact(reqs, tier, cap);
    if (estMonthly) estMonthly.textContent = formatUsd(monthlyUsd);
    if (estAnnual) estAnnual.textContent = formatUsd(annualUsd);
    if (estApiLink) {
      estApiLink.href = `/api/publishers/estimate?monthlyBotRequests=${reqs}&contentTier=${encodeURIComponent(tier)}&captureRatePct=${cap}`;
    }
  }

  function updateSnippet() {
    const prefix = document.getElementById("protectPrefix")?.value || "/api/";
    const aud = document.getElementById("expectedAudience")?.value || "api.publisher.example";
    const challenge = document.getElementById("challengePolicy")?.value || "ai-only";
    const box = document.getElementById("snippetBox");
    if (box) box.textContent = buildSnippet(currentRuntime, currentMode, prefix, aud, challenge);
  }

  document.getElementById("botReqRange")?.addEventListener("input", updateEstimate);
  document.getElementById("contentTier")?.addEventListener("change", updateEstimate);
  document.getElementById("capturePct")?.addEventListener("input", updateEstimate);
  document.getElementById("protectPrefix")?.addEventListener("input", updateSnippet);
  document.getElementById("expectedAudience")?.addEventListener("input", updateSnippet);
  document.getElementById("challengePolicy")?.addEventListener("change", updateSnippet);

  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-pressed", "true");
      currentMode = btn.dataset.mode || "monitor";
      updateSnippet();
    });
  });

  const rtTabs = Array.from(document.querySelectorAll(".rt-tab"));
  const snippetPanel = document.getElementById("snippetPanel");

  function selectRuntimeTab(btn) {
    rtTabs.forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
      b.setAttribute("tabindex", "-1");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    btn.setAttribute("tabindex", "0");
    if (snippetPanel && btn.id) snippetPanel.setAttribute("aria-labelledby", btn.id);
    currentRuntime = btn.dataset.rt || "cloudflare";
    updateSnippet();
  }

  rtTabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => selectRuntimeTab(btn));
    btn.addEventListener("keydown", (e) => {
      let target = null;
      if (e.key === "ArrowRight") target = rtTabs[(idx + 1) % rtTabs.length];
      else if (e.key === "ArrowLeft") target = rtTabs[(idx - 1 + rtTabs.length) % rtTabs.length];
      else if (e.key === "Home") target = rtTabs[0];
      else if (e.key === "End") target = rtTabs[rtTabs.length - 1];
      if (target) {
        e.preventDefault();
        selectRuntimeTab(target);
        target.focus();
      }
    });
  });

  document.getElementById("copyCodeBtn")?.addEventListener("click", async () => {
    const status = document.getElementById("copyStatus");
    const box = document.getElementById("snippetBox");
    try {
      await navigator.clipboard.writeText(box ? box.textContent : "");
      if (status) status.textContent = "Copied middleware snippet to clipboard.";
    } catch {
      if (status) status.textContent = "Select and copy the snippet above.";
    }
  });

  document.getElementById("copyPromptBtn")?.addEventListener("click", async () => {
    const btn = document.getElementById("copyPromptBtn");
    const box = document.getElementById("agentPromptBox");
    try {
      await navigator.clipboard.writeText(box ? box.textContent : "");
      if (btn) btn.textContent = "Prompt Copied ✓";
    } catch {
      if (btn) btn.textContent = "Select & Copy Above";
    }
  });

  updateEstimate();
  updateSnippet();
})();

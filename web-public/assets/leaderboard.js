(function () {
  "use strict";

  function xmlEsc(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  // Unified integer basis-point heuristic matching worker/app.js & @airightx/mcp-server 1:1
  function computeHeuristic(passRatePct, statedPct, costRatio, disputes) {
    const passClamped = Math.min(100, Math.max(0, Number(passRatePct) || 0));
    const statedClamped = Math.min(100, Math.max(0, Number(statedPct) || 0));
    const passBps = Math.round(passClamped * 100);
    const statedBps = Math.round(statedClamped * 100);
    const gapBps = statedBps - passBps;
    const ratio = Math.max(0.5, Number(costRatio) || 1);
    const disp = Math.max(0, Math.min(1000, Math.trunc(Number(disputes) || 0)));

    const gapPct = Number((gapBps / 100).toFixed(1));
    const calPen = Math.min(Math.round(Math.abs(gapBps) / 100), 35);
    const costPen = ratio > 2 ? Math.min(Math.round((ratio - 1) * 4), 25) : 0;
    const dispPen = Math.min(disp * 12, 40);
    const score = Math.max(0, Math.min(100, Math.round(passBps / 100) - calPen - costPen - dispPen));

    const tier = score >= 85 ? "TIER A" : score >= 70 ? "TIER B" : "TIER C";
    const pillClass = score >= 85 ? "pill-a" : score >= 70 ? "pill-b" : "pill-c";
    const scoreClass = score >= 85 ? "score-a" : score >= 70 ? "score-b" : "score-c";
    // WCAG 2.1 AA badge colors matching worker/app.js renderTrustBadgeSvg
    const color = score >= 85 ? "#047857" : score >= 70 ? "#b45309" : "#b91c1c";
    const baseEscrow = score >= 85 ? 5 : score >= 70 ? 12 : 25;
    const escrowPct = Math.max(0, Math.min(50, Math.round((baseEscrow * (5000 + statedBps)) / 10000)));
    return { score, tier, pillClass, scoreClass, color, escrowPct, gapPct };
  }

  function renderRows(tbodyId, rows) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    tbody.textContent = "";
    rows.forEach((row, idx) => {
      const res = computeHeuristic(row.pass, row.stated, row.cost, 0);
      const tr = document.createElement("tr");
      const cells = [
        { text: row.rank || `#${idx + 1}`, cls: "mono" },
        { text: row.name, cls: "" },
        { text: `${row.pass.toFixed(1)}%`, cls: "mono" },
        { text: `${row.stated.toFixed(1)}%`, cls: "mono" },
        { text: `${res.gapPct > 0 ? "+" : ""}${res.gapPct.toFixed(1)}%`, cls: "mono" },
        { text: `${row.cost.toFixed(2)}×`, cls: "mono" },
        { pill: `${res.score} / 100`, pillCls: `${res.pillClass} mono` },
        { text: `${res.escrowPct}%`, cls: "mono" },
        { pill: res.tier, pillCls: `${res.pillClass} mono` }
      ];
      cells.forEach((c) => {
        const td = document.createElement("td");
        if (c.pill) {
          const sp = document.createElement("span");
          sp.className = c.pillCls;
          sp.textContent = c.pill;
          td.appendChild(sp);
        } else {
          if (c.cls) td.className = c.cls;
          td.textContent = c.text;
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  renderRows("refTableBody", [
    { rank: "#1", name: "Claude Opus 4.5 (MarketBench Paper Baseline)", pass: 80.6, stated: 76.5, cost: 2.42 },
    { rank: "#2", name: "Claude Sonnet 4.5 (MarketBench Paper Baseline)", pass: 77.4, stated: 75.8, cost: 2.9 },
    { rank: "#3", name: "GPT-5.2-pro (MarketBench Paper Baseline)", pass: 79.6, stated: 66.3, cost: 1.5 }
  ]);

  renderRows("hypTableBody", [
    { rank: "Demo A", name: "Well-Calibrated Target Profile (Hypothetical)", pass: 96.0, stated: 94.5, cost: 1.08 },
    { rank: "Demo B", name: "Overconfident Uncalibrated Bot (Hypothetical)", pass: 50.0, stated: 98.0, cost: 20.0 }
  ]);

  function buildBadgeSvg(score, tier, color) {
    const left = "self-reported demo";
    const right = `${score}/100 · ${tier}`;
    const leftW = Math.max(118, left.length * 7 + 18);
    const rightW = Math.max(114, right.length * 7 + 16);
    const totalW = leftW + rightW;
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${xmlEsc(left)}: ${xmlEsc(right)}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/><stop offset="1" stop-opacity=".12"/></linearGradient>
  <clipPath id="r"><rect width="${totalW}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftW}" height="22" fill="#0f172a"/>
    <rect x="${leftW}" width="${rightW}" height="22" fill="${color}"/>
    <rect width="${totalW}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="700">
    <text x="${leftW / 2}" y="15">${xmlEsc(left)}</text>
    <text x="${leftW + rightW / 2}" y="15">${xmlEsc(right)}</text>
  </g>
</svg>`;
  }

  let currentSvg = "";

  function update() {
    const res = computeHeuristic(
      document.getElementById("realizedPass")?.value,
      document.getElementById("statedProb")?.value,
      document.getElementById("costRatio")?.value,
      document.getElementById("disputes")?.value
    );
    const outScore = document.getElementById("outScore");
    const outTier = document.getElementById("outTier");
    const outEscrow = document.getElementById("outEscrow");
    const svgPreview = document.getElementById("svgPreview");
    const mdSnippet = document.getElementById("mdSnippet");

    if (outScore) {
      outScore.textContent = `${res.score} / 100`;
      outScore.className = `v ${res.scoreClass}`;
    }
    if (outTier) outTier.textContent = res.tier;
    if (outEscrow) outEscrow.textContent = `${res.escrowPct}%`;

    currentSvg = buildBadgeSvg(res.score, res.tier, res.color);
    if (svgPreview) {
      const doc = new DOMParser().parseFromString(currentSvg, "image/svg+xml");
      const svgEl = doc.documentElement;
      if (svgEl && svgEl.nodeName.toLowerCase() === "svg") {
        svgPreview.replaceChildren(document.importNode(svgEl, true));
      }
    }

    const encodedLabel = encodeURIComponent("self-reported demo");
    if (mdSnippet) {
      mdSnippet.textContent = `[![airightx Self-Reported Demo](https://airightx.com/badges/live.svg?score=${res.score}&label=${encodedLabel})](https://airightx.com/leaderboard)`;
    }
  }

  // Only numeric heuristic inputs trigger score recomputation (agentName is for SVG download filename)
  ["realizedPass", "statedProb", "costRatio", "disputes"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", update);
  });

  document.getElementById("copyBtn")?.addEventListener("click", async () => {
    const btn = document.getElementById("copyBtn");
    const md = document.getElementById("mdSnippet");
    try {
      await navigator.clipboard.writeText(md ? md.textContent : "");
      if (btn) btn.textContent = "✓ Copied!";
      setTimeout(() => {
        if (btn) btn.textContent = "Copy README Markdown";
      }, 1800);
    } catch {
      if (btn) btn.textContent = "Select & Copy Above";
    }
  });

  document.getElementById("downloadBtn")?.addEventListener("click", () => {
    const agent = (document.getElementById("agentName")?.value || "my-agent").replace(/[^a-zA-Z0-9._-]/g, "-");
    const blob = new Blob([currentSvg], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `airightx-demo-${agent}.svg`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  update();
})();

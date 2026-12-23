(function () {
  "use strict";

  // 1. Click-to-Play Hero Video (Strictly no autoplay)
  const overviewVideo = document.getElementById("overviewVideo");
  const playOverlay = document.getElementById("videoPlayOverlay");
  const heroPlayCta = document.getElementById("heroPlayCta");
  const playCaption = document.getElementById("playCaption");
  const prefersReducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function startHeroVideo() {
    if (!overviewVideo) return;
    if (playOverlay) playOverlay.hidden = true;
    overviewVideo.controls = true;
    overviewVideo.play().catch(() => {
      if (playOverlay) playOverlay.hidden = false;
    });
  }

  if (playOverlay) playOverlay.addEventListener("click", startHeroVideo);
  if (heroPlayCta) {
    heroPlayCta.addEventListener("click", () => {
      if (overviewVideo) {
        overviewVideo.scrollIntoView({ behavior: prefersReducedMotion ? "auto" : "smooth", block: "center" });
      }
      startHeroVideo();
    });
  }
  if (overviewVideo) {
    overviewVideo.addEventListener("ended", () => {
      overviewVideo.controls = false;
      if (playCaption) playCaption.textContent = "↺ Replay STEP 01–06 AI Agent Workflow (28s · 2×)";
      if (playOverlay) playOverlay.hidden = false;
    });
  }

  // 2. Copy MCP Config Button
  const copyMcpBtn = document.getElementById("copyMcpBtn");
  if (copyMcpBtn) {
    copyMcpBtn.addEventListener("click", async () => {
      const snippet = JSON.stringify(
        {
          mcpServers: {
            airightx: {
              command: "npx",
              args: ["-y", "@airightx/mcp-server"],
              env: { IAE_PUBLIC_BASE_URL: "https://airightx.com", IAE_MCP_READ_ONLY: "true" }
            }
          }
        },
        null,
        2
      );
      try {
        await navigator.clipboard.writeText(snippet);
        copyMcpBtn.textContent = "✓ Copied!";
        setTimeout(() => {
          copyMcpBtn.textContent = "Copy MCP JSON";
        }, 1800);
      } catch {
        copyMcpBtn.textContent = "Select & Copy Above";
      }
    });
  }

  // 3. Safe UUID generator with crypto.getRandomValues fallback
  function safeRandomId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  // 4. Interactive Live 6-Step Closed-Loop Sandbox (100% Real Server Calls, Zero innerHTML Sinks)
  const out = document.getElementById("simOutput");
  const runSimBtn = document.getElementById("runSimBtn");
  const runBaitBtn = document.getElementById("runBaitBtn");
  let isRunning = false;

  function appendLine(text, cls = "") {
    if (!out) return;
    if (cls) {
      const span = document.createElement("span");
      span.className = cls;
      span.textContent = text;
      out.appendChild(span);
    } else {
      out.appendChild(document.createTextNode(text));
    }
    out.appendChild(document.createTextNode("\n"));
  }

  async function runSimulation(tamperPrice) {
    if (isRunning || !out) return;
    isRunning = true;
    if (runSimBtn) runSimBtn.disabled = true;
    if (runBaitBtn) runBaitBtn.disabled = true;
    out.textContent = "";
    appendLine("Starting live 6-step closed-loop run against https://airightx.com (zero mocked steps)...", "hi");

    try {
      // Step 1: Live A2A v0.3 Agent Card
      const cardRes = await fetch("/.well-known/agent-card.json");
      if (!cardRes.ok) throw new Error(`Agent Card discovery failed: HTTP ${cardRes.status}`);
      const card = await cardRes.json();
      appendLine(
        `[1/6] LIVE Discovery  : GET /.well-known/agent-card.json -> HTTP ${cardRes.status} (v${card.version}, payoutEligible=${card.authorityBoundary?.payoutEligible})`,
        "ok"
      );

      // Step 2: Live HTTP 402 Challenge
      const fRes = await fetch("/api/demo/402-feed");
      const fBody = await fRes.json();
      if (fRes.status !== 402) throw new Error(`Expected HTTP 402 challenge, received HTTP ${fRes.status}`);
      const linkHdr = fRes.headers.get("link") || "";
      appendLine(`[2/6] LIVE HTTP 402   : GET /api/demo/402-feed -> HTTP ${fRes.status} | asset=${fBody.assetCode} | policyId=${fBody.policyId}`, "warn");
      if (linkHdr) appendLine(`                        Link: ${linkHdr}`);

      // Step 3: Live Domain-Separated Ed25519 Signed Quote
      const tenantId = `web-sandbox-${safeRandomId().slice(0, 8)}`;
      const qRes = await fetch("/api/demo/quotes", {
        method: "POST",
        headers: { "content-type": "application/json", "x-tenant-id": tenantId },
        body: JSON.stringify({ assetCode: "SEMI-HBM4-SUPPLY", callCount: 10, territory: "US" })
      });
      const qBody = await qRes.json();
      if (!qRes.ok) throw new Error(`Quote failed: HTTP ${qRes.status} ${qBody.error || ""}`);
      appendLine(
        `[3/6] LIVE Ed25519 Quote: POST /api/demo/quotes -> HTTP ${qRes.status} | quoteId=${qBody.quote.quoteId} | total=${qBody.quote.totalMinorUnits} minor | hash=${qBody.quote.policySnapshotHash.slice(0, 20)}...`,
        "ok"
      );

      // Step 4: Live Atomic Settlement & SHA-256 Pinning Check (or Real Server HTTP 409!)
      const idemKey = `web-idem-${safeRandomId()}`;
      const submittedHash = tamperPrice ? "0".repeat(64) : qBody.quote.policySnapshotHash;
      const rRes = await fetch("/api/demo/receipts", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": idemKey,
          "x-tenant-id": tenantId
        },
        body: JSON.stringify({
          kid: qBody.kid,
          quote: qBody.quote,
          quoteSignature: qBody.quoteSignature,
          expectedPolicySnapshotHash: submittedHash
        })
      });
      const rBody = await rRes.json();

      if (rRes.status === 409) {
        appendLine(`[4/6] LIVE HTTP 409 CONFLICT: ${rBody.error} — ${rBody.message}`, "err");
        appendLine(`      Submitted hash : ${submittedHash.slice(0, 24)}...`);
        appendLine(`      Live hash      : ${String(rBody.livePolicySnapshotHash || "").slice(0, 24)}...`);
        appendLine("✓ Server aborted settlement fail-closed BEFORE minting any receipt.", "ok");
        return;
      }
      if (!rRes.ok) throw new Error(`Receipt failed: HTTP ${rRes.status} ${rBody.error || ""}`);
      appendLine(
        `[4/6] LIVE Ed25519 Receipt: POST /api/demo/receipts -> HTTP ${rRes.status} | receiptId=${rBody.receipt.payload.receiptId} | ledger=${rBody.durableLedgerMode}`,
        "ok"
      );

      // Step 5: Unlock /api/demo/402-feed with Real Receipt & Quota Metering
      const uRes = await fetch("/api/demo/402-feed", {
        headers: { "x-iae-license-receipt": rBody.receiptHeader }
      });
      const uBody = await uRes.json();
      if (!uRes.ok) throw new Error(`Unlock failed: HTTP ${uRes.status} ${uBody.error || ""}`);
      appendLine(
        `[5/6] LIVE HTTP 200 Unlock: GET /api/demo/402-feed -> HTTP ${uRes.status} | quota=${uBody.quotaMetering.usedCalls}/${uBody.quotaMetering.maxCalls} calls | records=${uBody.dataset.records.length}`,
        "ok"
      );

      // Step 6: Independent /api/verify + Real BigInt LRM Clearing Summary
      const vRes = await fetch("/api/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receipt: rBody.receipt, expectedAudience: "airightx.com" })
      });
      const vBody = await vRes.json();
      if (!vRes.ok || vBody.verified !== true) {
        throw new Error(`Independent verification failed: HTTP ${vRes.status} reason=${vBody.reason || "UNKNOWN"}`);
      }
      const clr = rBody.clearingSummary;
      const splitsText = clr.allocations.map((a) => `${a.beneficiaryId}=${a.allocatedMinorUnits} (${a.weightPercent}%)`).join(" + ");
      appendLine(
        `[6/6] LIVE Verify & LRM : verified=${vBody.verified} (trustAnchor=${vBody.trustAnchor}) | DEBIT ${clr.debitMinorUnits} == CREDIT ${clr.creditMinorUnits} (drift ${clr.roundingDriftMinorUnits}) -> ${splitsText}`,
        "ok"
      );
      appendLine("\nALL 6/6 LIVE SERVER STEPS VERIFIED (Phase A platformFee=0%, legalAuthority=false, payoutEligible=false).", "hi");
    } catch (err) {
      appendLine(`Simulation error: ${String(err?.message || err)}`, "err");
    } finally {
      isRunning = false;
      if (runSimBtn) runSimBtn.disabled = false;
      if (runBaitBtn) runBaitBtn.disabled = false;
    }
  }

  if (runSimBtn) runSimBtn.addEventListener("click", () => runSimulation(false));
  if (runBaitBtn) runBaitBtn.addEventListener("click", () => runSimulation(true));

  const waitlistBtn = document.getElementById("waitlistBtn");
  if (waitlistBtn) {
    waitlistBtn.addEventListener("click", () => {
      const role = document.getElementById("pilotRole")?.value || "AI Agent / MCP Builder";
      const org = (document.getElementById("pilotOrg")?.value || "").trim() || "(not specified)";
      const subject = encodeURIComponent(`[airightx.com Phase A Pilot] Invite Request — ${role}`);
      const body = encodeURIComponent(
        `Hello AI Right Exchange team,\n\nI would like to request Phase A Private Pilot access.\n\n- Role: ${role}\n- Project / GitHub: ${org}\n\nThank you!`
      );
      window.location.href = `mailto:jangseo37@gmail.com?subject=${subject}&body=${body}`;
    });
  }
})();

(function () {
  "use strict";

  const MAX_RECEIPT_BYTES = 16384;
  const CLOCK_SKEW_MS = 30000;
  const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const RECEIPT_VERSION = "AIRIGHTX_USAGE_RECEIPT_V1";
  const REQUIRED_STRING_FIELDS = ["receiptId", "quoteId", "policyId", "assetId", "audience", "policySnapshotHash"];

  let genuineReceipt = null;
  let cachedJwks = null;
  let isVerifying = false;

  function canonicalize(value, depth = 0) {
    if (depth > 16) throw new Error("MAX_DEPTH_EXCEEDED");
    if (value === null) return "null";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "number") {
      if (!Number.isFinite(value)) throw new Error("NON_FINITE_NUMBER");
      return JSON.stringify(Object.is(value, -0) ? 0 : value);
    }
    if (typeof value === "string") return JSON.stringify(value);
    if (Array.isArray(value)) return "[" + value.map((v) => canonicalize(v, depth + 1)).join(",") + "]";
    if (typeof value === "object") {
      if (Object.prototype.hasOwnProperty.call(value, "__proto__")) throw new Error("FORBIDDEN_KEY: __proto__");
      const keys = Object.keys(value).sort();
      return (
        "{" +
        keys
          .map((k) => {
            if (FORBIDDEN_KEYS.has(k)) throw new Error("FORBIDDEN_KEY: " + k);
            return JSON.stringify(k) + ":" + canonicalize(value[k], depth + 1);
          })
          .join(",") +
        "}"
      );
    }
    throw new Error("UNSUPPORTED_TYPE");
  }

  function bytesToB64u(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function b64uToBytes(s) {
    if (typeof s !== "string" || s.length === 0 || s.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(s)) {
      throw new Error("INVALID_BASE64URL");
    }
    const clean = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
    const bin = atob(clean + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    // Reject non-canonical trailing pad bits (signature malleability guard)
    if (bytesToB64u(out) !== s) {
      throw new Error("NON_CANONICAL_BASE64URL");
    }
    return out;
  }

  function parseStrictRfc3339Utc(str) {
    if (typeof str !== "string") return NaN;
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/.exec(str);
    if (!m) return NaN;
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    const hour = Number(m[4]);
    const min = Number(m[5]);
    const sec = Number(m[6]);
    const ms = m[7] ? Number(m[7].padEnd(3, "0")) : 0;
    const ts = Date.UTC(year, month - 1, day, hour, min, sec, ms);
    const check = new Date(ts);
    if (
      check.getUTCFullYear() !== year ||
      check.getUTCMonth() !== month - 1 ||
      check.getUTCDate() !== day ||
      check.getUTCHours() !== hour ||
      check.getUTCMinutes() !== min ||
      check.getUTCSeconds() !== sec
    ) {
      return NaN;
    }
    return ts;
  }

  function parseReceiptInput(rawText) {
    const trimmed = String(rawText || "").trim();
    const enc = new TextEncoder();
    if (!trimmed) throw new Error("Empty receipt input.");
    if (enc.encode(trimmed).byteLength > MAX_RECEIPT_BYTES) {
      throw new Error("Receipt exceeds 16 KiB size limit.");
    }
    if (trimmed.startsWith("{")) {
      return JSON.parse(trimmed);
    }
    // Support pasting a compact base64url X-IAE-License-Receipt header directly
    const bytes = b64uToBytes(trimmed);
    if (bytes.byteLength > MAX_RECEIPT_BYTES) {
      throw new Error("Decoded receipt exceeds 16 KiB size limit.");
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  }

  async function fetchFreshJwks() {
    const res = await fetch("/.well-known/jwks.json", { cache: "no-store" });
    if (!res.ok) throw new Error(`JWKS fetch failed: HTTP ${res.status}`);
    cachedJwks = await res.json();
    return cachedJwks;
  }

  async function verifyInBrowser(receipt, jwks, allowRefresh = true) {
    const t0 = performance.now();
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || !receipt.payload || typeof receipt.payload !== "object" || Array.isArray(receipt.payload) || typeof receipt.signature !== "string") {
      return { verified: false, reason: "MALFORMED_RECEIPT", message: "Missing payload object or signature string." };
    }
    if (receipt.receiptVersion !== RECEIPT_VERSION) {
      return { verified: false, reason: "INVALID_RECEIPT_VERSION", message: `receiptVersion must be ${RECEIPT_VERSION}.` };
    }
    if (receipt.alg !== "EdDSA") {
      return { verified: false, reason: "INVALID_ALGORITHM", message: "alg must be EdDSA." };
    }
    if (typeof receipt.kid !== "string" || !receipt.kid.trim()) {
      return { verified: false, reason: "MISSING_SIGNING_KID", message: "Explicit kid is required." };
    }
    if (receipt.payload.kid !== receipt.kid) {
      return { verified: false, reason: "KID_MISMATCH", message: "payload.kid must match envelope kid." };
    }
    if (receipt.payload.artifactType !== "USAGE_RECEIPT") {
      return { verified: false, reason: "INVALID_ARTIFACT_TYPE", message: "artifactType must be USAGE_RECEIPT." };
    }
    for (const field of REQUIRED_STRING_FIELDS) {
      if (typeof receipt.payload[field] !== "string" || !receipt.payload[field].trim()) {
        return { verified: false, reason: "MISSING_REQUIRED_CLAIM", message: `payload.${field} is required.` };
      }
    }

    const nowMs = Date.now();
    const issuedAtMs = parseStrictRfc3339Utc(receipt.payload.issuedAt);
    if (!Number.isFinite(issuedAtMs)) {
      return { verified: false, reason: "INVALID_ISSUED_AT", message: "payload.issuedAt must be a valid RFC 3339 UTC timestamp." };
    }
    if (issuedAtMs > nowMs + CLOCK_SKEW_MS) {
      return { verified: false, reason: "RECEIPT_NOT_YET_VALID", message: "payload.issuedAt is in the future." };
    }
    const expiresAtMs = parseStrictRfc3339Utc(receipt.payload.expiresAt);
    if (!Number.isFinite(expiresAtMs)) {
      return { verified: false, reason: "INVALID_EXPIRES_AT", message: "payload.expiresAt must be a valid RFC 3339 UTC timestamp." };
    }
    if (expiresAtMs < nowMs - CLOCK_SKEW_MS) {
      return { verified: false, reason: "RECEIPT_EXPIRED", message: `Receipt expired at ${receipt.payload.expiresAt}.` };
    }

    let canonical;
    try {
      canonical = canonicalize(receipt.payload);
    } catch (e) {
      return { verified: false, reason: "INVALID_PAYLOAD", message: String(e?.message || e) };
    }

    const enc = new TextEncoder();
    const digestBuf = await crypto.subtle.digest("SHA-256", enc.encode(canonical));
    const computedPayloadSha256 = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, "0")).join("");
    if (receipt.payloadSha256 !== undefined && receipt.payloadSha256 !== computedPayloadSha256) {
      return {
        verified: false,
        reason: "PAYLOAD_SHA256_MISMATCH",
        message: "Payload SHA-256 digest does not match canonical payload.",
        computedPayloadSha256
      };
    }

    let jwk = (jwks?.keys || []).find((k) => k && k.kty === "OKP" && k.crv === "Ed25519" && k.kid === receipt.kid);
    if (!jwk && allowRefresh) {
      const refreshed = await fetchFreshJwks();
      return verifyInBrowser(receipt, refreshed, false);
    }
    if (!jwk) {
      return {
        verified: false,
        reason: "UNKNOWN_SIGNING_KEY",
        message: "No matching Ed25519 key in /.well-known/jwks.json.",
        computedPayloadSha256
      };
    }
    if (jwk.airightxStatus === "revoked") {
      return {
        verified: false,
        reason: "REVOKED_SIGNING_KEY",
        message: `Key '${jwk.kid}' is revoked in /.well-known/jwks.json.`,
        kid: jwk.kid,
        computedPayloadSha256
      };
    }

    let sigBytes;
    try {
      sigBytes = b64uToBytes(receipt.signature);
    } catch {
      return { verified: false, reason: "INVALID_SIGNATURE_ENCODING", message: "Signature must be canonical base64url." };
    }
    if (sigBytes.length !== 64) {
      return { verified: false, reason: "INVALID_SIGNATURE_LENGTH", message: "Ed25519 signature must be 64 bytes." };
    }

    const pubKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
    const domainBytes = enc.encode(`${RECEIPT_VERSION}\0${canonical}`);
    const valid = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigBytes, domainBytes);
    const elapsedMs = Number((performance.now() - t0).toFixed(2));
    if (!valid) {
      return {
        verified: false,
        reason: "INVALID_ED25519_SIGNATURE",
        message: "Browser WebCrypto Ed25519 signature check failed.",
        kid: jwk.kid,
        computedPayloadSha256,
        verifiedInBrowserMs: elapsedMs
      };
    }

    const isSampleOnly = jwk.airightxPurpose === "sample-only";
    return {
      verified: true,
      reason: "VALID_ED25519_SIGNATURE",
      verificationEngine: "browser-webcrypto-ed25519",
      verifiedInBrowserMs: elapsedMs,
      trustedByAirightx: !isSampleOnly,
      trustAnchor: isSampleOnly ? "airightx-sample-fixture-only" : "airightx-jwks",
      kid: jwk.kid,
      keyPurpose: jwk.airightxPurpose || "live-sandbox",
      audience: receipt.payload.audience,
      expiresAt: receipt.payload.expiresAt,
      policySnapshotHash: receipt.payload.policySnapshotHash,
      computedPayloadSha256
    };
  }

  function renderVerdict(data) {
    const box = document.getElementById("verdictBox");
    const title = document.getElementById("verdictTitle");
    const msg = document.getElementById("verdictMsg");
    const out = document.getElementById("verdictJson");
    if (!box || !title || !msg || !out) return;

    out.textContent = JSON.stringify(data, null, 2);
    if (data.verified) {
      const isSampleOnly = data.keyPurpose === "sample-only" || data.trustedByAirightx === false;
      box.className = isSampleOnly ? "verdict-box warn-sample" : "verdict-box ok";
      title.textContent = isSampleOnly
        ? "VALID SAMPLE-ONLY SIGNATURE (NOT LIVE RESOURCE CREDENTIAL)"
        : "VALID ED25519 SIGNATURE ✓";
      const msTxt = data.verifiedInBrowserMs !== undefined ? ` in ${data.verifiedInBrowserMs}ms (Browser WebCrypto)` : " (via /api/verify fallback)";
      const digestShort = typeof data.computedPayloadSha256 === "string" ? data.computedPayloadSha256.slice(0, 16) : "n/a";
      msg.textContent = isSampleOnly
        ? `Signed by isolated sample key ${data.kid}${msTxt} · audience=${data.audience} (trustedByAirightx: false; cannot unlock live feeds).`
        : `Signed by ${data.kid}${msTxt} · SHA-256 verified (${digestShort}…)`;
    } else {
      box.className = "verdict-box bad";
      title.textContent = `REJECTED: ${data.reason || "VERIFICATION_FAILED"} ✗`;
      msg.textContent = data.message || "Signature verification failed closed.";
    }
  }

  async function runVerify() {
    if (isVerifying) return;
    isVerifying = true;
    const verifyBtn = document.getElementById("verifyBtn");
    if (verifyBtn) verifyBtn.disabled = true;

    try {
      const inputEl = document.getElementById("receiptInput");
      let parsed;
      try {
        parsed = parseReceiptInput(inputEl ? inputEl.value : "");
      } catch (e) {
        renderVerdict({
          verified: false,
          reason: "INVALID_JSON",
          message: String(e?.message || e)
        });
        return;
      }

      let data;
      try {
        if (!cachedJwks) await fetchFreshJwks();
        data = await verifyInBrowser(parsed, cachedJwks, true);
      } catch (err) {
        // ONLY fall back to server /api/verify when browser lacks WebCrypto Ed25519 (NotSupportedError)
        if (err && err.name === "NotSupportedError") {
          const res = await fetch("/api/verify", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ receipt: parsed })
          });
          if (!res.ok) throw new Error(`/api/verify fallback failed: HTTP ${res.status}`);
          data = await res.json();
          data.verificationEngine = "server-fallback-api-verify";
        } else {
          data = {
            verified: false,
            reason: "VERIFICATION_RUNTIME_ERROR",
            message: String(err?.message || err)
          };
        }
      }
      renderVerdict(data);
    } finally {
      isVerifying = false;
      if (verifyBtn) verifyBtn.disabled = false;
    }
  }

  async function loadGenuine() {
    try {
      const [sampleRes, jwksRes] = await Promise.all([fetch("/api/verify/sample"), fetch("/.well-known/jwks.json")]);
      if (!sampleRes.ok) throw new Error(`Sample fixture load failed: HTTP ${sampleRes.status}`);
      if (!jwksRes.ok) throw new Error(`JWKS load failed: HTTP ${jwksRes.status}`);
      genuineReceipt = await sampleRes.json();
      cachedJwks = await jwksRes.json();
      const inputEl = document.getElementById("receiptInput");
      if (inputEl) inputEl.value = JSON.stringify(genuineReceipt, null, 2);
      await runVerify();
    } catch (err) {
      renderVerdict({
        verified: false,
        reason: "FIXTURE_LOAD_ERROR",
        message: String(err?.message || err)
      });
    }
  }

  document.getElementById("verifyBtn")?.addEventListener("click", runVerify);
  document.getElementById("resetBtn")?.addEventListener("click", () => {
    const inputEl = document.getElementById("receiptInput");
    if (genuineReceipt && inputEl) {
      inputEl.value = JSON.stringify(genuineReceipt, null, 2);
      runVerify();
    }
  });
  document.getElementById("tamperBtn")?.addEventListener("click", () => {
    const inputEl = document.getElementById("receiptInput");
    if (!genuineReceipt || !inputEl) return;
    const mutated = JSON.parse(JSON.stringify(genuineReceipt));
    mutated.payload.totalMinorUnits = 0;
    delete mutated.payloadSha256;
    inputEl.value = JSON.stringify(mutated, null, 2);
    runVerify();
  });

  loadGenuine();
})();

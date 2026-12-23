/**
 * Cloudflare Worker Entry Point for https://airightx.com (Free Tier — $0/mo)
 *
 * Uses SQLite-backed Durable Objects (new_sqlite_classes, supported on Workers Free Plan)
 * for strongly consistent per-tenant idempotency, 1:1 quote consumption, and receipt call-count quotas.
 * Implements Durable Object alarm() + storage.deleteAll() garbage collection so idle/one-shot tenant DOs
 * never leak SQLite storage toward Free Tier limits.
 * All portable logic lives in ./app.js (zero cloudflare:workers import) so pure Node.js tests run directly.
 */
import { DurableObject } from "cloudflare:workers";
import { SandboxLedgerRepository, handleWorkerFetch } from "./app.js";

export class SandboxLedgerDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.repo = new SandboxLedgerRepository(ctx.storage.sql);
    ctx.blockConcurrencyWhile(async () => {
      this.repo.initSchema();
    });
  }

  async _ensureCleanupAlarm(targetExpiryMs) {
    if (!Number.isFinite(targetExpiryMs)) return;
    const desiredAlarm = targetExpiryMs + 90_000;
    const existingAlarm = await this.ctx.storage.getAlarm();
    if (existingAlarm === null || desiredAlarm < existingAlarm) {
      await this.ctx.storage.setAlarm(desiredAlarm);
    }
  }

  async alarm() {
    const nowMs = Date.now();
    this.ctx.storage.transactionSync(() => {
      this.repo.pruneExpiredBatch(nowMs, 250, true);
    });
    const nextExp = this.repo.getNextExpiryMs();
    if (nextExp === null) {
      // Zero active rows remain -> reclaim entire SQLite DO storage cleanly
      await this.ctx.storage.deleteAll();
    } else {
      await this.ctx.storage.setAlarm(Math.max(nowMs + 60_000, nextExp + 90_000));
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "METHOD_NOT_ALLOWED" }), {
        status: 405,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ error: "INVALID_JSON" }), {
        status: 400,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return new Response(JSON.stringify({ error: "INVALID_JSON_OBJECT" }), {
        status: 400,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/commit-or-replay") {
      const result = this.ctx.storage.transactionSync(() => this.repo.commitOrReplaySettlement(body));
      if (result.status === "COMMITTED") {
        await this._ensureCleanupAlarm(Math.max(Number(body.quoteExpiresAtMs || 0), Number(body.candidateExpiresAtMs || 0)));
      }
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/consume-quota") {
      const result = this.ctx.storage.transactionSync(() => this.repo.consumeReceiptQuota(body));
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/register-agent") {
      const result = this.ctx.storage.transactionSync(() => this.repo.registerAgent(body));
      if (result.status === "REGISTERED" || result.status === "ALREADY_REGISTERED_SAME_KEY") {
        await this._ensureCleanupAlarm(Number(body.expiresAtMs || 0));
      }
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/record-agent-activity") {
      const result = this.ctx.storage.transactionSync(() => this.repo.recordAgentActivity(body));
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/get-agent-scorecard") {
      const result = this.ctx.storage.transactionSync(() => this.repo.getAgentScorecard(body));
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    if (url.pathname === "/list-agent-scorecards") {
      const result = this.ctx.storage.transactionSync(() => this.repo.listAgentScorecards(body));
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    return new Response(JSON.stringify({ error: "NOT_FOUND" }), {
      status: 404,
      headers: { "content-type": "application/json; charset=utf-8" }
    });
  }
}

export default {
  async fetch(request, env) {
    return handleWorkerFetch(request, env);
  }
};

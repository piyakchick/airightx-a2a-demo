/**
 * Cloudflare Worker Entry Point for https://airightx.com (Free Tier — $0/mo)
 *
 * Uses SQLite-backed Durable Objects (new_sqlite_classes, supported on Workers Free Plan)
 * for strongly consistent per-tenant idempotency, 1:1 quote consumption, and receipt call-count quotas.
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

    if (url.pathname === "/commit-or-replay") {
      const result = this.ctx.storage.transactionSync(() => this.repo.commitOrReplaySettlement(body));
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

    return new Response(JSON.stringify({ error: "NOT_FOUND" }), {
      status: 404,
      headers: { "content-type": "application/json; charset=utf-8" }
    });
  }
}

export default {
  async fetch(request, env, ctx) {
    return handleWorkerFetch(request, env, ctx);
  }
};

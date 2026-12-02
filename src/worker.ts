import { DurableObject } from "cloudflare:workers";
import {
  type CanaryEventInput,
  type CanaryEventRow,
  TWENTY_FOUR_HOURS_MS,
  clearCanaryEventsSql,
  handleWorkerFetch,
  initCanarySchema,
  listCanaryEventsSql,
  recordCanaryEventSql,
} from "./worker-routes.ts";

export type { CanaryEventInput, CanaryEventRow };

export class CanarySession extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      initCanarySchema(this.ctx.storage.sql);
    });
  }

  async recordEvent(evt: CanaryEventInput): Promise<void> {
    const now = Date.now();
    recordCanaryEventSql(this.ctx.storage.sql, evt, now);
    await this.ctx.storage.setAlarm(now + TWENTY_FOUR_HOURS_MS);
  }

  async listEvents(): Promise<CanaryEventRow[]> {
    return listCanaryEventsSql(this.ctx.storage.sql);
  }

  async clearEvents(): Promise<void> {
    clearCanaryEventsSql(this.ctx.storage.sql);
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    return handleWorkerFetch(request, env, ctx);
  },
};

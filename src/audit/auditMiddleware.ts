import { Middleware } from "../core/middleware.js";
import { RequestContext, ToolCall, ToolOutcome } from "../core/types.js";
import { AuditSink } from "./auditSink.js";

export class AuditMiddleware implements Middleware {
  readonly name = "audit";

  constructor(private readonly sink: AuditSink) {}

  record(context: RequestContext, call: ToolCall, outcome: ToolOutcome): void {
    this.sink.write({
      principalId: context.principal.id,
      server: call.server,
      tool: call.tool,
      arguments: call.arguments,
      ok: outcome.ok,
      durationMs: outcome.durationMs,
      ...(outcome.error !== undefined ? { error: outcome.error } : {}),
    });
  }
}

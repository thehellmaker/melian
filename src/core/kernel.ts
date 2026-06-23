import { Middleware } from "./middleware.js";
import { allow, Decision, RequestContext, ToolCall, ToolDescriptor, ToolOutcome } from "./types.js";

export class GovernanceKernel {
  constructor(private readonly middlewares: Middleware[]) {}

  listTools(context: RequestContext, tools: ToolDescriptor[]): ToolDescriptor[] {
    return this.middlewares.reduce(
      (current, middleware) => (middleware.filterTools ? middleware.filterTools(context, current) : current),
      tools,
    );
  }

  authorize(context: RequestContext, call: ToolCall): Decision {
    for (const middleware of this.middlewares) {
      const decision = middleware.authorize?.(context, call);
      if (decision && !decision.allowed) return decision;
    }
    return allow();
  }

  record(context: RequestContext, call: ToolCall, outcome: ToolOutcome): void {
    for (const middleware of this.middlewares) middleware.record?.(context, call, outcome);
  }
}

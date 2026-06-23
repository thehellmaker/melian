import { Middleware } from "../core/middleware.js";
import { Decision, RequestContext, ToolCall } from "../core/types.js";
import { PolicyEngine } from "./policy.js";

export class PolicyMiddleware implements Middleware {
  readonly name = "policy";

  constructor(private readonly engine: PolicyEngine) {}

  authorize(context: RequestContext, call: ToolCall): Decision {
    return this.engine.evaluate(context, call);
  }
}

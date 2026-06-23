import { Middleware } from "../core/middleware.js";
import { allow, Decision, deny, RequestContext, ToolCall } from "../core/types.js";
import type { Effect } from "./policy.js";

export interface DeclarativeRule {
  effect: Effect;
  roles?: string[];
  tools?: string[];
  description?: string;
}

export interface DeclarativePolicyConfig {
  default: Effect;
  rules: DeclarativeRule[];
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

export class DeclarativePolicy implements Middleware {
  readonly name = "policy";

  constructor(private readonly policy: DeclarativePolicyConfig) {}

  authorize(context: RequestContext, call: ToolCall): Decision {
    for (const rule of this.policy.rules) {
      if (this.matches(rule, context, call)) {
        return rule.effect === "allow" ? allow() : deny(`policy: ${rule.description ?? "denied by rule"}`);
      }
    }
    return this.policy.default === "allow" ? allow() : deny("policy: no rule granted access");
  }

  private matches(rule: DeclarativeRule, context: RequestContext, call: ToolCall): boolean {
    const roleMatches = !rule.roles?.length || rule.roles.some((role) => context.principal.roles.includes(role));
    const toolMatches = !rule.tools?.length || rule.tools.some((glob) => globToRegExp(glob).test(call.tool));
    return roleMatches && toolMatches;
  }
}

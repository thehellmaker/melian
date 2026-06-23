import { allow, Decision, deny, RequestContext, ToolCall } from "../core/types.js";

export type Effect = "allow" | "deny";

export interface AbacRule {
  description: string;
  effect: Effect;
  match(context: RequestContext, call: ToolCall): boolean;
}

export class PolicyEngine {
  constructor(
    private readonly rules: AbacRule[],
    private readonly defaultEffect: Effect = "deny",
  ) {}

  evaluate(context: RequestContext, call: ToolCall): Decision {
    const matched = this.rules.filter((rule) => rule.match(context, call));
    const denial = matched.find((rule) => rule.effect === "deny");
    if (denial) return deny(`policy: ${denial.description}`);

    const grant = matched.find((rule) => rule.effect === "allow");
    if (grant) return allow();

    return this.defaultEffect === "allow" ? allow() : deny("policy: no rule granted access");
  }
}

export function roleHas(role: string) {
  return (context: RequestContext): boolean => context.principal.roles.includes(role);
}

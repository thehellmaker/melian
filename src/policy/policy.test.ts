import assert from "node:assert/strict";
import { test } from "node:test";
import { RequestContext, ToolCall } from "../core/types.js";
import { AbacRule, PolicyEngine, roleHas } from "./policy.js";

const user: RequestContext = { principal: { id: "u", roles: ["user"], attributes: {} }, attributes: {} };
const admin: RequestContext = { principal: { id: "a", roles: ["user", "admin"], attributes: {} }, attributes: {} };
const call: ToolCall = { server: "s", tool: "create_thing", arguments: {} };

const rules: AbacRule[] = [
  { description: "users allowed", effect: "allow", match: (ctx) => roleHas("user")(ctx) },
  { description: "writes need admin", effect: "deny", match: (ctx, c) => c.tool.startsWith("create_") && !roleHas("admin")(ctx) },
];

test("denies by default when no rule matches", () => {
  const engine = new PolicyEngine([]);
  assert.equal(engine.evaluate(user, call).allowed, false);
});

test("deny rule overrides an allow rule", () => {
  const engine = new PolicyEngine(rules);
  assert.equal(engine.evaluate(user, call).allowed, false);
});

test("allows when only an allow rule matches", () => {
  const engine = new PolicyEngine(rules);
  assert.equal(engine.evaluate(admin, call).allowed, true);
});

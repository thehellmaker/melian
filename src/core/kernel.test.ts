import assert from "node:assert/strict";
import { test } from "node:test";
import { Middleware } from "./middleware.js";
import { GovernanceKernel } from "./kernel.js";
import { allow, deny, RequestContext, ToolCall, ToolDescriptor } from "./types.js";

const context: RequestContext = { principal: { id: "u", roles: [], attributes: {} }, attributes: {} };
const call: ToolCall = { server: "s", tool: "t", arguments: {} };

test("authorize short-circuits on the first denial", () => {
  const calls: string[] = [];
  const first: Middleware = { name: "first", authorize: () => (calls.push("first"), deny("nope")) };
  const second: Middleware = { name: "second", authorize: () => (calls.push("second"), allow()) };

  const decision = new GovernanceKernel([first, second]).authorize(context, call);

  assert.equal(decision.allowed, false);
  assert.deepEqual(calls, ["first"]);
});

test("filterTools chains every middleware", () => {
  const tools: ToolDescriptor[] = [
    { server: "s", name: "a", description: "" },
    { server: "s", name: "b", description: "" },
    { server: "s", name: "c", description: "" },
  ];
  const dropA: Middleware = { name: "dropA", filterTools: (_c, t) => t.filter((x) => x.name !== "a") };
  const dropB: Middleware = { name: "dropB", filterTools: (_c, t) => t.filter((x) => x.name !== "b") };

  const result = new GovernanceKernel([dropA, dropB]).listTools(context, tools);

  assert.deepEqual(result.map((tool) => tool.name), ["c"]);
});

test("record fans out to every middleware", () => {
  const seen: string[] = [];
  const a: Middleware = { name: "a", record: () => seen.push("a") };
  const b: Middleware = { name: "b", record: () => seen.push("b") };

  new GovernanceKernel([a, b]).record(context, call, { ok: true, durationMs: 1 });

  assert.deepEqual(seen, ["a", "b"]);
});

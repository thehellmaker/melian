import { Middleware } from "../core/middleware.js";
import { Decision, allow, deny, RequestContext, ToolCall, ToolDescriptor } from "../core/types.js";
import { ServerRegistry } from "./registry.js";

export class RegistryMiddleware implements Middleware {
  readonly name = "registry";

  constructor(private readonly registry: ServerRegistry) {}

  filterTools(_context: RequestContext, tools: ToolDescriptor[]): ToolDescriptor[] {
    return tools.filter((tool) => this.registry.isApproved(tool.server));
  }

  authorize(_context: RequestContext, call: ToolCall): Decision {
    return this.registry.isApproved(call.server)
      ? allow()
      : deny(`registry: server "${call.server}" is not approved`);
  }
}

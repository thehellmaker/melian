import { Middleware } from "../core/middleware.js";
import { allow, Decision, deny, RequestContext, ToolCall, ToolDescriptor } from "../core/types.js";
import { ServerRegistry } from "../registry/registry.js";
import { RiskLevel } from "./scanner.js";

const ORDER: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2 };

export class ThreatMiddleware implements Middleware {
  readonly name = "threat";

  constructor(
    private readonly registry: ServerRegistry,
    private readonly block: RiskLevel = "high",
  ) {}

  filterTools(_context: RequestContext, tools: ToolDescriptor[]): ToolDescriptor[] {
    return tools.filter((tool) => !this.blocked(tool.server, tool.name));
  }

  authorize(_context: RequestContext, call: ToolCall): Decision {
    if (!this.blocked(call.server, call.tool)) return allow();
    const record = this.registry.toolRecord(call.server, call.tool);
    const detail = record?.risk.findings.map((finding) => finding.rule).join(", ") ?? "flagged";
    return deny(`threat: "${call.tool}" blocked at risk ${record?.risk.level} (${detail})`);
  }

  private blocked(server: string, tool: string): boolean {
    const record = this.registry.toolRecord(server, tool);
    if (!record) return false;
    return ORDER[record.risk.level] >= ORDER[this.block];
  }
}

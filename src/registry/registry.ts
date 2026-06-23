import { ToolDescriptor } from "../core/types.js";
import { RiskVerdict, ThreatScanner } from "../threat/scanner.js";

export type ApprovalStatus = "pending" | "approved" | "rejected";

export interface ToolRecord {
  descriptor: ToolDescriptor;
  risk: RiskVerdict;
}

export interface ServerRecord {
  name: string;
  status: ApprovalStatus;
  tools: ToolRecord[];
}

export class ServerRegistry {
  private readonly servers = new Map<string, ServerRecord>();

  constructor(private readonly scanner: ThreatScanner) {}

  register(server: string, descriptors: ToolDescriptor[]): ServerRecord {
    const record: ServerRecord = {
      name: server,
      status: "pending",
      tools: descriptors.map((descriptor) => ({ descriptor, risk: this.scanner.scan(descriptor) })),
    };
    this.servers.set(server, record);
    return record;
  }

  approve(server: string): void {
    this.setStatus(server, "approved");
  }

  reject(server: string): void {
    this.setStatus(server, "rejected");
  }

  isApproved(server: string): boolean {
    return this.servers.get(server)?.status === "approved";
  }

  toolRecord(server: string, tool: string): ToolRecord | undefined {
    return this.servers.get(server)?.tools.find((record) => record.descriptor.name === tool);
  }

  descriptors(): ToolDescriptor[] {
    return [...this.servers.values()].flatMap((record) => record.tools.map((tool) => tool.descriptor));
  }

  private setStatus(server: string, status: ApprovalStatus): void {
    const record = this.servers.get(server);
    if (!record) throw new Error(`Unknown server "${server}".`);
    record.status = status;
  }
}

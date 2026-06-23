import { PrincipalResolver } from "./auth/principal.js";
import { GovernanceKernel } from "./core/kernel.js";
import { RequestContext, ToolCall, ToolDescriptor } from "./core/types.js";

export type ToolInvoker = (call: ToolCall) => Promise<unknown>;

export interface CallResult {
  ok: boolean;
  result?: unknown;
  error?: string;
}

export class Governor {
  constructor(
    private readonly resolver: PrincipalResolver,
    private readonly kernel: GovernanceKernel,
    private readonly catalog: () => ToolDescriptor[],
  ) {}

  authenticate(token: string | undefined): RequestContext | null {
    const principal = this.resolver.resolve(token);
    return principal ? { principal, attributes: {} } : null;
  }

  listTools(context: RequestContext): ToolDescriptor[] {
    return this.kernel.listTools(context, this.catalog());
  }

  async call(context: RequestContext, call: ToolCall, invoke: ToolInvoker): Promise<CallResult> {
    const decision = this.kernel.authorize(context, call);
    if (!decision.allowed) {
      this.kernel.record(context, call, { ok: false, durationMs: 0, error: decision.reason });
      return { ok: false, error: decision.reason };
    }

    const start = Date.now();
    try {
      const result = await invoke(call);
      this.kernel.record(context, call, { ok: true, durationMs: Date.now() - start });
      return { ok: true, result };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.kernel.record(context, call, { ok: false, durationMs: Date.now() - start, error: message });
      return { ok: false, error: message };
    }
  }
}

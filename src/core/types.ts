export interface Principal {
  id: string;
  roles: string[];
  attributes: Record<string, string>;
}

export interface ToolDescriptor {
  server: string;
  name: string;
  description: string;
  inputSchema?: unknown;
}

export interface ToolCall {
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
}

export interface ToolOutcome {
  ok: boolean;
  durationMs: number;
  error?: string;
}

export interface RequestContext {
  principal: Principal;
  attributes: Record<string, string>;
}

export type Decision = { allowed: true } | { allowed: false; reason: string };

export function allow(): Decision {
  return { allowed: true };
}

export function deny(reason: string): Decision {
  return { allowed: false, reason };
}

export interface AuditEvent {
  principalId: string;
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
  ok: boolean;
  durationMs: number;
  error?: string;
}

export interface AuditSink {
  write(event: AuditEvent): void;
}

export class InMemoryAuditSink implements AuditSink {
  readonly events: AuditEvent[] = [];

  write(event: AuditEvent): void {
    this.events.push(event);
  }
}

export class ConsoleAuditSink implements AuditSink {
  write(event: AuditEvent): void {
    process.stderr.write(`${JSON.stringify(event)}\n`);
  }
}

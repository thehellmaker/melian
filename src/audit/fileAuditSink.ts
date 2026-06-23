import { appendFileSync } from "node:fs";
import { AuditEvent, AuditSink } from "./auditSink.js";

export class FileAuditSink implements AuditSink {
  constructor(private readonly path: string) {}

  write(event: AuditEvent): void {
    appendFileSync(this.path, `${JSON.stringify(event)}\n`);
  }
}

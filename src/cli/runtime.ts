import { AuditMiddleware } from "../audit/auditMiddleware.js";
import { FileAuditSink } from "../audit/fileAuditSink.js";
import { BearerTokenResolver } from "../auth/bearerResolver.js";
import { GovernanceKernel } from "../core/kernel.js";
import { Principal, ToolDescriptor } from "../core/types.js";
import { Governor } from "../governor.js";
import { DeclarativePolicy } from "../policy/declarative.js";
import { ServerRegistry } from "../registry/registry.js";
import { RegistryMiddleware } from "../registry/registryMiddleware.js";
import { defaultThreatRules } from "../threat/rules.js";
import { ThreatScanner } from "../threat/scanner.js";
import { ThreatMiddleware } from "../threat/threatMiddleware.js";
import { ConfigTool, MelianConfig } from "./config.js";

export interface Runtime {
  governor: Governor;
  registry: ServerRegistry;
  kernel: GovernanceKernel;
  scanner: ThreatScanner;
}

export function toDescriptor(server: string, tool: ConfigTool): ToolDescriptor {
  return {
    server,
    name: tool.name,
    description: tool.description,
    ...(tool.inputSchema !== undefined ? { inputSchema: tool.inputSchema } : {}),
  };
}

export function buildRuntime(config: MelianConfig): Runtime {
  const scanner = new ThreatScanner(defaultThreatRules);
  const registry = new ServerRegistry(scanner);

  for (const [name, server] of Object.entries(config.servers)) {
    registry.register(name, server.tools.map((tool) => toDescriptor(name, tool)));
    if (server.status === "approved") registry.approve(name);
    if (server.status === "rejected") registry.reject(name);
  }

  const principals = new Map<string, Principal>(
    Object.entries(config.principals).map(([token, principal]) => [
      token,
      { id: principal.id, roles: principal.roles, attributes: principal.attributes ?? {} },
    ]),
  );

  const kernel = new GovernanceKernel([
    new RegistryMiddleware(registry),
    new ThreatMiddleware(registry, config.threatBlockLevel),
    new DeclarativePolicy(config.policy),
    new AuditMiddleware(new FileAuditSink(config.auditLog)),
  ]);

  const governor = new Governor(new BearerTokenResolver(principals), kernel, () => registry.descriptors());
  return { governor, registry, kernel, scanner };
}

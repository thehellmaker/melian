import { readFileSync, writeFileSync } from "node:fs";
import { DeclarativePolicyConfig } from "../policy/declarative.js";
import { ApprovalStatus } from "../registry/registry.js";
import { RiskLevel } from "../threat/scanner.js";

export interface ConfigPrincipal {
  id: string;
  roles: string[];
  attributes?: Record<string, string>;
}

export interface ConfigTool {
  name: string;
  description: string;
  inputSchema?: unknown;
}

export interface ConfigServer {
  status: ApprovalStatus;
  tools: ConfigTool[];
}

export interface MelianConfig {
  threatBlockLevel: RiskLevel;
  auditLog: string;
  principals: Record<string, ConfigPrincipal>;
  policy: DeclarativePolicyConfig;
  servers: Record<string, ConfigServer>;
}

export function defaultConfig(): MelianConfig {
  return {
    threatBlockLevel: "high",
    auditLog: "melian.audit.jsonl",
    principals: {
      "example-user-token": { id: "user", roles: ["user"] },
      "example-admin-token": { id: "admin", roles: ["user", "admin"] },
    },
    policy: {
      default: "deny",
      rules: [
        { effect: "allow", roles: ["admin"], tools: ["*"], description: "admins may call anything" },
        { effect: "deny", tools: ["create_*", "delete_*", "update_*"], description: "writes blocked for non-admins" },
        { effect: "allow", roles: ["user"], tools: ["*"], description: "users may read" },
      ],
    },
    servers: {},
  };
}

export function loadConfig(path: string): MelianConfig {
  return JSON.parse(readFileSync(path, "utf8")) as MelianConfig;
}

export function saveConfig(path: string, config: MelianConfig): void {
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`);
}

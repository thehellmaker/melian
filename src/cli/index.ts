#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { ToolCall } from "../core/types.js";
import { ConfigTool, defaultConfig, loadConfig, MelianConfig, saveConfig } from "./config.js";
import { buildRuntime, toDescriptor } from "./runtime.js";
import { ThreatScanner } from "../threat/scanner.js";
import { defaultThreatRules } from "../threat/rules.js";

const USAGE = `melian — governance for MCP tools

Usage:
  melian init [--force]
  melian scan <manifest.json>
  melian server add <name> <manifest.json>
  melian server approve <name>
  melian server reject <name>
  melian server list
  melian tools --token <token>
  melian check --token <token> --server <server> --tool <tool> [--args <json>]
  melian audit [--limit <n>]

Options:
  --config <path>   config file (default: melian.config.json, or $MELIAN_CONFIG)
`;

function fail(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function readManifest(path: string): ConfigTool[] {
  const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
  if (!Array.isArray(parsed)) fail(`Manifest ${path} must be a JSON array of tools.`);
  return parsed as ConfigTool[];
}

function withConfig(path: string): MelianConfig {
  if (!existsSync(path)) fail(`No config at ${path}. Run "melian init" first.`);
  return loadConfig(path);
}

function main(): void {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      token: { type: "string" },
      server: { type: "string" },
      tool: { type: "string" },
      args: { type: "string" },
      config: { type: "string" },
      limit: { type: "string" },
      force: { type: "boolean" },
    },
  });

  const configPath = values.config ?? process.env.MELIAN_CONFIG ?? "melian.config.json";
  const [command, sub, arg, arg2] = positionals;

  switch (command) {
    case "init": {
      if (existsSync(configPath) && !values.force) fail(`${configPath} already exists. Use --force to overwrite.`);
      saveConfig(configPath, defaultConfig());
      process.stdout.write(`Wrote ${configPath}\n`);
      return;
    }

    case "scan": {
      if (!sub) fail("Usage: melian scan <manifest.json>");
      const scanner = new ThreatScanner(defaultThreatRules);
      printJson(readManifest(sub).map((tool) => ({ name: tool.name, risk: scanner.scan(toDescriptor("scan", tool)) })));
      return;
    }

    case "server": {
      runServer(configPath, sub, arg, arg2);
      return;
    }

    case "tools": {
      const config = withConfig(configPath);
      const { governor } = buildRuntime(config);
      const context = governor.authenticate(values.token);
      if (!context) fail("Unauthenticated: unknown or missing --token.");
      printJson(governor.listTools(context).map((t) => ({ server: t.server, name: t.name, description: t.description })));
      return;
    }

    case "check": {
      const config = withConfig(configPath);
      const { governor, kernel } = buildRuntime(config);
      const context = governor.authenticate(values.token);
      if (!context) fail("Unauthenticated: unknown or missing --token.");
      if (!values.server || !values.tool) fail("Usage: melian check --token <t> --server <s> --tool <x> [--args <json>]");
      const call: ToolCall = { server: values.server, tool: values.tool, arguments: parseArgsJson(values.args) };
      const decision = kernel.authorize(context, call);
      kernel.record(context, call, {
        ok: decision.allowed,
        durationMs: 0,
        ...(decision.allowed ? {} : { error: decision.reason }),
      });
      printJson(decision.allowed ? { allowed: true } : { allowed: false, reason: decision.reason });
      return;
    }

    case "audit": {
      const config = withConfig(configPath);
      const limit = values.limit ? Number(values.limit) : 20;
      printJson(readAudit(config.auditLog, limit));
      return;
    }

    default:
      process.stdout.write(USAGE);
      return;
  }
}

function runServer(
  configPath: string,
  action: string | undefined,
  name: string | undefined,
  manifestPath: string | undefined,
): void {
  const config = withConfig(configPath);

  if (action === "list") {
    const scanner = new ThreatScanner(defaultThreatRules);
    printJson(
      Object.entries(config.servers).map(([server, record]) => ({
        server,
        status: record.status,
        tools: record.tools.map((tool) => ({ name: tool.name, risk: scanner.scan(toDescriptor(server, tool)).level })),
      })),
    );
    return;
  }

  if (!name) fail("Usage: melian server <add|approve|reject|list> <name> [manifest.json]");

  if (action === "add") {
    if (!manifestPath) fail("Usage: melian server add <name> <manifest.json>");
    config.servers[name] = { status: "pending", tools: readManifest(manifestPath) };
    saveConfig(configPath, config);
    process.stdout.write(`Added "${name}" (pending). Approve with: melian server approve ${name}\n`);
    return;
  }

  if (action === "approve" || action === "reject") {
    const record = config.servers[name];
    if (!record) fail(`Unknown server "${name}".`);
    record.status = action === "approve" ? "approved" : "rejected";
    saveConfig(configPath, config);
    process.stdout.write(`Server "${name}" ${record.status}.\n`);
    return;
  }

  fail("Usage: melian server <add|approve|reject|list> <name> [manifest.json]");
}

function parseArgsJson(raw: string | undefined): Record<string, unknown> {
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (typeof parsed !== "object" || parsed === null) fail("--args must be a JSON object.");
  return parsed as Record<string, unknown>;
}

function readAudit(path: string, limit: number): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line.length > 0)
    .slice(-limit)
    .map((line) => JSON.parse(line) as unknown);
}

main();

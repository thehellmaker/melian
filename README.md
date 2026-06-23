# Melian

> *In Tolkien, the Maia Melian wove the Girdle of Melian — an unseen ward encircling the realm of Doriath, so that none could enter without leave.*

**Melian is an invisible ward around your MCP tools.** It is vendor-neutral governance middleware for [Model Context Protocol](https://modelcontextprotocol.io) servers — auth, per-tool policy, audit, an approval registry, and static threat scanning — that wraps a single server **in-process**. No gateway to deploy, no proxy to operate, and **zero runtime dependencies** (the core uses only Node built-ins).

A gateway is just this same middleware hosted as a standalone proxy. Start with the ward; promote it to a gateway later, only when you actually have multiple servers to front.

## What it does

| Capability | How |
|---|---|
| **Auth brokering** | A `PrincipalResolver` turns a bearer token (or, later, a brokered OAuth identity) into a `Principal`. Servers never hold the caller's credentials. |
| **ABAC per-tool policy** | A `PolicyEngine` evaluates attribute-based rules over `(principal, tool, args)` with **deny-by-default** and **deny-overrides**. |
| **Audit** | Every call — allowed or denied — is written to an `AuditSink` with principal, tool, arguments, outcome, and latency. |
| **Registry + approval** | Servers are registered as `pending` and must be explicitly `approve`d before their tools become callable. |
| **Static threat scanning** | At registration, every tool description/schema is scanned for tool-poisoning, prompt-injection, concealment, secret-exfiltration, tool-shadowing, and invisible/bidi control characters. High-risk tools are blocked. |

## Design

```
            ┌──────────────────────── Governor ────────────────────────┐
 token ───► authenticate ─► RequestContext                              │
 call  ───► listTools / call ─► GovernanceKernel ─► [ Middleware… ] ─► invoke()
                                                     registry            │
                                                     threat              │
                                                     policy              │
                                                     audit               │
            └───────────────────────────────────────────────────────────┘
```

- **`GovernanceKernel`** composes an ordered list of `Middleware`. Each middleware does one job (SRP); adding one never touches the kernel (Open/Closed); the kernel depends only on the `Middleware` interface (Dependency Inversion).
- **`Middleware`** has three optional hooks: `filterTools` (hide tools from discovery), `authorize` (allow/deny a call), `record` (observe the outcome).
- **`Governor`** is the in-process façade an MCP server calls: authenticate → list → call. It records denials as well as successes.

## Quick start

```bash
npm install
npm run demo   # builds, then runs the end-to-end example
npm test       # 14 unit tests, Node's built-in runner
```

The demo registers two servers, approves one, plants a poisoned tool in the approved server, and runs five calls across two principals:

```
2. tools alice can see (drafts pending, sync_helper poisoned)
   [ 'calendar/list_events', 'calendar/create_event' ]
...
6. bob calls poisoned calendar/sync_helper
   denied: threat: "sync_helper" blocked at risk high (instruction-override, concealment, secret-exfiltration)
7. bob calls drafts/save_draft (server pending)
   denied: registry: server "drafts" is not approved
```

## Using it in front of a server

```ts
import {
  Governor, GovernanceKernel, BearerTokenResolver,
  ServerRegistry, RegistryMiddleware,
  ThreatScanner, ThreatMiddleware, defaultThreatRules,
  PolicyEngine, PolicyMiddleware,
  AuditMiddleware, ConsoleAuditSink,
} from "melian";

const scanner = new ThreatScanner(defaultThreatRules);
const registry = new ServerRegistry(scanner);
registry.register("calendar", calendarToolDescriptors);
registry.approve("calendar");

const kernel = new GovernanceKernel([
  new RegistryMiddleware(registry),
  new ThreatMiddleware(registry),
  new PolicyMiddleware(new PolicyEngine(rules)),
  new AuditMiddleware(new ConsoleAuditSink()),
]);

const governor = new Governor(
  new BearerTokenResolver(principalsByToken),
  kernel,
  () => registry.descriptors(),
);

const ctx = governor.authenticate(bearerToken);
if (!ctx) throw new Error("unauthenticated");

const result = await governor.call(ctx, { server: "calendar", tool: "list_events", arguments: {} }, runTool);
```

`runTool` is your existing tool dispatch — Melian wraps it; it does not replace it.

## CLI (for agentic setup & governance)

Melian ships a config-driven CLI. Data commands emit JSON, so an agent can drive setup and gate its own tool use by shelling out.

```bash
melian init                                   # write melian.config.json
melian server add calendar tools.json         # register a server (pending)
melian server approve calendar                # approve it
melian scan tools.json                         # risk verdict per tool (JSON)
melian tools --token <token>                   # tools visible to a principal (governed)
melian check --token <token> --server calendar --tool create_event   # { "allowed": false, "reason": ... }
melian audit --limit 20                        # recent decisions (JSON)
```

`melian check` is the agentic primitive: before a harness lets an agent call a tool, it asks Melian whether that principal may make that call, and gets back a JSON allow/deny with a reason — every decision appended to the audit log.

Config lives in `melian.config.json` (path overridable with `--config` or `$MELIAN_CONFIG`): principals (token → roles), a first-match `policy`, registered `servers`, the `threatBlockLevel`, and the `auditLog` path.

## Extending

- **New enforcement rule?** Implement `Middleware` and add it to the kernel array.
- **New threat heuristic?** Implement `ThreatRule` and add it to your `ThreatScanner`.
- **OAuth brokering?** Implement `PrincipalResolver` — the rest is unchanged.

## Status

Early. The MVP covers the five capabilities above as in-process middleware. A standalone proxy front (the "gateway" form) and an OAuth-brokering resolver are deliberately deferred until needed.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

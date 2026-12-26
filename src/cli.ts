#!/usr/bin/env node
import { copyFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createApprovalHandler } from "./approve.js";
import {
  DEFAULT_AUDIT_PATH,
  JsonlAuditStore,
  exportAuditCsv,
  formatAuditTable,
} from "./audit.js";
import { PolicyEngine, loadPolicyFile } from "./policy.js";
import { McpProxy } from "./proxy.js";
import type { AuditRecord } from "./audit.js";

const VERSION = "0.1.0";
const DEFAULT_POLICY_PATH = "policy.yaml";

export interface ParsedCliArgs {
  command: string;
  flags: Record<string, string | boolean>;
  upstream: string[];
}

export function parseCliArgs(argv: ReadonlyArray<string>): ParsedCliArgs {
  const dashDashIdx = argv.indexOf("--");
  const ownArgs = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const upstream = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const command = ownArgs[0] ?? "help";
  const flags: Record<string, string | boolean> = {};

  for (let i = 1; i < ownArgs.length; i++) {
    const token = ownArgs[i];
    if (!token) continue;
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = ownArgs[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    }
  }

  return { command, flags, upstream };
}

function stringFlag(
  flags: Record<string, string | boolean>,
  key: string
): string | undefined {
  const value = flags[key];
  return typeof value === "string" ? value : undefined;
}

function printHelp(): void {
  process.stderr.write(`agent-gate v${VERSION} — Local MCP firewall, cost cap & approval proxy

Usage:
  agent-gate init [--policy path] [--force]
      Copy the starter policy.yaml into your project directory.

  agent-gate check [--policy path]
      Validate a policy.yaml file and print a rule summary.

  agent-gate start [options] -- <upstream-command> [args...]
      Wrap any stdio MCP server with policy checks, approvals & audit logging.
      Options:
        --policy <path>         Policy YAML path (default: ./policy.yaml)
        --server <name>         Logical server name (default: upstream command)
        --audit <path>          Audit JSONL path (default: ${DEFAULT_AUDIT_PATH})
        --slack-webhook <url>   Optional Slack incoming webhook for alerts
        --no-prompt             Auto-deny flagged calls (headless/CI mode)

  agent-gate logs [options]
      Inspect or export local audit logs.
      Options:
        --audit <path>          Audit JSONL path (default: ${DEFAULT_AUDIT_PATH})
        --tool <substring>      Filter by tool name substring
        --action <status>       Filter: allowed|denied|approved|approval_denied|timeout
        --limit <n>             Max records to show (default: 50)
        --format <fmt>          Output format: table|json|csv (default: table)

  agent-gate --version
`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  const parsed = parseCliArgs(argv);

  if (parsed.command === "help" || parsed.command === "--help" || parsed.command === "-h") {
    printHelp();
    return;
  }

  if (parsed.command === "init") {
    const target = resolve(stringFlag(parsed.flags, "policy") ?? DEFAULT_POLICY_PATH);
    const force = parsed.flags.force === true;
    if (existsSync(target) && !force) {
      process.stderr.write(
        `[agent-gate] Refusing to overwrite existing ${target}. Pass --force to replace.\n`
      );
      process.exitCode = 1;
      return;
    }
    const moduleDir = dirname(fileURLToPath(import.meta.url));
    const examplePath = join(moduleDir, "..", "policy.example.yaml");
    copyFileSync(examplePath, target);
    process.stderr.write(`[agent-gate] Created starter policy at ${target}\n`);
    return;
  }

  if (parsed.command === "check") {
    const policyPath = resolve(stringFlag(parsed.flags, "policy") ?? DEFAULT_POLICY_PATH);
    const config = loadPolicyFile(policyPath);
    process.stderr.write(
      `[agent-gate] OK: ${policyPath}\n` +
        `  Default action : ${config.defaults.action} (timeout ${config.defaults.timeout_seconds}s)\n` +
        `  Daily cap      : ${config.budgets.daily_usd_limit !== undefined ? `$${config.budgets.daily_usd_limit.toFixed(2)}` : "unlimited"}\n` +
        `  Rate limit     : ${config.budgets.max_calls_per_minute !== undefined ? `${config.budgets.max_calls_per_minute} calls/min` : "unlimited"}\n` +
        `  Rules loaded   : ${config.rules.length}\n`
    );
    return;
  }

  if (parsed.command === "logs") {
    const auditPath = resolve(stringFlag(parsed.flags, "audit") ?? DEFAULT_AUDIT_PATH);
    const store = new JsonlAuditStore(auditPath);
    const limitRaw = stringFlag(parsed.flags, "limit");
    const limit = limitRaw ? Math.max(1, Number.parseInt(limitRaw, 10) || 50) : 50;
    const actionRaw = stringFlag(parsed.flags, "action") as
      | AuditRecord["finalAction"]
      | undefined;

    const records = store.query({
      tool: stringFlag(parsed.flags, "tool"),
      action: actionRaw,
      limit,
    });

    const format = stringFlag(parsed.flags, "format") ?? "table";
    if (format === "json") {
      process.stdout.write(`${JSON.stringify(records, null, 2)}\n`);
    } else if (format === "csv") {
      process.stdout.write(`${exportAuditCsv(records)}\n`);
    } else {
      process.stdout.write(`${formatAuditTable(records)}\n`);
    }
    return;
  }

  if (parsed.command === "start") {
    const upstreamCmd = parsed.upstream[0];
    if (!upstreamCmd) {
      process.stderr.write(
        "[agent-gate] Missing upstream MCP server command after `--`.\n" +
          "Example: agent-gate start --policy policy.yaml -- npx @modelcontextprotocol/server-filesystem /tmp\n"
      );
      process.exitCode = 1;
      return;
    }

    const policyPath = resolve(stringFlag(parsed.flags, "policy") ?? DEFAULT_POLICY_PATH);
    const config = loadPolicyFile(policyPath);
    const engine = new PolicyEngine(config);
    const auditPath = resolve(stringFlag(parsed.flags, "audit") ?? DEFAULT_AUDIT_PATH);
    const auditStore = new JsonlAuditStore(auditPath, config.redact_keys);
    const serverName = stringFlag(parsed.flags, "server") ?? upstreamCmd;
    const slackWebhookUrl =
      stringFlag(parsed.flags, "slack-webhook") ?? process.env.AGENT_GATE_SLACK_WEBHOOK;

    const onAsk = createApprovalHandler({
      redactKeys: config.redact_keys,
      slackWebhookUrl,
      enableTerminalPrompt: parsed.flags["no-prompt"] !== true,
    });

    process.stderr.write(
      `[agent-gate] Protecting "${serverName}" (${config.rules.length} rules, default=${config.defaults.action})\n`
    );

    const proxy = new McpProxy({
      serverName,
      command: upstreamCmd,
      args: parsed.upstream.slice(1),
      policy: engine,
      onAsk,
      onDecision: (event) => auditStore.record(event),
    });

    const exitCode = await proxy.start();
    process.exitCode = exitCode;
    return;
  }

  process.stderr.write(`[agent-gate] Unknown command: ${parsed.command}\n`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  process.stderr.write(
    `[agent-gate] Error: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exitCode = 1;
});

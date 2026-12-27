# agent-gate

**Drop-in local MCP firewall, spend cap, and human-in-the-loop approval proxy for AI agents.**

![License: Apache-2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)
![Node: >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)
![Zero Native Deps](https://img.shields.io/badge/native%20deps-none-success.svg)
[![npm](https://img.shields.io/npm/v/@vivekabhyam/agent-gate)](https://www.npmjs.com/package/@vivekabhyam/agent-gate)

Stop runaway agent loops, accidental `DROP TABLE` queries, and surprise API bills **before they execute**—without modifying a single line of your MCP server.

---

## Why `agent-gate`?

- **Fail-closed by default:** Unknown tools, malformed policies, and approval timeouts are never silently allowed.
- **Zero native dependencies:** Pure TypeScript/ESM with append-only JSONL audit logs—`npm install` works identically on macOS, Linux, and Windows (no C++ compilers needed).
- **Pure MCP transport:** Diagnostics and terminal approvals never touch `stdout`, keeping JSON-RPC 2.0 streams clean for Claude Desktop, Cursor, and custom agents.
- **Secret & PII redaction built in:** Strips configured sensitive keys plus inline `Bearer`, `Basic`, OpenAI (`sk-`), GitHub (`ghp_`), AWS (`AKIA`), and Slack (`xox*`) tokens before writing logs or sending alerts.
- **Budget & rate guardrails:** Rolling per-minute rate limits and UTC-daily USD spend caps stop runaway loops fast.

---

## 30-Second Quickstart

```bash
npm install
npm run build

# 1. Generate a starter policy.yaml
node dist/cli.js init

# 2. Validate your policy
node dist/cli.js check --policy policy.yaml

# 3. Try it safely against the included mock destructive MCP server
node dist/cli.js start --policy policy.yaml --server mock -- node examples/mock-mcp-server.mjs

# 4. Inspect or export redacted audit logs
node dist/cli.js logs --limit 20
node dist/cli.js logs --action denied --format csv > audit.csv
```

Once published to npm, replace `node dist/cli.js` with `npx @vivekabhyam/agent-gate`.

---

## Drop-in Client Configs

Copy-paste configs live in `examples/`:

- **Claude Desktop:** `examples/claude_desktop_config.json`
- **Cursor:** `examples/cursor_mcp.json`

Example wrapper:

```json
{
  "mcpServers": {
    "postgres-protected": {
      "command": "npx",
      "args": [
        "-y", "@vivekabhyam/agent-gate", "start",
        "--policy", "/ABSOLUTE/PATH/TO/policy.yaml",
        "--server", "postgres",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres",
        "postgresql://user:pass@localhost/mydb"
      ]
    }
  }
}
```

---

## Example `policy.yaml`

Evaluation order is **first-match-wins**. Use `match_args` to anchor regexes to specific argument fields (like `sql` or `to`), or `match_arg` to scan all JSON-serialized arguments. Leading `(?i)` flags are supported.

```yaml
version: 1

defaults:
  action: ask          # allow | deny | ask
  timeout_seconds: 60  # auto-deny if human approval times out

budgets:
  daily_usd_limit: 25.00
  max_calls_per_minute: 30

rules:
  - name: block-destructive-sql
    tool: "postgres.query"
    match_args:
      sql: "(?i)\\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE)\\b"
    action: deny
    reason: "Destructive SQL statements are blocked by policy."

  - name: allow-readonly-sql
    tool: "postgres.query"
    match_args:
      sql: "(?i)^\\s*(SELECT|EXPLAIN|SHOW)\\b"
    action: allow
    estimated_cost_usd: 0.01

  - name: approve-stripe-writes
    tool: "stripe.*"
    action: ask
    estimated_cost_usd: 0.05
    reason: "Payment API calls require explicit human approval."
```

---

## CLI Commands

| Command | Purpose |
| --- | --- |
| `agent-gate init [--policy path] [--force]` | Create a starter `policy.yaml` |
| `agent-gate check [--policy path]` | Validate policy YAML & regexes (great for CI) |
| `agent-gate start [options] -- <cmd> [args...]` | Wrap any stdio MCP server with policy checks, approvals & audit logs |
| `agent-gate logs [--tool x] [--action y] [--format table\|json\|csv]` | Filter and export redacted audit logs |

**`start` flags:** `--policy`, `--server`, `--audit`, `--slack-webhook` (or `AGENT_GATE_SLACK_WEBHOOK`), `--no-prompt` (headless/CI mode—auto-denies flagged calls).

---

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

GitHub Actions (`.github/workflows/ci.yml`) automatically verifies Node 20 and Node 22 on every push and PR.

---

## Roadmap

- **Open-source core (Apache-2.0, free forever):** Local stdio proxy, YAML policy engine, rate/budget caps, TTY approvals, Slack webhook alerts, secret redaction, JSONL audit logs, CSV export.
- **Future Team / Cloud layer (commercial):** Hosted dashboard, one-click Slack/email approval callbacks, SSO/SAML, team RBAC, tamper-evident compliance exports, anomaly alerts.

## Need help wiring this up for your team?

Using internal MCP servers and want custom policy rules, Slack approval workflows, or a quick deployment? Open an issue on [GitHub](https://github.com/Vivekabhyam/agent-gate/issues) to get in touch.

## License

Apache-2.0

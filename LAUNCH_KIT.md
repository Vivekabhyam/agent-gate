# agent-gate Launch Kit (v0.1.0)

Everything you need to publish, demo, and share `agent-gate` for **$0 upfront**.

---

## 1. Verify locally (2 minutes)

```bash
unzip agent-gate-v0.1.0.zip
cd agent-gate
npm install
npm run typecheck
npm run build
npm test
```

Verify the mock MCP server end-to-end:

```bash
node dist/cli.js init
node dist/cli.js check
```

---

## 2. Push to GitHub (free)

1. Create a new **public** repo on GitHub named `agent-gate` (leave README/license unchecked).
2. Run:

```bash
git init
git add .
git commit -m "feat: initial release of agent-gate v0.1.0"
git branch -M main
git remote add origin https://github.com/Vivekabhyam/agent-gate.git
git push -u origin main
```

GitHub Actions CI will automatically run typecheck, build, and tests on Node 20 & 22.

---

## 3. Publish to npm (free)

> **Tip:** Check if `agent-gate` is already taken on npm (`npm view agent-gate`). If it is, update `"name"` in `package.json` to `@your-username/agent-gate` or a unique name.

```bash
npm login
npm publish --access public
```

Now anyone can run `npx @vivekabhyam/agent-gate init` and `npx @vivekabhyam/agent-gate start ...` with zero manual cloning.

---

## 4. Record a 60-second demo GIF/video

Show real proof in one screen recording (use Screen Studio, OBS, or `vhs`/asciinema):

1. **0–10s:** Show `policy.yaml` blocking `DROP TABLE` and requiring approval for `stripe.*`.
2. **10–30s:** Start `agent-gate` wrapping `examples/mock-mcp-server.mjs` and send a `SELECT` query (passes immediately) followed by a `DROP TABLE` call (blocked instantly with `[agent-gate] Blocked:`).
3. **30–45s:** Send a `stripe.create_charge` call—show the TTY `[y/N]` prompt appearing and denying it cleanly.
4. **45–60s:** Run `node dist/cli.js logs` showing redacted audit logs + `logs --format csv`.

Embed the GIF right at the top of `README.md`.

---

## 5. Launch post drafts

### Show HN / Hacker News
**Title:** `Show HN: agent-gate – Local MCP firewall, spend cap, and human approval proxy`

**Body:**
> I built an open-source, zero-native-dependency stdio proxy that sits between AI agents (Claude Desktop, Cursor, custom MCP clients) and any MCP server.
>
> Instead of modifying your MCP servers, you wrap them in `npx @vivekabhyam/agent-gate start --policy policy.yaml -- <server-cmd>`. It intercepts `tools/call` requests, enforces glob + regex YAML rules (like blocking `DROP`/`DELETE` or capping daily spend), pauses flagged calls for terminal `[y/N]` approval (with auto-deny timeout + optional Slack alerts), and writes secret-redacted JSONL audit logs you can export to CSV.
>
> All diagnostics stay off `stdout` so JSON-RPC stays clean, and it fails closed on errors or timeouts. Apache-2.0 licensed—would love feedback on rule patterns and workflows you'd want supported next!

### X / LinkedIn / dev.to short post
> Built **agent-gate** — an open-source local firewall for MCP agents.
>
> One YAML file to:
> - Block destructive SQL (`DROP`, `DELETE`, `TRUNCATE`)
> - Pause `stripe.*` or outbound emails for `[y/N]` approval
> - Cap daily spend & calls/min
> - Log every call with automatic secret/PII redaction
>
> Zero native deps. Fails closed. Apache-2.0.
> Repo: https://github.com/Vivekabhyam/agent-gate

---

## 6. Path to revenue (keep core free)

Once teams adopt the CLI and start opening GitHub issues, monetize **operations & compliance**:

- **Self-hosted CLI (Free, Apache-2.0):** Local proxy, YAML rules, TTY approvals, Slack webhook alerts, JSONL logs, CSV export.
- **Team / Cloud tier ($49–$199/mo):** Hosted dashboard, one-click Slack/email approval callbacks, SSO/SAML, team RBAC, tamper-evident compliance logs, anomaly alerts.
- **Fastest first dollar:** Offer a fixed-price setup/custom-policy package to startups deploying internal AI agents.

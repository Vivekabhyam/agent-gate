import { describe, expect, it } from "vitest";
import {
  PolicyEngine,
  compilePolicyRegex,
  globToRegExp,
  parsePolicyYaml,
} from "../src/policy.js";
import type { ToolCallContext } from "../src/types.js";

function makeCtx(
  toolName: string,
  args: Record<string, unknown> = {},
  options: { serverName?: string; timestamp?: Date } = {}
): ToolCallContext {
  return {
    requestId: 1,
    serverName: options.serverName ?? "default",
    toolName,
    arguments: args,
    timestamp: options.timestamp ?? new Date("2026-12-23T10:00:00.000Z"),
  };
}

describe("globToRegExp", () => {
  it("matches wildcards and escapes regex metacharacters", () => {
    expect(globToRegExp("stripe.*").test("stripe.create_charge")).toBe(true);
    expect(globToRegExp("stripe.*").test("stripexcreate_charge")).toBe(false);
    expect(globToRegExp("fs.delete*").test("fs.delete_file")).toBe(true);
    expect(globToRegExp("postgres.query").test("postgresXquery")).toBe(false);
  });
});

describe("compilePolicyRegex", () => {
  it("supports leading (?i) case-insensitive flag", () => {
    const re = compilePolicyRegex("(?i)\\b(DROP|DELETE)\\b");
    expect(re.test("drop table users")).toBe(true);
    expect(re.test("DELETE FROM orders")).toBe(true);
    expect(re.test("SELECT * FROM users")).toBe(false);
  });
});

describe("parsePolicyYaml", () => {
  it("parses valid YAML and applies defaults", () => {
    const config = parsePolicyYaml(`
version: 1
rules:
  - tool: "stripe.*"
    action: ask
`);
    expect(config.defaults.action).toBe("ask");
    expect(config.defaults.timeout_seconds).toBe(60);
    expect(config.rules).toHaveLength(1);
  });

  it("rejects invalid actions with readable error message", () => {
    expect(() =>
      parsePolicyYaml(`
version: 1
rules:
  - tool: "stripe.*"
    action: maybe
`)
    ).toThrow(/Invalid agent-gate policy configuration/);
  });

  it("rejects invalid regex patterns at load time", () => {
    expect(() =>
      parsePolicyYaml(`
version: 1
rules:
  - name: bad-regex
    tool: "postgres.query"
    match_arg: "[unclosed"
    action: deny
`)
    ).toThrow(/Invalid match_arg regex in rule "bad-regex"/);
  });
});

describe("PolicyEngine", () => {
  it("blocks destructive SQL and allows SELECT queries (first-match-wins)", () => {
    const engine = new PolicyEngine(
      parsePolicyYaml(`
version: 1
defaults:
  action: ask
rules:
  - name: block-sql
    tool: "postgres.query"
    match_args:
      sql: "(?i)\\\\b(DROP|DELETE|TRUNCATE)\\\\b"
    action: deny
    reason: "Destructive SQL blocked."
  - name: allow-select
    tool: "postgres.query"
    match_args:
      sql: "(?i)^\\\\s*SELECT\\\\b"
    action: allow
`)
    );

    const drop = engine.evaluate(
      makeCtx("postgres.query", { sql: "DROP TABLE users;" })
    );
    expect(drop.action).toBe("deny");
    expect(drop.matchedRule).toBe("block-sql");

    const select = engine.evaluate(
      makeCtx("postgres.query", { sql: "SELECT id FROM users LIMIT 10;" })
    );
    expect(select.action).toBe("allow");
    expect(select.matchedRule).toBe("allow-select");
  });

  it("supports field-level match_args rules", () => {
    const engine = new PolicyEngine(
      parsePolicyYaml(`
version: 1
rules:
  - name: block-external-email
    tool: "email.send"
    match_args:
      to: "@(?!company\\\\.com$).+"
    action: ask
`)
    );

    const internal = engine.evaluate(
      makeCtx("email.send", { to: "alice@company.com" })
    );
    expect(internal.matchedRule).toBeUndefined();

    const external = engine.evaluate(
      makeCtx("email.send", { to: "someone@external.io" })
    );
    expect(external.matchedRule).toBe("block-external-email");
    expect(external.action).toBe("ask");
  });

  it("enforces daily USD budget caps and resets at UTC midnight", () => {
    const engine = new PolicyEngine(
      parsePolicyYaml(`
version: 1
budgets:
  daily_usd_limit: 0.10
rules:
  - name: paid-call
    tool: "api.charge"
    action: allow
    estimated_cost_usd: 0.06
`)
    );

    const day1 = new Date("2026-12-23T12:00:00.000Z");
    const first = engine.evaluate(makeCtx("api.charge", {}, { timestamp: day1 }));
    expect(first.action).toBe("allow");
    engine.recordExecution(first, day1);

    const second = engine.evaluate(makeCtx("api.charge", {}, { timestamp: day1 }));
    expect(second.action).toBe("deny");
    expect(second.budgetExceeded).toBe(true);

    const day2 = new Date("2026-12-24T00:05:00.000Z");
    const reset = engine.evaluate(makeCtx("api.charge", {}, { timestamp: day2 }));
    expect(reset.action).toBe("allow");
  });

  it("enforces rolling per-minute rate limits", () => {
    const engine = new PolicyEngine(
      parsePolicyYaml(`
version: 1
budgets:
  max_calls_per_minute: 2
rules:
  - tool: "search.*"
    action: allow
`)
    );

    const t0 = new Date("2026-12-23T10:00:00.000Z");
    const d1 = engine.evaluate(makeCtx("search.web", {}, { timestamp: t0 }));
    expect(d1.action).toBe("allow");
    engine.recordExecution(d1, t0);

    const t1 = new Date("2026-12-23T10:00:20.000Z");
    const d2 = engine.evaluate(makeCtx("search.web", {}, { timestamp: t1 }));
    expect(d2.action).toBe("allow");
    engine.recordExecution(d2, t1);

    const t2 = new Date("2026-12-23T10:00:40.000Z");
    const blocked = engine.evaluate(makeCtx("search.web", {}, { timestamp: t2 }));
    expect(blocked.action).toBe("deny");
    expect(blocked.rateLimited).toBe(true);

    const t3 = new Date("2026-12-23T10:01:05.000Z");
    const recovered = engine.evaluate(makeCtx("search.web", {}, { timestamp: t3 }));
    expect(recovered.action).toBe("allow");
  });

  it("fails closed when no rule matches", () => {
    const engine = new PolicyEngine(parsePolicyYaml("version: 1\nrules: []\n"));
    const decision = engine.evaluate(makeCtx("unknown.tool"));
    expect(decision.action).toBe("ask");
  });
});

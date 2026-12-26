import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { JsonlAuditStore, exportAuditCsv, formatAuditTable } from "../src/audit.js";
import { redactString, redactValue } from "../src/redact.js";
import type { DecisionEvent } from "../src/types.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("redactString & redactValue", () => {
  it("redacts sensitive keys deeply and scrubs inline tokens", () => {
    const input = {
      sql: "SELECT 1",
      api_key: "super-secret-value",
      nested: {
        Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef",
        note: "leaked sk-1234567890abcdef1234 in text",
      },
    };

    const result = redactValue(input, ["api_key", "authorization"]) as Record<string, unknown>;
    expect(result.sql).toBe("SELECT 1");
    expect(result.api_key).toBe("[REDACTED]");
    const nested = result.nested as Record<string, unknown>;
    expect(nested.Authorization).toBe("[REDACTED]");
    expect(nested.note).toBe("leaked [REDACTED] in text");
  });

  it("handles circular references safely", () => {
    const obj: Record<string, unknown> = { ok: true };
    obj.self = obj;
    const redacted = redactValue(obj, []) as Record<string, unknown>;
    expect(redacted.self).toBe("[Circular]");
  });

  it("scrubs GitHub and AWS inline keys", () => {
    expect(redactString("token ghp_1234567890abcdefghij1234")).toBe("token [REDACTED]");
    expect(redactString("key AKIAIOSFODNN7EXAMPLE")).toBe("key [REDACTED]");
  });
});

describe("JsonlAuditStore", () => {
  it("records redacted events, filters queries, and exports CSV/table", () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-gate-test-"));
    tempDirs.push(dir);
    const auditFile = join(dir, "audit.jsonl");

    const store = new JsonlAuditStore(auditFile, ["api_key"]);
    const baseEvent: DecisionEvent = {
      ctx: {
        requestId: 42,
        serverName: "postgres",
        toolName: "postgres.query",
        arguments: { sql: "DROP TABLE users", api_key: "secret123" },
        timestamp: new Date("2026-12-24T08:00:00.000Z"),
      },
      decision: {
        action: "deny",
        matchedRule: "block-destructive-sql",
        reason: "Destructive SQL statements are blocked by policy.",
        estimatedCostUsd: 0,
      },
      finalAction: "denied",
      durationMs: 3,
    };

    store.record(baseEvent);
    store.record({
      ...baseEvent,
      ctx: { ...baseEvent.ctx, requestId: 43, toolName: "crm.get_customer", arguments: { id: "c1" } },
      decision: { action: "allow", matchedRule: "allow-read-tools", reason: "Allowed.", estimatedCostUsd: 0.005 },
      finalAction: "allowed",
    });

    const all = store.query();
    expect(all).toHaveLength(2);
    expect((all[0]?.arguments as Record<string, unknown>).api_key).toBe("[REDACTED]");

    const denied = store.query({ action: "denied" });
    expect(denied).toHaveLength(1);
    expect(denied[0]?.toolName).toBe("postgres.query");

    const csv = exportAuditCsv(denied);
    expect(csv).toContain("timestamp,serverName,toolName");
    expect(csv).toContain("block-destructive-sql");
    expect(csv).not.toContain("secret123");

    const table = formatAuditTable(denied);
    expect(table).toContain("DENIED");
    expect(table).toContain("postgres:postgres.query");
  });
});

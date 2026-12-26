import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { redactValue } from "./redact.js";
import type { DecisionEvent } from "./types.js";

export interface AuditRecord {
  timestamp: string;
  requestId: string | number;
  serverName: string;
  toolName: string;
  arguments: unknown;
  policyAction: "allow" | "deny" | "ask";
  finalAction: DecisionEvent["finalAction"];
  matchedRule: string | null;
  reason: string;
  estimatedCostUsd: number;
  approver: string | null;
  durationMs: number;
  error: string | null;
}

export interface AuditQuery {
  tool?: string;
  action?: AuditRecord["finalAction"];
  server?: string;
  limit?: number;
}

export interface AuditStore {
  record(event: DecisionEvent): void;
  query(filter?: AuditQuery): AuditRecord[];
}

export const DEFAULT_AUDIT_PATH = ".agent-gate/audit.jsonl";

/**
 * Zero-native-dependency append-only JSONL audit store.
 * Works identically across Windows, macOS, and Linux without C++ build tools.
 * Implements `AuditStore` so a SQLite/Postgres backend can drop in cleanly later.
 */
export class JsonlAuditStore implements AuditStore {
  readonly filePath: string;
  private readonly redactKeys: ReadonlyArray<string>;

  constructor(
    filePath: string = DEFAULT_AUDIT_PATH,
    redactKeys: ReadonlyArray<string> = []
  ) {
    this.filePath = filePath;
    this.redactKeys = redactKeys;
  }

  record(event: DecisionEvent): void {
    const dir = dirname(this.filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }

    const entry: AuditRecord = {
      timestamp: event.ctx.timestamp.toISOString(),
      requestId: event.ctx.requestId,
      serverName: event.ctx.serverName,
      toolName: event.ctx.toolName,
      arguments: redactValue(event.ctx.arguments, this.redactKeys),
      policyAction: event.decision.action,
      finalAction: event.finalAction,
      matchedRule: event.decision.matchedRule ?? null,
      reason: event.decision.reason,
      estimatedCostUsd: event.decision.estimatedCostUsd,
      approver: event.approver ?? null,
      durationMs: event.durationMs,
      error: event.error ?? null,
    };

    appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
  }

  query(filter: AuditQuery = {}): AuditRecord[] {
    if (!existsSync(this.filePath)) {
      return [];
    }

    const lines = readFileSync(this.filePath, "utf8").split(/\r?\n/);
    const records: AuditRecord[] = [];

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as AuditRecord;
        if (filter.tool && !parsed.toolName.includes(filter.tool)) continue;
        if (filter.action && parsed.finalAction !== filter.action) continue;
        if (filter.server && parsed.serverName !== filter.server) continue;
        records.push(parsed);
      } catch {
        // Skip corrupted line rather than failing log inspection.
      }
    }

    const limit = filter.limit ?? 50;
    return records.slice(-limit);
  }
}

/**
 * Exports audit records as RFC-4180 CSV for compliance reviews and spreadsheets.
 */
export function exportAuditCsv(records: ReadonlyArray<AuditRecord>): string {
  const header = [
    "timestamp",
    "serverName",
    "toolName",
    "policyAction",
    "finalAction",
    "matchedRule",
    "estimatedCostUsd",
    "approver",
    "durationMs",
    "reason",
    "arguments",
  ];

  const rows = records.map((r) =>
    [
      r.timestamp,
      r.serverName,
      r.toolName,
      r.policyAction,
      r.finalAction,
      r.matchedRule ?? "",
      r.estimatedCostUsd.toFixed(4),
      r.approver ?? "",
      String(r.durationMs),
      r.reason,
      JSON.stringify(r.arguments),
    ]
      .map(csvEscape)
      .join(",")
  );

  return [header.join(","), ...rows].join("\n");
}

/**
 * Renders audit records into a compact terminal summary.
 */
export function formatAuditTable(records: ReadonlyArray<AuditRecord>): string {
  if (records.length === 0) {
    return "No audit events recorded yet.";
  }

  return records
    .map((r) => {
      const status = r.finalAction.toUpperCase().padEnd(15);
      const cost = r.estimatedCostUsd > 0 ? ` $${r.estimatedCostUsd.toFixed(3)}` : "";
      const rule = r.matchedRule ? ` [${r.matchedRule}]` : "";
      return `${r.timestamp}  ${status}  ${r.serverName}:${r.toolName}${rule}${cost}`;
    })
    .join("\n");
}

function csvEscape(value: string): string {
  if (value.includes(",") || value.includes('"') || value.includes("\n")) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

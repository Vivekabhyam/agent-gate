import { z } from "zod";

export const PolicyActionSchema = z.enum(["allow", "deny", "ask"]);
export type PolicyAction = z.infer<typeof PolicyActionSchema>;

export const PolicyRuleSchema = z.object({
  /** Human-readable identifier for audit logs and approval prompts. */
  name: z.string().min(1).optional(),
  /** Optional MCP server name pattern (glob supporting `*`). */
  server: z.string().min(1).optional(),
  /** MCP tool name pattern (glob supporting `*`, e.g. `"stripe.*"`, `"postgres.query"`). */
  tool: z.string().min(1),
  /** Optional regex tested against JSON-serialized tool arguments (supports `(?i)`). */
  match_arg: z.string().min(1).optional(),
  /** Optional field-level regex map: key is argument name, value is regex pattern. */
  match_args: z.record(z.string().min(1), z.string().min(1)).optional(),
  /** Decision when this rule matches. */
  action: PolicyActionSchema,
  /** Optional estimated USD cost recorded against the daily budget cap when allowed. */
  estimated_cost_usd: z.number().nonnegative().optional(),
  /** Optional per-rule max calls per rolling 60-second window. */
  max_calls_per_minute: z.number().int().positive().optional(),
  /** Explanation shown to the agent/approver and written to audit logs. */
  reason: z.string().min(1).optional(),
});

export type PolicyRule = z.infer<typeof PolicyRuleSchema>;

export const PolicyConfigSchema = z.object({
  version: z.literal(1).default(1),
  defaults: z
    .object({
      action: PolicyActionSchema.default("ask"),
      timeout_seconds: z.number().int().positive().max(3600).default(60),
    })
    .default({ action: "ask", timeout_seconds: 60 }),
  budgets: z
    .object({
      daily_usd_limit: z.number().nonnegative().optional(),
      max_calls_per_minute: z.number().int().positive().optional(),
    })
    .default({}),
  redact_keys: z
    .array(z.string().min(1))
    .default([
      "api_key",
      "apiKey",
      "authorization",
      "password",
      "secret",
      "token",
      "ssn",
      "card_number",
    ]),
  rules: z.array(PolicyRuleSchema).default([]),
});

export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;

export interface ToolCallContext {
  requestId: string | number;
  serverName: string;
  toolName: string;
  arguments: Record<string, unknown>;
  timestamp: Date;
}

export interface PolicyDecision {
  action: PolicyAction;
  reason: string;
  matchedRule?: string;
  estimatedCostUsd: number;
  budgetExceeded?: boolean;
  rateLimited?: boolean;
}

export interface ApprovalResult {
  approved: boolean;
  approver?: string;
  reason?: string;
  timedOut?: boolean;
}

export type ApprovalHandler = (
  ctx: ToolCallContext,
  decision: PolicyDecision,
  timeoutMs: number
) => Promise<ApprovalResult>;

export interface DecisionEvent {
  ctx: ToolCallContext;
  decision: PolicyDecision;
  finalAction: "allowed" | "denied" | "approved" | "approval_denied" | "timeout";
  approver?: string;
  durationMs: number;
  error?: string;
}

export type DecisionLogger = (event: DecisionEvent) => void | Promise<void>;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

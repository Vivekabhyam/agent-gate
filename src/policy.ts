import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";
import {
  PolicyConfig,
  PolicyConfigSchema,
  PolicyDecision,
  PolicyRule,
  ToolCallContext,
} from "./types.js";

/**
 * Converts a glob pattern containing `*` into a case-sensitive RegExp.
 * Escapes all other regex metacharacters safely.
 */
export function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^${escaped.replace(/\*/g, ".*")}$`);
}

/**
 * Compiles a YAML regex pattern into a JS RegExp.
 * Supports leading `(?i)` inline flag commonly used in YAML/Go/Python policies.
 */
export function compilePolicyRegex(pattern: string): RegExp {
  let flags = "";
  let source = pattern;
  if (source.startsWith("(?i)")) {
    flags += "i";
    source = source.slice(4);
  }
  return new RegExp(source, flags);
}

/**
 * Parses and validates raw YAML policy text into a strictly typed PolicyConfig.
 * Throws a readable Error with exact field paths when validation fails.
 */
export function parsePolicyYaml(yamlContent: string): PolicyConfig {
  const raw: unknown = parseYaml(yamlContent);
  const parsed = PolicyConfigSchema.safeParse(raw ?? {});

  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `  - ${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("\n");
    throw new Error(`Invalid agent-gate policy configuration:\n${details}`);
  }

  // Pre-validate every regex at load time so bad rules fail fast at startup.
  for (const [idx, rule] of parsed.data.rules.entries()) {
    const label = rule.name ?? `rules[${idx}]`;
    if (rule.match_arg) {
      try {
        compilePolicyRegex(rule.match_arg);
      } catch (err) {
        throw new Error(
          `Invalid match_arg regex in rule "${label}": ${err instanceof Error ? err.message : String(err)}`
        );
      }
    }
    if (rule.match_args) {
      for (const [key, pattern] of Object.entries(rule.match_args)) {
        try {
          compilePolicyRegex(pattern);
        } catch (err) {
          throw new Error(
            `Invalid match_args.${key} regex in rule "${label}": ${err instanceof Error ? err.message : String(err)}`
          );
        }
      }
    }
  }

  return parsed.data;
}

/**
 * Loads and validates a policy YAML file from disk.
 */
export function loadPolicyFile(filePath: string): PolicyConfig {
  const content = readFileSync(filePath, "utf8");
  return parsePolicyYaml(content);
}

interface CompiledRule {
  rule: PolicyRule;
  label: string;
  serverRegex?: RegExp;
  toolRegex: RegExp;
  matchArgRegex?: RegExp;
  matchArgsRegexes?: Array<[string, RegExp]>;
}

/**
 * Stateful policy evaluator enforcing rules, rolling rate limits, and daily USD spend caps.
 * Always fails closed if an unexpected error occurs during evaluation.
 */
export class PolicyEngine {
  readonly config: PolicyConfig;
  private readonly compiledRules: CompiledRule[];
  private readonly globalTimestamps: number[] = [];
  private readonly ruleTimestamps = new Map<string, number[]>();
  private currentUtcDay: string;
  private spentTodayUsd = 0;

  constructor(config: PolicyConfig) {
    this.config = config;
    this.currentUtcDay = utcDayKey(new Date());
    this.compiledRules = config.rules.map((rule, idx) => ({
      rule,
      label: rule.name ?? `rule#${idx + 1}(${rule.tool})`,
      serverRegex: rule.server ? globToRegExp(rule.server) : undefined,
      toolRegex: globToRegExp(rule.tool),
      matchArgRegex: rule.match_arg ? compilePolicyRegex(rule.match_arg) : undefined,
      matchArgsRegexes: rule.match_args
        ? Object.entries(rule.match_args).map(([k, p]) => [k, compilePolicyRegex(p)])
        : undefined,
    }));
  }

  getTimeoutMs(): number {
    return this.config.defaults.timeout_seconds * 1000;
  }

  getSpentTodayUsd(now: Date = new Date()): number {
    this.rollDayIfNeeded(now);
    return Number(this.spentTodayUsd.toFixed(6));
  }

  /**
   * Evaluates a tool call without consuming budget or rate quota.
   * Call `recordExecution()` once the call is allowed/approved.
   */
  evaluate(ctx: ToolCallContext): PolicyDecision {
    try {
      const now = ctx.timestamp;
      this.rollDayIfNeeded(now);

      // 1. Global rate limit check
      if (this.config.budgets.max_calls_per_minute !== undefined) {
        this.pruneWindow(this.globalTimestamps, now.getTime());
        if (this.globalTimestamps.length >= this.config.budgets.max_calls_per_minute) {
          return {
            action: "deny",
            reason: `Global rate limit exceeded (${this.config.budgets.max_calls_per_minute} calls/min).`,
            estimatedCostUsd: 0,
            rateLimited: true,
          };
        }
      }

      // 2. First-match-wins rule lookup
      const serializedArgs = safeStringify(ctx.arguments);
      let matched: CompiledRule | undefined;

      for (const compiled of this.compiledRules) {
        if (compiled.serverRegex && !compiled.serverRegex.test(ctx.serverName)) {
          continue;
        }
        if (!compiled.toolRegex.test(ctx.toolName)) {
          continue;
        }
        if (compiled.matchArgRegex && !compiled.matchArgRegex.test(serializedArgs)) {
          continue;
        }
        if (compiled.matchArgsRegexes) {
          const allFieldsMatch = compiled.matchArgsRegexes.every(([field, regex]) => {
            const val = ctx.arguments[field];
            if (val === undefined) return false;
            return regex.test(typeof val === "string" ? val : safeStringify(val));
          });
          if (!allFieldsMatch) continue;
        }
        matched = compiled;
        break;
      }

      const estimatedCostUsd = matched?.rule.estimated_cost_usd ?? 0;

      // 3. Per-rule rate limit check
      if (matched?.rule.max_calls_per_minute !== undefined) {
        const list = this.ruleTimestamps.get(matched.label) ?? [];
        this.pruneWindow(list, now.getTime());
        this.ruleTimestamps.set(matched.label, list);
        if (list.length >= matched.rule.max_calls_per_minute) {
          return {
            action: "deny",
            matchedRule: matched.label,
            reason: `Rate limit exceeded for rule "${matched.label}" (${matched.rule.max_calls_per_minute} calls/min).`,
            estimatedCostUsd,
            rateLimited: true,
          };
        }
      }

      // 4. Daily USD budget cap (only enforced for calls that could execute)
      const baseAction = matched?.rule.action ?? this.config.defaults.action;
      if (
        baseAction !== "deny" &&
        this.config.budgets.daily_usd_limit !== undefined &&
        this.spentTodayUsd + estimatedCostUsd > this.config.budgets.daily_usd_limit
      ) {
        return {
          action: "deny",
          matchedRule: matched?.label,
          reason: `Daily budget cap exceeded (spent $${this.spentTodayUsd.toFixed(2)}, limit $${this.config.budgets.daily_usd_limit.toFixed(2)}).`,
          estimatedCostUsd,
          budgetExceeded: true,
        };
      }

      return {
        action: baseAction,
        matchedRule: matched?.label,
        reason:
          matched?.rule.reason ??
          (matched
            ? `Matched rule "${matched.label}" (${baseAction}).`
            : `No rule matched; applied default policy (${baseAction}).`),
        estimatedCostUsd,
      };
    } catch (err) {
      // Fail-closed guarantee: never silently allow a call on error.
      return {
        action: "deny",
        reason: `Policy evaluation error (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
        estimatedCostUsd: 0,
      };
    }
  }

  /**
   * Records an allowed/approved execution against rolling rate windows and daily USD spend.
   */
  recordExecution(decision: PolicyDecision, now: Date = new Date()): void {
    this.rollDayIfNeeded(now);
    const ms = now.getTime();
    this.globalTimestamps.push(ms);
    if (decision.matchedRule) {
      const list = this.ruleTimestamps.get(decision.matchedRule) ?? [];
      list.push(ms);
      this.ruleTimestamps.set(decision.matchedRule, list);
    }
    this.spentTodayUsd += decision.estimatedCostUsd;
  }

  private rollDayIfNeeded(now: Date): void {
    const key = utcDayKey(now);
    if (key !== this.currentUtcDay) {
      this.currentUtcDay = key;
      this.spentTodayUsd = 0;
    }
  }

  private pruneWindow(timestamps: number[], nowMs: number): void {
    const cutoff = nowMs - 60_000;
    while (timestamps.length > 0 && (timestamps[0] ?? 0) < cutoff) {
      timestamps.shift();
    }
  }
}

function utcDayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

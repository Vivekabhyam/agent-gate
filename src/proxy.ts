import { spawn, ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";
import { Readable, Writable } from "node:stream";
import { PolicyEngine } from "./policy.js";
import {
  ApprovalHandler,
  ApprovalResult,
  DecisionLogger,
  JsonRpcRequest,
  JsonRpcResponse,
  ToolCallContext,
} from "./types.js";

export interface McpProxyOptions {
  /** Logical server name used in policy rules and audit logs. */
  serverName: string;
  /** Upstream MCP server executable (e.g. "npx", "node", "python3"). */
  command: string;
  /** Arguments passed to the upstream MCP server command. */
  args: string[];
  /** Optional environment overrides passed to the upstream MCP server. */
  env?: NodeJS.ProcessEnv;
  /** Policy engine instance enforcing allow/deny/ask rules and budget caps. */
  policy: PolicyEngine;
  /**
   * Optional human-in-the-loop approval handler for `ask` decisions.
   * Defaults to fail-closed deny until terminal/Slack approvals are attached.
   */
  onAsk?: ApprovalHandler;
  /** Optional audit logging callback invoked for every intercepted tool call. */
  onDecision?: DecisionLogger;
  /** Streams default to process.stdin / process.stdout / process.stderr. */
  input?: Readable;
  output?: Writable;
  errorOutput?: Writable;
}

const defaultDenyAskHandler: ApprovalHandler = async () => ({
  approved: false,
  reason: "No interactive approval handler configured (fail-closed).",
});

/**
 * Wraps an approval handler with a hard timeout that automatically denies on expiry.
 */
async function runApprovalWithTimeout(
  handler: ApprovalHandler,
  ctx: ToolCallContext,
  decision: Parameters<ApprovalHandler>[1],
  timeoutMs: number
): Promise<ApprovalResult> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      handler(ctx, decision, timeoutMs),
      new Promise<ApprovalResult>((resolve) => {
        timer = setTimeout(() => {
          resolve({
            approved: false,
            timedOut: true,
            reason: `Approval timed out after ${Math.round(timeoutMs / 1000)}s (auto-denied).`,
          });
        }, timeoutMs);
      }),
    ]);
  } catch (err) {
    return {
      approved: false,
      reason: `Approval handler error (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Builds an MCP-compliant tool error response so AI agents see why a call was blocked
 * cleanly without crashing the JSON-RPC transport.
 */
export function buildBlockedToolResponse(
  id: string | number | null,
  reason: string
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [
        {
          type: "text",
          text: `[agent-gate] Blocked: ${reason}`,
        },
      ],
      isError: true,
    },
  };
}

/**
 * Type guard verifying a parsed JSON value is a JSON-RPC 2.0 request object.
 */
function isJsonRpcRequest(value: unknown): value is JsonRpcRequest {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<string, unknown>).jsonrpc === "2.0" &&
    typeof (value as Record<string, unknown>).method === "string"
  );
}

/**
 * Transparent stdio MCP proxy that intercepts every `tools/call` request before it
 * reaches the upstream MCP server, leaving stdout strictly pure JSON-RPC 2.0.
 */
export class McpProxy {
  private readonly options: McpProxyOptions;
  private child?: ChildProcessWithoutNullStreams;
  private shuttingDown = false;

  constructor(options: McpProxyOptions) {
    this.options = options;
  }

  /**
   * Starts the upstream MCP server and bridges client <-> server streams.
   * Resolves with the upstream process exit code when shutdown completes.
   */
  async start(): Promise<number> {
    const input = this.options.input ?? process.stdin;
    const output = this.options.output ?? process.stdout;
    const errOut = this.options.errorOutput ?? process.stderr;

    const child = spawn(this.options.command, this.options.args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...this.options.env },
    });
    this.child = child;

    // Forward upstream stderr straight through so diagnostic logs stay visible.
    child.stderr.pipe(errOut, { end: false });

    // Forward upstream stdout line-by-line to client stdout untouched.
    const childRl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    childRl.on("line", (line) => {
      if (!output.writableEnded) {
        output.write(`${line}\n`);
      }
    });

    // Intercept client stdin line-by-line before forwarding to upstream.
    const clientRl = createInterface({ input, crlfDelay: Infinity });
    const inFlight = new Set<Promise<void>>();

    clientRl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      const task = this.handleClientLine(trimmed, output, errOut).finally(() => {
        inFlight.delete(task);
      });
      inFlight.add(task);
    });

    const onSignal = (): void => {
      void this.stop();
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);

    clientRl.on("close", () => {
      void Promise.allSettled(inFlight).then(() => this.stop());
    });

    return await new Promise<number>((resolve) => {
      child.once("error", (err) => {
        errOut.write(`[agent-gate] Failed to start upstream MCP server: ${err.message}\n`);
        cleanup();
        resolve(1);
      });

      child.once("exit", (code) => {
        cleanup();
        resolve(code ?? 0);
      });

      const cleanup = (): void => {
        process.removeListener("SIGINT", onSignal);
        process.removeListener("SIGTERM", onSignal);
        clientRl.close();
        childRl.close();
      };
    });
  }

  /**
   * Gracefully terminates the upstream MCP server process.
   */
  async stop(): Promise<void> {
    if (this.shuttingDown) return;
    this.shuttingDown = true;

    const child = this.child;
    if (!child || child.exitCode !== null) return;

    child.stdin.end();
    child.kill("SIGTERM");

    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        if (child.exitCode === null) {
          child.kill("SIGKILL");
        }
        resolve();
      }, 3000);
      child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  private async handleClientLine(
    line: string,
    output: Writable,
    errOut: Writable
  ): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      errOut.write(`[agent-gate] Warning: forwarding non-JSON line skipped.\n`);
      return;
    }

    if (!isJsonRpcRequest(parsed) || parsed.method !== "tools/call") {
      this.forwardToUpstream(line);
      return;
    }

    const requestId = parsed.id ?? null;
    const params = parsed.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "unknown";
    const toolArgs =
      typeof params.arguments === "object" &&
      params.arguments !== null &&
      !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    const startMs = Date.now();
    const ctx: ToolCallContext = {
      requestId: requestId ?? "notification",
      serverName: this.options.serverName,
      toolName,
      arguments: toolArgs,
      timestamp: new Date(startMs),
    };

    const decision = this.options.policy.evaluate(ctx);

    if (decision.action === "deny") {
      await this.emitDecision({
        ctx,
        decision,
        finalAction: "denied",
        durationMs: Date.now() - startMs,
      });
      if (requestId !== null) {
        this.writeJson(output, buildBlockedToolResponse(requestId, decision.reason));
      }
      return;
    }

    if (decision.action === "ask") {
      const approvalHandler = this.options.onAsk ?? defaultDenyAskHandler;
      const approval = await runApprovalWithTimeout(
        approvalHandler,
        ctx,
        decision,
        this.options.policy.getTimeoutMs()
      );

      if (!approval.approved) {
        const reason = approval.reason ?? "Denied by human approver.";
        await this.emitDecision({
          ctx,
          decision,
          finalAction: approval.timedOut ? "timeout" : "approval_denied",
          approver: approval.approver,
          durationMs: Date.now() - startMs,
        });
        if (requestId !== null) {
          this.writeJson(output, buildBlockedToolResponse(requestId, reason));
        }
        return;
      }

      this.options.policy.recordExecution(decision, ctx.timestamp);
      await this.emitDecision({
        ctx,
        decision,
        finalAction: "approved",
        approver: approval.approver,
        durationMs: Date.now() - startMs,
      });
      this.forwardToUpstream(line);
      return;
    }

    // Allowed directly by policy
    this.options.policy.recordExecution(decision, ctx.timestamp);
    await this.emitDecision({
      ctx,
      decision,
      finalAction: "allowed",
      durationMs: Date.now() - startMs,
    });
    this.forwardToUpstream(line);
  }

  private forwardToUpstream(line: string): void {
    if (this.child && !this.child.stdin.destroyed && !this.child.stdin.writableEnded) {
      this.child.stdin.write(`${line}\n`);
    }
  }

  private writeJson(output: Writable, message: JsonRpcResponse): void {
    if (!output.writableEnded) {
      output.write(`${JSON.stringify(message)}\n`);
    }
  }

  private async emitDecision(event: Parameters<DecisionLogger>[0]): Promise<void> {
    if (!this.options.onDecision) return;
    try {
      await this.options.onDecision(event);
    } catch {
      // Audit logging errors must never break the proxy transport.
    }
  }
}

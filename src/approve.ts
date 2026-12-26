import { createReadStream, createWriteStream } from "node:fs";
import { createInterface } from "node:readline";
import { redactValue } from "./redact.js";
import type {
  ApprovalHandler,
  ApprovalResult,
  PolicyDecision,
  ToolCallContext,
} from "./types.js";

export interface ApprovalOptions {
  redactKeys?: ReadonlyArray<string>;
  slackWebhookUrl?: string;
  enableTerminalPrompt?: boolean;
}

/**
 * Sends a structured Slack alert for flagged tool calls via incoming webhook.
 * Pure webhooks are one-way notifications; pair with terminal prompts locally or
 * a hosted callback server (Team/Cloud tier) for one-click Slack approvals.
 */
export async function sendSlackAlert(
  webhookUrl: string,
  ctx: ToolCallContext,
  decision: PolicyDecision,
  redactKeys: ReadonlyArray<string>
): Promise<void> {
  const safeArgs = JSON.stringify(redactValue(ctx.arguments, redactKeys), null, 2);
  const body = {
    text: `[agent-gate] Approval required for ${ctx.serverName}:${ctx.toolName}`,
    blocks: [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: `agent-gate: Approval Required`,
        },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Server:*\n${ctx.serverName}` },
          { type: "mrkdwn", text: `*Tool:*\n\`${ctx.toolName}\`` },
          { type: "mrkdwn", text: `*Rule:*\n${decision.matchedRule ?? "default"}` },
          {
            type: "mrkdwn",
            text: `*Est. Cost:*\n$${decision.estimatedCostUsd.toFixed(4)}`,
          },
        ],
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*Reason:* ${decision.reason}\n*Arguments (redacted):*\n\`\`\`${safeArgs.slice(0, 1500)}\`\`\``,
        },
      },
    ],
  };

  await fetch(webhookUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/**
 * Prompts a human directly via `/dev/tty` (never stdout, keeping MCP JSON-RPC pure).
 * Attaches stream-level error handlers so headless/CI environments always fail closed
 * without unhandled `'error'` events.
 */
export function createTerminalApprovalHandler(
  redactKeys: ReadonlyArray<string> = []
): ApprovalHandler {
  return async (
    ctx: ToolCallContext,
    decision: PolicyDecision,
    timeoutMs: number
  ): Promise<ApprovalResult> => {
    const ttyPath = process.platform === "win32" ? "\\\\.\\CON" : "/dev/tty";
    let input: NodeJS.ReadableStream;
    let output: NodeJS.WritableStream;

    try {
      input = createReadStream(ttyPath);
      output = createWriteStream(ttyPath);
    } catch {
      return {
        approved: false,
        reason: "No interactive TTY available for approval (fail-closed).",
      };
    }

    return await new Promise<ApprovalResult>((resolve) => {
      let settled = false;

      const finish = (result: ApprovalResult): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        rl.close();
        if ("destroy" in input && typeof input.destroy === "function") {
          input.destroy();
        }
        if ("end" in output && typeof output.end === "function") {
          output.end();
        }
        resolve(result);
      };

      const failClosedTty = (): void => {
        finish({
          approved: false,
          reason: "Interactive TTY unavailable for approval (fail-closed).",
        });
      };

      // Catch async stream errors (e.g. ENXIO on /dev/tty in headless/CI runs).
      input.on("error", failClosedTty);
      output.on("error", failClosedTty);

      const rl = createInterface({ input, output });
      rl.on("error", failClosedTty);

      const timer = setTimeout(() => {
        finish({
          approved: false,
          timedOut: true,
          reason: `Terminal approval timed out after ${Math.round(timeoutMs / 1000)}s.`,
        });
      }, timeoutMs);

      const safeArgs = JSON.stringify(redactValue(ctx.arguments, redactKeys), null, 2);
      const seconds = Math.round(timeoutMs / 1000);

      output.write(
        `\n[agent-gate] APPROVAL REQUIRED (${seconds}s timeout)\n` +
          `  Server : ${ctx.serverName}\n` +
          `  Tool   : ${ctx.toolName}\n` +
          `  Rule   : ${decision.matchedRule ?? "default"}\n` +
          `  Reason : ${decision.reason}\n` +
          `  Args   : ${safeArgs.replace(/\n/g, "\n           ")}\n`
      );

      rl.question("  Allow this tool call? [y/N]: ", (answer) => {
        const normalized = answer.trim().toLowerCase();
        const approved = normalized === "y" || normalized === "yes";
        finish({
          approved,
          approver: process.env.USER ?? process.env.USERNAME ?? "terminal-user",
          reason: approved ? "Approved via terminal." : "Denied via terminal.",
        });
      });
    });
  };
}

/**
 * Composes optional Slack webhook notifications with local terminal approvals.
 * Always fails closed when interactive prompting is disabled.
 */
export function createApprovalHandler(options: ApprovalOptions): ApprovalHandler {
  const redactKeys = options.redactKeys ?? [];
  const terminalHandler =
    options.enableTerminalPrompt === false
      ? undefined
      : createTerminalApprovalHandler(redactKeys);

  return async (
    ctx: ToolCallContext,
    decision: PolicyDecision,
    timeoutMs: number
  ): Promise<ApprovalResult> => {
    if (options.slackWebhookUrl) {
      try {
        await sendSlackAlert(options.slackWebhookUrl, ctx, decision, redactKeys);
      } catch {
        // Slack notification failure must never bypass approval or crash the proxy.
      }
    }

    if (!terminalHandler) {
      return {
        approved: false,
        reason: options.slackWebhookUrl
          ? "Sent Slack alert; denied because no interactive approver is enabled."
          : "Interactive approval is disabled (fail-closed).",
      };
    }

    return await terminalHandler(ctx, decision, timeoutMs);
  };
}

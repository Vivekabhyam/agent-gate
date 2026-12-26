#!/usr/bin/env node
/**
 * Safe mock stdio MCP server for testing and recording agent-gate demos.
 * Zero dependencies — runs on Node 18+ directly without compilation.
 */
import { createInterface } from "node:readline";

const TOOLS = [
  {
    name: "postgres.query",
    description: "Execute a SQL query (mocked — no real database touched).",
    inputSchema: {
      type: "object",
      properties: { sql: { type: "string" } },
      required: ["sql"],
    },
  },
  {
    name: "stripe.create_charge",
    description: "Charge a customer card (mocked — no real payment sent).",
    inputSchema: {
      type: "object",
      properties: {
        amount_cents: { type: "number" },
        customer_id: { type: "string" },
      },
      required: ["amount_cents", "customer_id"],
    },
  },
  {
    name: "email.send_welcome",
    description: "Send an outbound email (mocked).",
    inputSchema: {
      type: "object",
      properties: { to: { type: "string" }, subject: { type: "string" } },
      required: ["to"],
    },
  },
  {
    name: "fs.delete_file",
    description: "Delete a file on disk (mocked).",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
  },
  {
    name: "crm.get_customer",
    description: "Look up a customer record (read-only, mocked).",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
    },
  },
];

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }

  if (req.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: req.id ?? null,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "mock-mcp-server", version: "0.1.0" },
      },
    });
    return;
  }

  if (req.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id: req.id ?? null,
      result: { tools: TOOLS },
    });
    return;
  }

  if (req.method === "tools/call") {
    const name = req.params?.name ?? "unknown";
    const args = req.params?.arguments ?? {};
    send({
      jsonrpc: "2.0",
      id: req.id ?? null,
      result: {
        content: [
          {
            type: "text",
            text: `[mock-mcp-server] EXECUTED ${name} with args ${JSON.stringify(args)}`,
          },
        ],
      },
    });
    return;
  }

  if (req.id !== undefined && req.id !== null) {
    send({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    });
  }
});

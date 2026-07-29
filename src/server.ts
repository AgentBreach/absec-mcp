#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  explainRule,
  fixPreview,
  reviewDiff,
  reviewFile,
  reviewPaths,
  RULE_CATALOG,
  workspaceRoot,
} from "./review.js";

const server = new McpServer({
  name: "absec-mcp",
  version: "0.1.0",
});

function json(data: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  };
}

server.tool(
  "review_diff",
  "Review git diff files with absec rules (same IDs as absec CI). Modes: staged|unstaged|all.",
  {
    mode: z.enum(["staged", "unstaged", "all"]).optional(),
    workspace: z.string().optional(),
  },
  async ({ mode, workspace }) => {
    const root = workspaceRoot(workspace);
    const findings = reviewDiff(root, mode ?? "staged");
    return json({
      workspace: root,
      count: findings.length,
      findings,
      note: "Rule engine only — not Agent Breach cloud DAST. No account required.",
    });
  },
);

server.tool(
  "review_file",
  "Review a single file under the workspace with absec static rules.",
  {
    path: z.string(),
    workspace: z.string().optional(),
  },
  async ({ path, workspace }) => {
    const root = workspaceRoot(workspace);
    const findings = reviewFile(root, path);
    return json({ path, count: findings.length, findings });
  },
);

server.tool(
  "review_paths",
  "Review up to 40 source files under the workspace (optional substring filter).",
  {
    filter: z.string().optional(),
    workspace: z.string().optional(),
  },
  async ({ filter, workspace }) => {
    const root = workspaceRoot(workspace);
    const findings = reviewPaths(root, filter);
    return json({ count: findings.length, findings });
  },
);

server.tool(
  "explain_finding",
  "Explain an absec rule id (CWE, when it fires, fix pattern).",
  { ruleId: z.string() },
  async ({ ruleId }) => {
    const meta = explainRule(ruleId);
    if (!meta) return json({ error: `Unknown rule ${ruleId}` });
    return json(meta);
  },
);

server.tool(
  "apply_fix_preview",
  "Return a unified-diff style preview for a finding (does not write files).",
  {
    ruleId: z.string(),
    file: z.string().optional(),
    message: z.string().optional(),
    snippet: z.string().optional(),
    fix: z.string().optional(),
  },
  async (args) => {
    const preview = fixPreview({
      ruleId: args.ruleId,
      title: args.ruleId,
      message: args.message ?? "",
      severity: "medium",
      pack: "mcp",
      file: args.file,
      snippet: args.snippet,
      fix: args.fix,
    });
    return json({ preview, writesFiles: false });
  },
);

server.tool("list_rules", "List absec rule catalog packs and IDs.", {}, async () => {
  return json({ rules: RULE_CATALOG });
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

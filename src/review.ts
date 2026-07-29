import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { resolve, relative, join } from "node:path";
import { execSync } from "node:child_process";
import {
  analyzeText,
  explainRule,
  filterFindings,
  loadConfig,
  parseInlineIgnores,
  RULE_CATALOG,
  type Finding,
} from "@agentbreach/absec-core";

export function workspaceRoot(explicit?: string): string {
  return resolve(explicit || process.env.ABSEC_WORKSPACE || process.cwd());
}

export function assertInsideWorkspace(root: string, target: string): string {
  const abs = resolve(root, target);
  const rel = relative(root, abs);
  if (rel.startsWith("..") || rel === ".." || resolve(abs) !== abs && !abs.startsWith(resolve(root))) {
    // relative() returns ../ when outside
  }
  if (rel.startsWith("..") || rel.split(/[/\\]/).includes("..")) {
    throw new Error(`Path escapes workspace: ${target}`);
  }
  if (!abs.startsWith(resolve(root))) {
    throw new Error(`Path escapes workspace: ${target}`);
  }
  return abs;
}

const SECRET_FILES = new Set([
  ".env",
  ".env.local",
  ".env.production",
  "credentials.json",
  "secrets-values.json",
]);

export function isSecretPath(p: string): boolean {
  const base = p.split(/[/\\]/).pop() || "";
  return SECRET_FILES.has(base) || base.endsWith(".pem") || base.endsWith(".ppk");
}

export function reviewFile(root: string, relPath: string): Finding[] {
  const abs = assertInsideWorkspace(root, relPath);
  if (isSecretPath(abs)) {
    return [
      {
        ruleId: "ABSEC-MCP-001",
        pack: "secrets",
        title: "Secret file skipped",
        message: `Refusing to analyze secret-like file ${relPath}`,
        severity: "info",
        file: relPath,
        fix: "Keep secrets out of the repo; use a secret manager.",
      },
    ];
  }
  if (!existsSync(abs)) throw new Error(`File not found: ${relPath}`);
  const text = readFileSync(abs, "utf8");
  const ignores = parseInlineIgnores(text);
  const cfg = loadConfig(root);
  const findings = analyzeText(text, relative(root, abs) || relPath);
  return filterFindings(findings, {
    disabledRules: cfg.disabledRules,
    ignoreRuleIds: ignores,
  });
}

export function reviewPaths(root: string, patternHint?: string): Finding[] {
  const out: Finding[] = [];
  const maxFiles = 40;
  let count = 0;
  function walk(dir: string) {
    if (count >= maxFiles) return;
    for (const name of readdirSync(dir)) {
      if (count >= maxFiles) return;
      if (name === "node_modules" || name === ".git" || name === "dist") continue;
      const p = join(dir, name);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(name)) {
        if (patternHint && !p.includes(patternHint)) continue;
        const rel = relative(root, p);
        out.push(...reviewFile(root, rel));
        count++;
      }
    }
  }
  walk(root);
  return out;
}

export function reviewDiff(root: string, mode: "staged" | "unstaged" | "all" = "staged"): Finding[] {
  const args =
    mode === "staged"
      ? ["diff", "--cached", "--name-only", "--diff-filter=ACM"]
      : mode === "unstaged"
        ? ["diff", "--name-only", "--diff-filter=ACM"]
        : ["diff", "HEAD", "--name-only", "--diff-filter=ACM"];
  let files: string[] = [];
  try {
    const out = execSync(`git ${args.join(" ")}`, { cwd: root, encoding: "utf8" });
    files = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch {
    return [];
  }
  const findings: Finding[] = [];
  for (const f of files.slice(0, 50)) {
    try {
      findings.push(...reviewFile(root, f));
    } catch {
      // skip missing
    }
  }
  return findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
}

function severityRank(s: string): number {
  const m: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  return m[s] ?? 0;
}

export function fixPreview(finding: Finding): string {
  const rule = explainRule(finding.ruleId);
  const fix = finding.fix || rule?.fix || "See rule documentation.";
  return [
    `--- suggested fix for ${finding.ruleId} (${finding.file ?? "file"})`,
    `+++`,
    `@@`,
    `-${finding.snippet ?? finding.message}`,
    `+# Fix: ${fix}`,
  ].join("\n");
}

export { RULE_CATALOG, explainRule };

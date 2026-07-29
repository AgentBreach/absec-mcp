import { describe, expect, it } from "vitest";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { reviewFile, assertInsideWorkspace, fixPreview } from "../src/review.js";

describe("absec-mcp review", () => {
  it("sandboxes paths", () => {
    const root = tmpdir();
    expect(() => assertInsideWorkspace(root, "../etc/passwd")).toThrow(/escapes/);
  });

  it("reviews jwt none", () => {
    const dir = join(tmpdir(), `absec-mcp-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "bad.ts");
    writeFileSync(file, "jwt.verify(t, k, { algorithms: ['none'] })\n");
    const findings = reviewFile(dir, "bad.ts");
    expect(findings.some((f) => f.ruleId === "ABSEC-JWT-001")).toBe(true);
    expect(fixPreview(findings[0])).toContain("suggested fix");
  });
});

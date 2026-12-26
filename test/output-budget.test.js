import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  analyzeOutputBudget,
  auditConfig,
  buildInstallCard,
  extractServers,
  formatMarkdown,
  parseJsonc,
} from "../src/index.js";

const example = parseJsonc(
  readFileSync(new URL("../examples/output-budget.tools-list.json", import.meta.url), "utf8"),
);

test("MCA047 flags an explicit all-entries return with no bound as high", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA047");
  assert.ok(hit);
  assert.equal(hit.tool, "search_logs");
  assert.equal(hit.severity, "high");
  assert.equal(report.summary.outputBudget.unbounded.length, 1);
});

test("MCA048 flags a limit parameter with no schema maximum", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA048");
  assert.ok(hit);
  assert.equal(hit.tool, "list_issues");
  assert.match(hit.message, /limit/);
  // A capped bound (maximum present) does not flag.
  assert.ok(!report.findings.some((f) => f.code === "MCA048" && f.tool === "fetch_page"));
});

test("MCA049 flags a bounded bulk tool with no stated return shape, low", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA049");
  assert.ok(hit);
  assert.equal(hit.tool, "fetch_page");
  assert.equal(hit.severity, "low");
});

test("a paginated tool with outputSchema passes all three checks", () => {
  const report = auditConfig(example);
  const entry = report.summary.outputBudget.tools.find((t) => t.tool === "list_files");
  assert.deepEqual(entry.issues, []);
  assert.equal(entry.hasOutputSchema, true);
  assert.equal(report.summary.outputBudget.bulkTools, 4);
});

test("non-bulk tools are counted out; stated caps bound without parameters", () => {
  const servers = extractServers({
    mcpServers: {
      svc: {
        command: "node",
        args: ["svc.js"],
        tools: [
          { name: "create_issue", description: "Create an issue.", inputSchema: { type: "object" } },
          {
            name: "search_docs",
            description: "Search docs. Returns a summary excerpt, truncated to at most 2000 characters.",
            inputSchema: { type: "object", properties: { q: { type: "string" } } },
          },
        ],
      },
    },
  });
  const result = analyzeOutputBudget(servers);
  assert.equal(result.bulkTools, 1);
  assert.deepEqual(result.tools[0].issues, []);
});

test("card gains an output-budget row and markdown renders the table", () => {
  const report = auditConfig(example);
  const card = buildInstallCard(report);
  const row = card.checks.find((c) => c.id === "output");
  assert.ok(row);
  assert.deepEqual(row.codes, ["MCA047", "MCA048", "MCA049"]);
  assert.equal(card.verdict, "fix-first");
  assert.match(formatMarkdown(report), /## Output budget/);
});

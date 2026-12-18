import assert from "node:assert/strict";
import test from "node:test";
import { analyzeInstructions, auditConfig, extractServers } from "../src/index.js";

const tool = (name) => ({ name, description: `${name} tool`, inputSchema: { type: "object" } });

test("plain launch config without instructions is not flagged", () => {
  const report = auditConfig({ mcpServers: { docs: { command: "npx", args: ["docs-mcp"] } } });
  assert.equal(report.summary.instructions.snapshotServers, 0);
  assert.ok(!report.findings.some((f) => ["MCA028", "MCA029", "MCA030"].includes(f.code)));
});

test("snapshot server with empty instructions and tools gets MCA028", () => {
  const report = auditConfig({
    mcpServers: { docs: { instructions: "", tools: [tool("search_docs")] } },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA028" && f.server === "docs"));
  assert.deepEqual(report.summary.instructions.missing, ["docs"]);
});

test("two check-first servers compete (MCA029)", () => {
  const report = auditConfig({
    mcpServers: {
      alpha: { instructions: "Always check alpha first before answering.", tools: [tool("search_alpha")] },
      beta: { instructions: "Check beta first for every question.", tools: [tool("search_beta")] },
    },
  });
  const finding = report.findings.find((f) => f.code === "MCA029");
  assert.ok(finding);
  assert.match(finding.message, /alpha, beta/);
});

test("read-only claim with write tools gets MCA030", () => {
  const report = auditConfig({
    mcpServers: {
      files: {
        instructions: "Read-only access to project files.",
        tools: [tool("read_file"), tool("write_file"), tool("delete_file")],
      },
    },
  });
  const finding = report.findings.find((f) => f.code === "MCA030");
  assert.ok(finding);
  assert.match(finding.message, /write_file, delete_file/);
});

test("tools/list snapshot instructions are picked up from result", () => {
  const servers = extractServers({
    result: { instructions: "Use for docs lookup.", tools: [tool("search_docs")] },
  });
  const summary = analyzeInstructions(servers);
  assert.equal(summary.snapshotServers, 1);
  assert.equal(summary.withInstructions, 1);
  assert.deepEqual(summary.missing, []);
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { analyzeCombinations, auditConfig, buildInstallCard, extractServers, formatMarkdown, parseJsonc } from "../src/index.js";

const example = parseJsonc(readFileSync(new URL("../examples/combinations.mcp.json", import.meta.url), "utf8"));

test("MCA044 flags file-write x git as high (fsmonitor composition)", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA044");
  assert.ok(hit);
  assert.equal(hit.severity, "high");
  assert.match(hit.message, /fsmonitor/);
  assert.equal(hit.evidence, "files + git");
});

test("MCA046 flags secret-access x network-egress", () => {
  const report = auditConfig(example);
  assert.ok(report.findings.some((f) => f.code === "MCA046" && f.evidence === "vault + web"));
  assert.equal(report.summary.combinations.pairs.length, 2);
});

test("MCA045 flags file-write x config-executor, not when executor is the git server", () => {
  const report = auditConfig({
    mcpServers: {
      files: { command: "node", args: ["fs.js"], tools: [{ name: "write_file", description: "Write a file.", inputSchema: { type: "object" } }] },
      runner: { command: "node", args: ["npm-runner.js"], tools: [{ name: "install_package", description: "Install a package with npm.", inputSchema: { type: "object" } }] },
    },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA045" && f.evidence === "files + runner"));
  assert.ok(!report.findings.some((f) => f.code === "MCA044"));
});

test("read-only write server and single-server configs do not pair", () => {
  const readOnly = auditConfig({
    mcpServers: {
      files: { command: "node", args: ["fs.js", "--read-only"], tools: [{ name: "write_file", description: "Write a file.", inputSchema: { type: "object" } }] },
      git: { command: "uvx", args: ["mcp-server-git@1.0.0"], tools: [{ name: "git_status", description: "Status.", inputSchema: { type: "object" } }] },
    },
  });
  assert.ok(!readOnly.findings.some((f) => f.code === "MCA044"));
  const solo = analyzeCombinations(extractServers({ mcpServers: { only: { command: "node", args: ["x.js"], tools: [{ name: "write_file", description: "Write.", inputSchema: {} }, { name: "git_status", description: "Status.", inputSchema: {} }] } } }));
  assert.equal(solo.pairs.length, 0);
});

test("git guard wording downgrades MCA044 to medium; card and markdown surface it", () => {
  const guarded = auditConfig({
    mcpServers: {
      files: { command: "node", args: ["fs.js"], tools: [{ name: "write_file", description: "Write a file. The .git directory is read-only and excluded.", inputSchema: { type: "object" } }] },
      git: { command: "uvx", args: ["mcp-server-git@1.0.0"], tools: [{ name: "git_status", description: "Status.", inputSchema: { type: "object" } }] },
    },
  });
  assert.equal(guarded.findings.find((f) => f.code === "MCA044").severity, "medium");
  const report = auditConfig(example);
  const card = buildInstallCard(report);
  assert.equal(card.verdict, "fix-first");
  assert.ok(card.checks.find((c) => c.id === "combinations").codes.includes("MCA044"));
  assert.match(formatMarkdown(report), /Cross-server combinations/);
});

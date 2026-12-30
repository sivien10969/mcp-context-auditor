import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  analyzePagination,
  auditConfig,
  buildInstallCard,
  extractServers,
  formatMarkdown,
  parseJsonc,
} from "../src/index.js";

const example = parseJsonc(
  readFileSync(new URL("../examples/pagination.tools-list.json", import.meta.url), "utf8"),
);

test("MCA050 flags a limit-only list tool: page 1 or everything?", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA050");
  assert.ok(hit);
  assert.equal(hit.tool, "list_invoices");
  assert.equal(hit.severity, "medium");
  assert.match(hit.message, /21st/);
  assert.equal(report.summary.pagination.paginationBlind.length, 1);
});

test("MCA051 flags a cursor with no termination signal, low", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA051");
  assert.ok(hit);
  assert.equal(hit.tool, "search_records");
  assert.equal(hit.severity, "low");
});

test("MCA052 flags a tools/list snapshot still carrying nextCursor", () => {
  const report = auditConfig(example);
  const hit = report.findings.find((f) => f.code === "MCA052");
  assert.ok(hit);
  assert.equal(hit.severity, "medium");
  assert.match(hit.message, /partial catalog/);
  assert.deepEqual(report.summary.pagination.truncatedCatalogs, [
    { server: "tools-list", toolCount: 4 },
  ]);
});

test("a complete pagination contract passes; non-list tools counted out", () => {
  const report = auditConfig(example);
  const entry = report.summary.pagination.tools.find((t) => t.tool === "list_files");
  assert.deepEqual(entry.issues, []);
  assert.deepEqual(entry.signalFields.sort(), ["has_more", "next_cursor", "total_count"]);
  assert.equal(report.summary.pagination.listTools, 3);
});

test("stated total in description counts as a signal without outputSchema", () => {
  const servers = extractServers({
    mcpServers: {
      svc: {
        command: "node",
        args: ["svc.js"],
        tools: [
          {
            name: "list_jobs",
            description: "List jobs. Response includes total_count and has_more.",
            inputSchema: {
              type: "object",
              properties: { limit: { type: "integer", maximum: 50 } },
            },
          },
        ],
      },
    },
  });
  const result = analyzePagination(servers);
  assert.deepEqual(result.tools[0].issues, []);
  assert.equal(result.truncatedCatalogs.length, 0);
});

test("card gains a pagination row and markdown renders the table", () => {
  const report = auditConfig(example);
  const card = buildInstallCard(report);
  const row = card.checks.find((c) => c.id === "pagination");
  assert.ok(row);
  assert.deepEqual(row.codes, ["MCA050", "MCA051", "MCA052"]);
  assert.match(formatMarkdown(report), /## Pagination completeness/);
});

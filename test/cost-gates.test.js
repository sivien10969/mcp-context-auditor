import assert from "node:assert/strict";
import test from "node:test";
import { analyzeCostGates, auditConfig, extractServers, formatMarkdown } from "../src/index.js";

const snapshot = (tools) => ({ result: { tools } });
const tool = (name, description, properties = {}, required = []) => ({
  name,
  description,
  inputSchema: { type: "object", properties, required },
});

test("paid tool without a cost cap gets MCA032; required cap and free tools do not", () => {
  const report = auditConfig(
    snapshot([
      tool("search_paid", "Search the web. Billed $0.02 per call.", { query: { type: "string" } }, ["query"]),
      tool(
        "image_paid",
        "Generate an image, charged per image.",
        { prompt: { type: "string" }, max_cost_usd: { type: "number" } },
        ["prompt", "max_cost_usd"],
      ),
      tool("list_files", "List local files. Free tool, no charge.", { path: { type: "string" } }, ["path"]),
      tool("read_docs", "Read documentation pages.", { url: { type: "string" } }, ["url"]),
    ]),
  );
  const hits = report.findings.filter((f) => f.code === "MCA032");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].tool, "search_paid");
  assert.equal(report.summary.costGates.paidTools, 2);
  assert.equal(report.summary.costGates.uncapped.length, 1);
});

test("optional cost cap gets MCA033, not MCA032", () => {
  const report = auditConfig(
    snapshot([
      tool(
        "enrich_paid",
        "Enrich one record, billed per call from account credits.",
        { id: { type: "string" }, budget_usd: { type: "number" } },
        ["id"],
      ),
    ]),
  );
  assert.equal(report.findings.filter((f) => f.code === "MCA032").length, 0);
  const hits = report.findings.filter((f) => f.code === "MCA033");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].evidence, "budget_usd");
});

test("batch paid tool must state partial-success billing (MCA034)", () => {
  const silent = auditConfig(
    snapshot([
      tool(
        "enrich_batch_paid",
        "Enrich a batch of records, billed per item.",
        { items: { type: "array" }, max_cost: { type: "number" } },
        ["items", "max_cost"],
      ),
    ]),
  );
  assert.equal(silent.findings.filter((f) => f.code === "MCA034").length, 1);

  const stated = auditConfig(
    snapshot([
      tool(
        "enrich_batch_paid",
        "Enrich a batch of records, billed per item. Failed items are not charged.",
        { items: { type: "array" }, max_cost: { type: "number" } },
        ["items", "max_cost"],
      ),
    ]),
  );
  assert.equal(stated.findings.filter((f) => f.code === "MCA034").length, 0);
  assert.equal(stated.summary.costGates.batchWithoutPartialBilling.length, 0);
});

test("analyzeCostGates finds caps nested in schema properties", () => {
  const gates = analyzeCostGates(
    extractServers(
      snapshot([
        tool("render_paid", "Render a video, charged per minute.", {
          options: { type: "object", properties: { spend_limit: { type: "number" } } },
        }),
      ]),
    ),
  );
  assert.equal(gates.paidTools, 1);
  assert.equal(gates.tools[0].capParam, "spend_limit");
  assert.equal(gates.uncapped.length, 0);
});

test("markdown renders the paid-tool cost gate table", () => {
  const report = auditConfig(
    snapshot([tool("search_paid", "Billed $0.02 per call.", { query: { type: "string" } }, ["query"])]),
  );
  const md = formatMarkdown(report);
  assert.match(md, /## Paid-tool cost gates/);
  assert.match(md, /search_paid/);
});

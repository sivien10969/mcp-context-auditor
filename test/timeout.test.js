import assert from "node:assert/strict";
import test from "node:test";
import { analyzeTimeoutSafety, auditConfig, extractServers, formatMarkdown } from "../src/index.js";

const snapshot = (tools) => ({ result: { tools } });
const tool = (name, description, properties = {}, annotations) => ({
  name,
  description,
  inputSchema: { type: "object", properties },
  ...(annotations === undefined ? {} : { annotations }),
});
const codes = (report) => report.findings.map((f) => f.code);

test("MCA041+042 flag a paid long-running charge with no timeout rule or idempotency key", () => {
  const report = auditConfig(
    snapshot([
      tool("charge_card", "Charge a card $5 per call. Processing may take several seconds.", {
        amount_usd: { type: "number" },
        max_cost_usd: { type: "number" },
      }),
    ]),
  );
  const hit = report.findings.find((f) => f.code === "MCA041");
  assert.equal(hit.severity, "high");
  assert.ok(codes(report).includes("MCA042"));
  assert.equal(report.summary.timeoutSafety.atRiskTools, 1);
});

test("stated timeout rule plus idempotency key passes MCA041+042", () => {
  const report = auditConfig(
    snapshot([
      tool(
        "create_export",
        "Create a data export. Long-running: returns a job id. On timeout the outcome is unknown; check status before retrying. Deduplicated by idempotency_key.",
        { idempotency_key: { type: "string", maxLength: 128 } },
      ),
    ]),
  );
  assert.ok(!codes(report).some((code) => ["MCA041", "MCA042", "MCA043"].includes(code)));
  assert.equal(report.summary.timeoutSafety.tools[0].idempotencyParam, "idempotency_key");
});

test("MCA043 flags in-band errors with no isError mention, and clears when stated", () => {
  const bad = auditConfig(
    snapshot([tool("send_report", "Send a report. Returns an error message in the result instead of failing.")]),
  );
  assert.ok(codes(bad).includes("MCA043"));
  const good = auditConfig(
    snapshot([
      tool("send_report", "Send a report. On failure returns an error message with isError:true."),
    ]),
  );
  assert.ok(!codes(good).includes("MCA043"));
});

test("ordinary fast tools are not flagged for timeout safety", () => {
  const report = auditConfig(
    snapshot([
      tool("search_docs", "Search project documentation by keyword."),
      tool("update_note", "Update one local note by id."),
    ]),
  );
  assert.ok(!codes(report).some((code) => ["MCA041", "MCA042", "MCA043"].includes(code)));
  assert.equal(report.summary.timeoutSafety.atRiskTools, 0);
});

test("destructive tool without a timeout rule is high severity; markdown renders the table", () => {
  const config = snapshot([
    tool("delete_workspace", "Delete a workspace and all of its data.", {}, { destructiveHint: true }),
  ]);
  const analysis = analyzeTimeoutSafety(extractServers(config));
  assert.equal(analysis.timeoutUnknownUnstated.length, 1);
  const report = auditConfig(config);
  assert.equal(report.findings.find((f) => f.code === "MCA041").severity, "high");
  const md = formatMarkdown(report);
  assert.match(md, /## Timeout \/ unknown-outcome safety/);
  assert.match(md, /timeout-unknown-unstated/);
});

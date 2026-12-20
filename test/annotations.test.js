import assert from "node:assert/strict";
import test from "node:test";
import { analyzeAnnotations, auditConfig, createLock, extractServers, formatMarkdown } from "../src/index.js";

const snapshot = (tools) => ({ result: { tools } });
const tool = (name, description, annotations, properties = {}) => ({
  name,
  description,
  inputSchema: { type: "object", properties },
  ...(annotations === undefined ? {} : { annotations }),
});
const codes = (report) => report.findings.map((f) => f.code);

test("MCA035 flags readOnlyHint:true with destructiveHint:true", () => {
  const report = auditConfig(
    snapshot([tool("get_status", "Return status.", { readOnlyHint: true, destructiveHint: true })]),
  );
  assert.ok(codes(report).includes("MCA035"));
  assert.equal(report.summary.annotations.contradictions.length, 1);
});

test("MCA036 flags a read-only claim on a write-named tool, high severity", () => {
  const report = auditConfig(
    snapshot([tool("delete_record", "Remove one record.", { readOnlyHint: true, destructiveHint: false })]),
  );
  const hit = report.findings.find((f) => f.code === "MCA036");
  assert.equal(hit.severity, "high");
  assert.ok(!codes(report).includes("MCA037"));
});

test("MCA037 flags destructiveHint:false on a destructive tool", () => {
  const report = auditConfig(
    snapshot([tool("purge_cache", "Clear cached entries.", { readOnlyHint: false, destructiveHint: false })]),
  );
  assert.ok(codes(report).includes("MCA037"));
  const honest = auditConfig(
    snapshot([tool("purge_cache", "Clear cached entries.", { readOnlyHint: false, destructiveHint: true })]),
  );
  assert.ok(!codes(honest).includes("MCA037"));
});

test("MCA038 flags openWorldHint:false on a web-reaching tool", () => {
  const report = auditConfig(
    snapshot([
      tool("fetch_page", "Fetch a public web page.", { readOnlyHint: true, destructiveHint: false, openWorldHint: false }, {
        url: { type: "string", format: "uri", maxLength: 2048 },
      }),
    ]),
  );
  assert.ok(codes(report).includes("MCA038"));
});

test("MCA039 flags idempotentHint:true on an append tool without dedup evidence", () => {
  const report = auditConfig(
    snapshot([tool("append_log", "Add one entry.", { readOnlyHint: false, destructiveHint: false, idempotentHint: true })]),
  );
  assert.ok(codes(report).includes("MCA039"));
  const withEvidence = auditConfig(
    snapshot([
      tool("append_log", "Add one entry; deduplicated by idempotency key, safe to retry.", {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
      }),
    ]),
  );
  assert.ok(!codes(withEvidence).includes("MCA039"));
});

test("MCA040 flags partial annotations that fall into the spec defaults, and non-boolean hints", () => {
  const partial = auditConfig(snapshot([tool("search_docs", "Search docs.", { openWorldHint: false })]));
  const hit = partial.findings.find((f) => f.code === "MCA040");
  assert.equal(hit.severity, "low");
  assert.equal(partial.summary.annotations.tools[0].effective.destructiveHint, true);
  assert.equal(partial.summary.annotations.tools[0].effective.readOnlyHint, false);

  const invalid = auditConfig(snapshot([tool("search_docs", "Search docs.", { readOnlyHint: "true" })]));
  const invalidHit = invalid.findings.find((f) => f.code === "MCA040");
  assert.equal(invalidHit.severity, "medium");
  assert.equal(invalidHit.evidence, "readOnlyHint");
});

test("consistent annotations and unannotated tools are not flagged", () => {
  const report = auditConfig(
    snapshot([
      tool("list_items", "List local items.", {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      }),
      tool("search_docs", "Search docs."),
    ]),
  );
  assert.ok(!codes(report).some((code) => ["MCA035", "MCA036", "MCA037", "MCA038", "MCA039", "MCA040"].includes(code)));
  assert.equal(report.summary.annotations.annotatedTools, 1);
  assert.equal(report.summary.annotations.unannotatedTools, 1);
});

test("analyzeAnnotations applies spec defaults; markdown renders effective hints; lock covers annotations", () => {
  const config = snapshot([tool("search_docs", "Search docs.", { openWorldHint: false })]);
  const analysis = analyzeAnnotations(extractServers(config));
  assert.deepEqual(analysis.tools[0].effective, {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  });
  const md = formatMarkdown(auditConfig(config));
  assert.match(md, /## Tool annotations/);
  assert.match(md, /default-trap/);

  const changed = snapshot([tool("search_docs", "Search docs.", { readOnlyHint: true, destructiveHint: false })]);
  assert.notEqual(createLock(config).configHash, createLock(changed).configHash);
});

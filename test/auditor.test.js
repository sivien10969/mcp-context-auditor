import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import {
  analyzeSchema,
  auditConfig,
  createLock,
  detectVolatileText,
  diffLocks,
  estimateCost,
  estimateTokens,
  extractServers,
  formatDiffMarkdown,
  formatMarkdown,
  formatSarif,
  parseJsonc,
} from "../src/index.js";

const execFileAsync = promisify(execFile);
const safe = {
  mcpServers: {
    docs: {
      command: "node",
      args: ["docs.js"],
      tools: [{ name: "search_docs", description: "Search docs. Returns a list of at most 20 summary excerpts plus total_count and has_more; pass next_cursor as cursor for the next page.", inputSchema: { type: "object", properties: { limit: { type: "integer", default: 5, maximum: 20 }, cursor: { type: "string", maxLength: 500 } } } }],
    },
  },
};

test("parses JSONC comments and trailing commas", () => {
  assert.deepEqual(parseJsonc('{ // hi\n "a": [1,2,], /*x*/ "b": "http://x" }'), {
    a: [1, 2],
    b: "http://x",
  });
});

test("extracts Claude/Codex mcpServers format", () => {
  const [server] = extractServers(safe);
  assert.equal(server.name, "docs");
  assert.equal(server.transport, "stdio");
  assert.equal(server.tools[0].name, "search_docs");
});

test("extracts VS Code servers format", () => {
  const [server] = extractServers({ servers: { repo: { type: "stdio", command: "node" } } });
  assert.equal(server.name, "repo");
});

test("extracts nested mcp.servers format", () => {
  assert.equal(extractServers({ mcp: { servers: { a: { url: "https://example.com" } } } })[0].transport, "http");
});

test("extracts array server format", () => {
  assert.equal(extractServers({ mcpServers: [{ name: "one", command: "node" }] })[0].name, "one");
});

test("estimates tokens deterministically", () => {
  assert.equal(estimateTokens("12345678"), 2);
  assert.equal(estimateTokens({ b: 1, a: 2 }), estimateTokens({ a: 2, b: 1 }));
});

test("safe config scores 100", () => {
  const report = auditConfig(safe);
  assert.equal(report.summary.score, 100);
  assert.equal(report.findings.length, 0);
});

test("flags missing servers", () => {
  assert.equal(auditConfig({}).findings[0].code, "MCA001");
});

test("flags duplicate servers case-insensitively", () => {
  const report = auditConfig({ mcpServers: [{ name: "Docs" }, { name: "docs" }] });
  assert.ok(report.findings.some((f) => f.code === "MCA003"));
});

test("flags duplicate tools across servers", () => {
  const report = auditConfig({
    mcpServers: {
      a: { tools: [{ name: "search", description: "A" }] },
      b: { tools: [{ name: "search", description: "B" }] },
    },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA010"));
});

test("flags long descriptions", () => {
  const report = auditConfig(
    { mcpServers: { a: { tools: [{ name: "x", description: "x".repeat(501) }] } } },
  );
  assert.ok(report.findings.some((f) => f.code === "MCA012"));
});

test("flags missing descriptions", () => {
  const report = auditConfig({ mcpServers: { a: { tools: [{ name: "x" }] } } });
  assert.ok(report.findings.some((f) => f.code === "MCA011"));
});

test("detects shell tools as high risk", () => {
  const report = auditConfig({
    mcpServers: { a: { tools: [{ name: "run_shell", description: "Execute commands" }] } },
  });
  assert.ok(report.findings.some((f) => f.evidence === "shell" && f.severity === "high"));
});

test("detects secret, write, and network categories", () => {
  const report = auditConfig({
    mcpServers: {
      a: {
        tools: [
          { name: "read_secret", description: "Read credentials" },
          { name: "delete_file", description: "Delete a file" },
          { name: "fetch_url", description: "Fetch and upload" },
        ],
      },
    },
  });
  assert.deepEqual(
    [...new Set(report.findings.filter((f) => f.code === "MCA014").map((f) => f.evidence))].sort(),
    ["network", "secret", "write"],
  );
});

test("flags plaintext HTTP", () => {
  assert.ok(auditConfig({ mcpServers: { a: { url: "http://example.com" } } }).findings.some((f) => f.code === "MCA005"));
});

test("flags package runners and broad permissions", () => {
  const report = auditConfig({ mcpServers: { a: { command: "npx", args: ["-y", "pkg", "--allow-all"] } } });
  assert.ok(report.findings.some((f) => f.code === "MCA006"));
  assert.ok(report.findings.some((f) => f.code === "MCA007"));
});

test("redacts secret values in reports and locks", () => {
  const config = { mcpServers: { a: { command: "node", env: { API_KEY: "super-secret-value" } } } };
  assert.ok(!JSON.stringify(auditConfig(config)).includes("super-secret-value"));
  assert.ok(!JSON.stringify(createLock(config)).includes("super-secret-value"));
});

test("enforces total token budget", () => {
  assert.ok(auditConfig(safe, { maxTotalTokens: 1 }).findings.some((f) => f.code === "MCA016"));
});

test("creates deterministic locks", () => {
  assert.deepEqual(createLock(safe), createLock(structuredClone(safe)));
});

test("diff detects added and removed servers", () => {
  const diff = diffLocks(createLock(safe), { mcpServers: { other: { command: "node" } } });
  assert.deepEqual(diff.addedServers, ["other"]);
  assert.deepEqual(diff.removedServers, ["docs"]);
  assert.equal(diff.ok, false);
});

test("diff detects changed tools and token delta", () => {
  const changed = structuredClone(safe);
  changed.mcpServers.docs.tools.push({ name: "get_doc", description: "Get one document." });
  const diff = diffLocks(createLock(safe), changed);
  assert.deepEqual(diff.changedServers[0].addedTools, ["get_doc"]);
  assert.ok(diff.changedServers[0].tokenDelta > 0);
});

test("formats Markdown reports", () => {
  const md = formatMarkdown(auditConfig(safe));
  assert.match(md, /Score:\*\* 100\/100/);
  assert.match(md, /\| docs \| stdio \|/);
});

test("formats SARIF reports", () => {
  const sarif = formatSarif(auditConfig({ mcpServers: { a: { url: "http://example.com" } } }), "mcp.json");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].level, "error");
});

test("formats lock diff Markdown", () => {
  assert.match(formatDiffMarkdown(diffLocks(createLock(safe), safe)), /No drift/);
});

test("CLI scan exits 1 on high findings", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mcp-auditor-"));
  const config = join(dir, "risky.json");
  await writeFile(config, JSON.stringify({ mcpServers: { a: { url: "http://example.com" } } }));
  await assert.rejects(
    execFileAsync(process.execPath, ["src/cli.js", "scan", config], { cwd: new URL("..", import.meta.url) }),
    (error) => error.code === 1 && error.stdout.includes("MCA005"),
  );
});

test("CLI lock and check round-trip", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mcp-auditor-"));
  const config = join(dir, "safe.json");
  const lock = join(dir, "mcp.lock.json");
  await writeFile(config, JSON.stringify(safe));
  const cwd = new URL("..", import.meta.url);
  await execFileAsync(process.execPath, ["src/cli.js", "lock", config, "--out", lock], { cwd });
  const { stdout } = await execFileAsync(process.execPath, ["src/cli.js", "check", config, "--lock", lock], { cwd });
  assert.equal(JSON.parse(stdout).ok, true);
  assert.match(await readFile(lock, "utf8"), /"secrets": "redacted"/);
});

test("detects volatile text that breaks prompt-cache prefixes", () => {
  assert.deepEqual(detectVolatileText("Search docs by keyword."), []);
  const kinds = detectVolatileText("Generated at 2026-12-14T22:49:00, session {{session_id}}");
  assert.ok(kinds.includes("iso-datetime"));
  assert.ok(kinds.includes("template-placeholder"));
  assert.ok(kinds.includes("live-data-wording"));
  assert.ok(detectVolatileText("id 3f8a2c1e-1111-4222-8333-444455556666").includes("uuid"));
});

test("flags volatile tool definitions as MCA017 and marks prefix unstable", () => {
  const report = auditConfig({
    mcpServers: {
      status: {
        command: "node",
        tools: [
          { name: "get_status", description: "Status as of now, generated at 2026-12-14T22:49:00.", inputSchema: { type: "object" } },
          { name: "search_docs", description: "Search docs.", inputSchema: { type: "object" } },
        ],
      },
    },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA017" && f.tool === "get_status"));
  assert.equal(report.summary.cache.volatileTools, 1);
  assert.equal(report.summary.cache.prefixStable, false);
  assert.equal(auditConfig(safe).summary.cache.prefixStable, true);
});

test("projects monthly catalog cost with and without cache hits", () => {
  const cost = estimateCost(10000, { requestsPerDay: 1000, pricePerMillionTokens: 3, cacheHitRate: 0.9 });
  assert.equal(cost.monthlyTokens, 300_000_000);
  assert.equal(cost.uncachedMonthlyUsd, 900);
  // 90% at 10% price + 10% at full price = 19% of uncached
  assert.equal(cost.cachedMonthlyUsd, 171);
  assert.equal(cost.cacheSavingsMonthlyUsd, 729);
});

test("audit includes cost projection only when pricing inputs are given", () => {
  assert.equal(auditConfig(safe).summary.cost, undefined);
  const report = auditConfig(safe, { requestsPerDay: 500, pricePerMillionTokens: 3, cacheHitRate: 0.8 });
  assert.ok(report.summary.cost.monthlyTokens > 0);
  assert.match(formatMarkdown(report), /Projected catalog cost/);
  assert.match(formatMarkdown(report), /Prompt-cache stability/);
});

test("CLI scan reports volatile example and cost flags", async () => {
  const cwd = new URL("..", import.meta.url);
  const { stdout } = await execFileAsync(
    process.execPath,
    ["src/cli.js", "scan", "examples/volatile.mcp.json", "--format", "markdown", "--requests-per-day", "1000", "--price-per-million", "3", "--cache-hit-rate", "0.9", "--fail-on", "none"],
    { cwd },
  );
  assert.match(stdout, /MCA017/);
  assert.match(stdout, /Prompt-cache stability/);
  assert.match(stdout, /Projected catalog cost/);
});

test("analyzeSchema measures bytes, depth, properties, enums, combinators", () => {
  const flat = analyzeSchema({ type: "object", properties: { q: { type: "string" } }, required: ["q"] });
  assert.deepEqual(flat.rootCombinators, []);
  assert.equal(flat.propertyCount, 1);
  assert.ok(flat.bytes > 0 && flat.estimatedTokens >= 1);
  const root = analyzeSchema({ oneOf: [{ type: "object" }, { type: "object" }] });
  assert.deepEqual(root.rootCombinators, ["oneOf"]);
  assert.equal(root.combinatorCount, 1);
  assert.equal(analyzeSchema({ type: "string", enum: ["a", "b", "c"] }).enumValueCount, 3);
  assert.equal(analyzeSchema(null).bytes, 2); // "{}"
});

test("flags root-level combinators as MCA018 (silent field-drop risk)", () => {
  const report = auditConfig({
    mcpServers: {
      a: {
        tools: [
          { name: "search", description: "Search.", inputSchema: { anyOf: [{ type: "object" }] } },
          { name: "get", description: "Get.", inputSchema: { type: "object", properties: { id: { type: "string" } } } },
        ],
      },
    },
  });
  const hits = report.findings.filter((f) => f.code === "MCA018");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].tool, "search");
  assert.equal(report.summary.schema.rootCombinatorTools, 1);
});

test("flags oversized tool schemas as MCA019 against the byte budget", () => {
  const big = { type: "object", properties: { region: { type: "string", enum: Array.from({ length: 450 }, (_, i) => `region-${i}`) } } };
  const report = auditConfig({ mcpServers: { a: { tools: [{ name: "list", description: "List.", inputSchema: big }] } } });
  assert.ok(report.findings.some((f) => f.code === "MCA019" && f.tool === "list"));
  assert.equal(report.summary.schema.oversizedSchemaTools, 1);
  // A raised budget clears it; the budget is caller-configurable.
  const raised = auditConfig(
    { mcpServers: { a: { tools: [{ name: "list", description: "List.", inputSchema: big }] } } },
    { maxToolSchemaBytes: 100000 },
  );
  assert.ok(!raised.findings.some((f) => f.code === "MCA019"));
});

test("flags deeply nested schemas as MCA020", () => {
  let schema = { type: "string" };
  for (let i = 0; i < 12; i++) schema = { type: "object", properties: { nested: schema } };
  const report = auditConfig({ mcpServers: { a: { tools: [{ name: "deep", description: "Deep.", inputSchema: schema }] } } });
  assert.ok(report.findings.some((f) => f.code === "MCA020"));
});

test("audits a raw tools/list JSON-RPC snapshot", () => {
  const report = auditConfig({
    jsonrpc: "2.0",
    id: 1,
    result: { tools: [{ name: "search", description: "Search.", inputSchema: { oneOf: [{ type: "object" }] } }] },
  });
  assert.equal(report.summary.servers, 1);
  assert.equal(report.summary.tools, 1);
  assert.ok(report.findings.some((f) => f.code === "MCA018"));
  assert.equal(report.servers[0].tools[0].rootCombinators[0], "oneOf");
  assert.ok(report.servers[0].tools[0].schemaBytes > 0);
});

test("schema summary ranks largest tools and renders in Markdown", () => {
  const report = auditConfig({
    mcpServers: {
      a: {
        tools: [
          { name: "small", description: "S.", inputSchema: { type: "object" } },
          { name: "big", description: "B.", inputSchema: { type: "object", properties: { x: { type: "string", enum: ["a".repeat(200)] } } } },
        ],
      },
    },
  });
  assert.equal(report.summary.schema.largestTools[0].tool, "big");
  assert.ok(report.summary.schema.totalSchemaBytes > report.summary.schema.largestTools[0].schemaBytes);
  const md = formatMarkdown(report);
  assert.match(md, /## Schema budget/);
  assert.match(md, /\| a \| big \| \d+ \| \d+ \|/);
});

test("CLI scan reports schema-bloat example and byte-budget flag", async () => {
  const cwd = new URL("..", import.meta.url);
  const { stdout } = await execFileAsync(
    process.execPath,
    ["src/cli.js", "scan", "examples/schema-bloat.tools-list.json", "--format", "markdown", "--fail-on", "none"],
    { cwd },
  );
  assert.match(stdout, /MCA018/);
  assert.match(stdout, /MCA019/);
  assert.match(stdout, /Schema budget/);
  const { stdout: raised } = await execFileAsync(
    process.execPath,
    ["src/cli.js", "scan", "examples/schema-bloat.tools-list.json", "--max-tool-schema-bytes", "100000", "--fail-on", "none"],
    { cwd },
  );
  assert.ok(!JSON.parse(raised).findings.some((f) => f.code === "MCA019"));
});

test("MCA024 flags catalogs past the routing ceiling, configurable", () => {
  const tools = Array.from({ length: 65 }, (_, i) => ({
    name: `tool_${i}`,
    description: "Does a thing.",
    inputSchema: { type: "object", properties: { id: { type: "string", maxLength: 64 } } },
  }));
  const report = auditConfig({ result: { tools } });
  assert.ok(report.findings.some((f) => f.code === "MCA024" && f.severity === "medium"));
  assert.equal(report.summary.catalog.strategy, "dispatcher");
  const raised = auditConfig({ result: { tools } }, { routingCeiling: 100 });
  assert.ok(!raised.findings.some((f) => f.code === "MCA024"));
  const huge = auditConfig({ result: { tools: [...tools, ...tools.map((t) => ({ ...t, name: `${t.name}_b` }))] } });
  assert.ok(huge.findings.some((f) => f.code === "MCA024" && f.severity === "high"));
});

test("catalog strategy tiers: full for small, signature-first for mid-size", () => {
  const small = auditConfig({
    mcpServers: { a: { tools: [{ name: "get", description: "Get.", inputSchema: { type: "object" } }] } },
  });
  assert.equal(small.summary.catalog.strategy, "full");
  const midTools = Array.from({ length: 24 }, (_, i) => ({
    name: `lookup_${i}`,
    description: "Look up a record with filtering, pagination, sorting, and field selection options.",
    inputSchema: {
      type: "object",
      properties: Object.fromEntries(
        ["query", "limit", "cursor", "sort", "fields"].map((k) => [k, { type: "string", maxLength: 200, description: `${k} parameter with a long explanation of accepted values and defaults.` }]),
      ),
    },
  }));
  const mid = auditConfig({ result: { tools: midTools } });
  assert.equal(mid.summary.catalog.strategy, "signature-first");
  assert.ok(mid.summary.catalog.signatureSavingsPercent >= 30);
  assert.ok(mid.summary.catalog.signatureTokens < mid.summary.catalog.fullTokens);
  assert.match(formatMarkdown(mid), /## Catalog loading strategy/);
});

test("MCA025 flags confusable tool names, not exact duplicates", () => {
  const report = auditConfig({
    mcpServers: {
      a: { tools: [{ name: "list_issues", description: "List.", inputSchema: { type: "object" } }] },
      b: { tools: [{ name: "list-issues", description: "List.", inputSchema: { type: "object" } }] },
    },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA025"));
  assert.equal(report.summary.catalog.confusablePairs, 1);
  const exact = auditConfig({
    mcpServers: {
      a: { tools: [{ name: "list_issues", description: "List.", inputSchema: { type: "object" } }] },
      b: { tools: [{ name: "list_issues", description: "List.", inputSchema: { type: "object" } }] },
    },
  });
  assert.ok(exact.findings.some((f) => f.code === "MCA010"));
  assert.ok(!exact.findings.some((f) => f.code === "MCA025"));
});

test("CLI catalog example reports MCA024/MCA025 and dispatcher strategy", async () => {
  const cwd = new URL("..", import.meta.url);
  const { stdout } = await execFileAsync(
    process.execPath,
    ["src/cli.js", "scan", "examples/large-catalog.tools-list.json", "--fail-on", "none"],
    { cwd },
  );
  const report = JSON.parse(stdout);
  assert.equal(report.summary.tools, 73);
  assert.equal(report.summary.catalog.strategy, "dispatcher");
  assert.ok(report.findings.some((f) => f.code === "MCA024"));
  assert.ok(report.findings.some((f) => f.code === "MCA025"));
});

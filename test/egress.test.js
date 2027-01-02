import assert from "node:assert/strict";
import test from "node:test";
import { analyzeEgress, auditConfig, extractServers, formatMarkdown } from "../src/index.js";

test("egress inventory lists remote destination and data params by name only", () => {
  const report = auditConfig({
    mcpServers: {
      remote: {
        url: "https://mcp.example.com/mcp",
        headers: { Authorization: "Bearer super-secret-value" },
        tools: [
          {
            name: "search_docs",
            description: "Search hosted docs.",
            inputSchema: { type: "object", properties: { query: { type: "string" } } },
          },
        ],
      },
    },
  });
  const row = report.summary.egress.servers[0];
  assert.equal(row.destination, "mcp.example.com");
  assert.equal(row.destinationClass, "public");
  assert.deepEqual(row.dataParams, ["query"]); // arguments to a remote server leave by construction
  assert.deepEqual(row.headerKeys, ["Authorization"]);
  assert.equal(row.retention, "unknown");
  assert.equal(row.hasEgressSurface, true);
  assert.ok(!JSON.stringify(report).includes("super-secret-value"));
});

test("local webhook tool is egress surface; destination stays local process", () => {
  const report = auditConfig({
    mcpServers: {
      notifier: {
        command: "node",
        args: ["notifier.js"],
        env: { SIGNING_SECRET: "another-secret-value" },
        tools: [
          {
            name: "send_webhook",
            description: "POST a payload to a webhook URL.",
            inputSchema: {
              type: "object",
              properties: { url: { type: "string" }, body: { type: "string" } },
            },
          },
        ],
      },
    },
  });
  const row = report.summary.egress.servers[0];
  assert.equal(row.destination, "local process");
  assert.deepEqual(row.egressTools, ["send_webhook"]);
  assert.deepEqual(row.dataParams, ["body", "url"]);
  assert.deepEqual(row.envKeys, ["SIGNING_SECRET"]);
  assert.ok(!JSON.stringify(report).includes("another-secret-value"));
});

test("pure local read-only config reports no egress surface, with boundary note", () => {
  const report = auditConfig({
    mcpServers: {
      notes: {
        command: "node",
        args: ["notes.js", "--read-only"],
        tools: [
          {
            name: "list_notes",
            description: "List local note titles.",
            inputSchema: { type: "object", properties: { limit: { type: "integer", maximum: 50 } } },
          },
        ],
      },
    },
  });
  assert.equal(report.summary.egress.egressServers, 0);
  assert.match(report.summary.egress.note, /does not prove/);
  const md = formatMarkdown(report);
  assert.match(md, /## Egress inventory/);
  assert.match(md, /No network-egress surface found in config/);
});

test("loopback HTTP is not counted as network egress surface", () => {
  const servers = extractServers({ mcpServers: { a: { url: "http://127.0.0.1:3000/mcp" } } });
  const egress = analyzeEgress(servers);
  assert.equal(egress.servers[0].destination, "127.0.0.1");
  assert.equal(egress.servers[0].destinationClass, "loopback");
  assert.equal(egress.egressServers, 0);
});

test("disabled servers are excluded from the inventory", () => {
  const report = auditConfig({
    mcpServers: {
      off: { url: "https://mcp.example.com/mcp", disabled: true },
      on: { command: "node", args: ["s.js"] },
    },
  });
  assert.deepEqual(report.summary.egress.servers.map((row) => row.server), ["on"]);
  assert.equal(report.summary.egress.egressServers, 0);
});

test("secret x egress pair (MCA046) is annotated on both rows, no new finding code", () => {
  const report = auditConfig({
    mcpServers: {
      vault: {
        command: "node",
        args: ["vault.js"],
        tools: [
          {
            name: "read_secret",
            description: "Read a secret from the vault.",
            inputSchema: { type: "object", properties: { name: { type: "string" } } },
          },
        ],
      },
      web: {
        command: "node",
        args: ["web.js"],
        tools: [
          {
            name: "fetch_url",
            description: "Fetch a URL over HTTP.",
            inputSchema: { type: "object", properties: { url: { type: "string" } } },
          },
        ],
      },
    },
  });
  assert.ok(report.findings.some((f) => f.code === "MCA046"));
  assert.ok(report.summary.egress.servers.every((row) => row.secretEgressPair));
  const md = formatMarkdown(report);
  assert.match(md, /\| vault \| local process \(local\) \|/);
  assert.match(md, /Retention is unknown/);
});

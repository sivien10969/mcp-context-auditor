import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { VERSION, analyzeLaunchPinning, auditConfig, extractServers } from "../src/index.js";

const pinningOf = (servers) => analyzeLaunchPinning(extractServers({ mcpServers: servers }));

test("unpinned, @latest and range specs float; exact pins do not", () => {
  const summary = pinningOf({
    a: { command: "npx", args: ["-y", "docs-mcp"] },
    b: { command: "npx", args: ["docs-mcp@latest"] },
    c: { command: "npx", args: ["@scope/docs-mcp@^1.2.0"] },
    d: { command: "npx", args: ["-y", "@scope/docs-mcp@1.2.3"] },
    e: { command: "uvx", args: ["docs-mcp>=1.0"] },
    f: { command: "uvx", args: ["docs-mcp==1.2.3"] },
    g: { command: "node", args: ["./servers/docs.js"] },
  });
  assert.equal(summary.runners, 6);
  assert.deepEqual(summary.floating.map((e) => e.server), ["a", "b", "c", "e"]);
  assert.deepEqual(summary.pinned.map((e) => e.server), ["d", "f"]);
});

test("floating launch spec gets MCA031, pinned does not", () => {
  const report = auditConfig({
    mcpServers: {
      floaty: { command: "npx", args: ["-y", "unknown-agent-tools"] },
      pinned: { command: "npx", args: ["-y", "known-mcp@2.0.1"] },
    },
  });
  const hits = report.findings.filter((f) => f.code === "MCA031");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].server, "floaty");
  assert.equal(report.summary.pinning.floating.length, 1);
  assert.equal(report.summary.pinning.pinned.length, 1);
});

test("exported VERSION matches package.json (no self version drift)", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(VERSION, pkg.version);
});

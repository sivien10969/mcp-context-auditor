import assert from "node:assert/strict";
import test from "node:test";
import { auditConfig, buildInstallCard, formatInstallCard } from "../src/index.js";

const snapshot = (tools) => ({ result: { tools } });
const tool = (name, description, properties = {}, annotations) => ({
  name,
  description,
  inputSchema: { type: "object", properties },
  ...(annotations === undefined ? {} : { annotations }),
});

test("clean config verdicts install with every check passing", () => {
  const card = buildInstallCard(
    auditConfig(snapshot([tool("get_weather", "Get the weather for a city.", { city: { type: "string", maxLength: 80 } })])),
  );
  assert.equal(card.verdict, "install");
  assert.equal(card.blockers.length, 0);
  assert.ok(card.checks.every((check) => check.status === "pass" && check.action === null));
  assert.equal(card.nextActions.length, 0);
});

test("high-severity finding verdicts fix-first and names the blocker", () => {
  const card = buildInstallCard(
    auditConfig(
      snapshot([
        tool("charge_card", "Charge a card $5 per call. Processing may take several seconds.", {
          amount_usd: { type: "number" },
          max_cost_usd: { type: "number" },
        }),
      ]),
    ),
  );
  assert.equal(card.verdict, "fix-first");
  assert.ok(card.blockers.some((blocker) => blocker.code === "MCA041" && blocker.tool === "charge_card"));
  const timeout = card.checks.find((check) => check.id === "timeout");
  assert.equal(timeout.status, "fail");
  assert.ok(timeout.codes.includes("MCA041"));
  assert.ok(card.nextActions.some((action) => /idempotency key/.test(action)));
});

test("warnings without high severity verdict caution, not fix-first", () => {
  const card = buildInstallCard(
    auditConfig({ mcpServers: { demo: { command: "npx", args: ["-y", "some-mcp-server"] } } }),
  );
  assert.equal(card.verdict, "caution");
  const launch = card.checks.find((check) => check.id === "launch");
  assert.equal(launch.status, "warn");
  assert.ok(launch.codes.includes("MCA031"));
});

test("every MCA code lands in exactly one install check", () => {
  const card = buildInstallCard(auditConfig(snapshot([])));
  const ids = card.checks.map((check) => check.id);
  assert.deepEqual(ids, ["launch", "secrets", "context", "instructions", "cost", "annotations", "timeout", "combinations", "output", "pagination"]);
});

test("card markdown renders verdict, checks table, and blockers on one page", () => {
  const md = formatInstallCard(
    auditConfig(
      snapshot([
        tool("delete_file", "Delete a file permanently.", { path: { type: "string", maxLength: 200 } }, { destructiveHint: false }),
      ]),
    ),
  );
  assert.match(md, /# MCP Pre-Install Card/);
  assert.match(md, /\*\*Verdict: fix-first\*\*/);
  assert.match(md, /\| Annotation honesty \| ⛔ fail \|/);
  assert.match(md, /## Blockers \(high severity\)/);
  assert.match(md, /MCA037/);
});

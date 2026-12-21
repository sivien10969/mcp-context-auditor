#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import {
  VERSION,
  auditConfig,
  createLock,
  diffLocks,
  formatDiffMarkdown,
  formatInstallCard,
  formatMarkdown,
  formatSarif,
  parseJsonc,
} from "./index.js";

const HELP = `mcp-context-auditor ${VERSION}

Audit MCP configs for context bloat, risky tools, and lockfile drift.

Usage:
  mcp-context-auditor scan <config.json|config.jsonc> [--format json|markdown|sarif|card]
  mcp-context-auditor lock <config> [--out mcp.lock.json]
  mcp-context-auditor check <config> --lock mcp.lock.json [--format json|markdown]
  mcp-context-auditor diff <old.lock.json> <new.lock.json|config> [--format json|markdown]

Scan options:
  --max-tokens <n>       Total estimated-token budget (default 12000)
  --max-tools <n>        Tool-count budget (default 100)
  --max-servers <n>      Server-count budget (default 20)
  --max-tool-schema-bytes <n>  Per-tool inputSchema byte budget (default 5000)
  --routing-ceiling <n>  Tool-count routing ceiling for MCA024/catalog strategy (default 64)
  --fail-on <level>      high|medium|low|none (default high)
  --requests-per-day <n> Project monthly catalog cost at this request volume
  --price-per-million <usd>  Input price per million tokens (your provider's rate)
  --cached-price-per-million <usd>  Cached-input price per million (default 10% of input)
  --cache-hit-rate <0..1>    Assumed prompt-cache hit rate (default 0)

Exit codes: 0 ok, 1 findings/drift, 2 usage or input error.
`;

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith("--")) positional.push(arg);
    else {
      const [key, inline] = arg.slice(2).split("=", 2);
      flags[key] = inline ?? argv[++i];
    }
  }
  return { positional, flags };
}

async function readJsonc(path) {
  return parseJsonc(await readFile(path, "utf8"));
}

function numberFlag(flags, name) {
  if (flags[name] === undefined) return undefined;
  const value = Number(flags[name]);
  if (!Number.isFinite(value) || value < 0) throw new Error(`--${name} must be a non-negative number`);
  return value;
}

function shouldFail(report, failOn) {
  if (failOn === "none") return false;
  const rank = { low: 1, medium: 2, high: 3 };
  if (!(failOn in rank)) throw new Error("--fail-on must be high, medium, low, or none");
  return report.findings.some((item) => rank[item.severity] >= rank[failOn]);
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const [command, first, second] = positional;
  const format = flags.format ?? "json";
  if (!command || command === "help" || flags.help !== undefined) {
    console.log(HELP);
    return;
  }
  if (!["json", "markdown", "md", "sarif", "card"].includes(format)) {
    throw new Error("--format must be json, markdown, sarif, or card");
  }

  if (command === "scan") {
    if (!first) throw new Error("scan requires a config path");
    const report = auditConfig(await readJsonc(first), {
      maxTotalTokens: numberFlag(flags, "max-tokens"),
      maxTools: numberFlag(flags, "max-tools"),
      maxServers: numberFlag(flags, "max-servers"),
      maxToolSchemaBytes: numberFlag(flags, "max-tool-schema-bytes"),
      routingCeiling: numberFlag(flags, "routing-ceiling"),
      requestsPerDay: numberFlag(flags, "requests-per-day"),
      pricePerMillionTokens: numberFlag(flags, "price-per-million"),
      cachedPricePerMillionTokens: numberFlag(flags, "cached-price-per-million"),
      cacheHitRate: numberFlag(flags, "cache-hit-rate"),
    });
    if (format === "card") console.log(formatInstallCard(report));
    else if (format === "markdown" || format === "md") console.log(formatMarkdown(report));
    else if (format === "sarif") console.log(JSON.stringify(formatSarif(report, first), null, 2));
    else console.log(JSON.stringify(report, null, 2));
    process.exitCode = shouldFail(report, flags["fail-on"] ?? "high") ? 1 : 0;
    return;
  }

  if (command === "lock") {
    if (!first) throw new Error("lock requires a config path");
    const lock = createLock(await readJsonc(first));
    const text = `${JSON.stringify(lock, null, 2)}\n`;
    if (flags.out) {
      await writeFile(flags.out, text);
      console.error(`Wrote ${flags.out} (${lock.servers.length} servers, secrets redacted)`);
    } else console.log(text.trimEnd());
    return;
  }

  if (command === "check") {
    if (!first || !flags.lock) throw new Error("check requires <config> --lock <mcp.lock.json>");
    const diff = diffLocks(await readJsonc(flags.lock), await readJsonc(first));
    if (format === "markdown" || format === "md") console.log(formatDiffMarkdown(diff));
    else console.log(JSON.stringify(diff, null, 2));
    process.exitCode = diff.ok ? 0 : 1;
    return;
  }

  if (command === "diff") {
    if (!first || !second) throw new Error("diff requires <old.lock.json> <new.lock.json|config>");
    const diff = diffLocks(await readJsonc(first), await readJsonc(second));
    if (format === "markdown" || format === "md") console.log(formatDiffMarkdown(diff));
    else console.log(JSON.stringify(diff, null, 2));
    process.exitCode = diff.ok ? 0 : 1;
    return;
  }

  throw new Error(`Unknown command: ${command}\n\n${HELP}`);
}

main().catch((error) => {
  console.error(`mcp-context-auditor: ${error.message}`);
  process.exitCode = 2;
});

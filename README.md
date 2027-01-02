# MCP Context Auditor

[![CI](https://github.com/sivien10969/mcp-context-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/sivien10969/mcp-context-auditor/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/mcp-context-auditor.svg)](https://www.npmjs.com/package/mcp-context-auditor)
[![License: MIT](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](package.json)

**Your MCP config is eating your context window — and may be handing your agent a shell.**

**55 deterministic checks (MCA001–055) + egress inventory · 119 tests · zero runtime dependencies · runs fully offline** — every number on this page comes from the bundled examples, re-run them yourself below.

Agents installing or running this repo: read [SKILL.md](SKILL.md) first.

**Contents:** [Try it](#try-it-in-30-seconds) · [The problem](#the-problem) · [Cross-server combinations](#cross-server-combinations-benign--benign--shell) · [Output budget](#output-budget-the-result-is-paid-after-the-call) · [Pre-install card](#pre-install-card-one-page-before-you-trust-a-server) · [Lock drift in CI](#lock-mcp-drift-in-ci) · [Library API](#library-api)

> **What's new in v0.16.0** — egress inventory: one table answering what can leave your machine, to which destination, through which tool, carrying which parameter names — with retention stated as `unknown` (configs don't say) and env/header values never reported. No new finding code; secret × egress rows are annotated with the existing MCA046. Config-layer only, no runtime traffic is observed.

![Pre-install verdict card: fix-first, score 0/100, blockers named](docs/verdict-card.png)

*One command, one verdict — `install`, `caution`, or `fix-first` — before a server ever reaches your model (`--format card`, real output on the bundled risky example).*

MCP Context Auditor scans Claude, Codex, Cursor, and VS Code MCP configurations before they reach your model. It estimates server/tool schema tokens, finds duplicate and bloated tools, flags shell/write/network/secret capabilities, and creates a hash lockfile so silent MCP drift fails CI.

## How it works

1. Point it at a config (`.mcp.json`, a `tools/list` dump, or a bundled example) — nothing is executed, no server is started.
2. It prices the catalog (per-server/tool schema tokens), then runs 55 checks across risk, drift, cost gates, annotations, timeouts, cross-server combinations, output budget, pagination completeness, and local-transport exposure, and inventories where data can leave (egress).
3. You get one verdict — `install`, `caution`, or `fix-first` — with blockers named, in JSON, Markdown, SARIF, or a one-page card; `--fail-on` turns it into a CI gate.

## Try it in 30 seconds

No install, no account, nothing leaves your machine — it reads a config
file and prints a verdict:

| What you want | Command |
|---|---|
| Audit your own config | `npx mcp-context-auditor scan .mcp.json --format markdown` |
| See a verdict card first | `npx mcp-context-auditor scan .mcp.json --format card` |
| Gate CI on drift or risk | `npx mcp-context-auditor scan .mcp.json --max-tokens 8000 --fail-on medium` |
| Check cross-server combos | `npx mcp-context-auditor scan examples/combinations.mcp.json --format markdown` |

> Zero runtime dependencies · Node.js 20+ · JSON/JSONC · JSON, Markdown, and SARIF reports

### Why not just read the config yourself?

| | Reading `.mcp.json` by eye | Single-server scanners | MCP Context Auditor |
|---|---|---|---|
| Schema token cost per request | Guesswork | Sometimes | Estimated per server/tool, priced with your rates |
| Root `oneOf` field-drop risk | Easy to miss | Rarely | MCA018, with byte budgets (MCA019) |
| Two benign servers composing into a shell | Invisible | Structurally missed | MCA044–046 pair audit (file-write × git, secret × egress) |
| Silent config/tool drift | Noticed late | Varies | Hash lockfile fails CI |
| Runs offline, zero dependencies | — | Varies | Yes |

## The problem

Every MCP server can inject tool names, descriptions, and JSON Schemas into the model's context. Add enough servers and you pay a context tax on every request — before the user asks anything. Worse, a config change can quietly add `run_shell_command`, a plaintext HTTP endpoint, or an unpinned package runner.

MCP Context Auditor makes that invisible surface reviewable:

| Check | Why it matters |
|---|---|
| Estimated context tokens | Budget MCP schemas like code, not vibes |
| Duplicate servers/tools | Catch ambiguous tool routing |
| Long descriptions | Find context bloat hiding in prose |
| Shell / secret tools | Surface high-risk capabilities in review |
| Write / network tools | See side effects before an agent can call them |
| `npx -y` / `uvx` launchers | Pin and review supply-chain entry points |
| Plaintext HTTP | Reject unencrypted remote MCP endpoints |
| `mcp.lock.json` drift | Fail CI when servers or tools change silently |
| Volatile tool text (MCA017) | Timestamps/IDs in definitions break the prompt-cache prefix |
| Monthly cost projection | Price the catalog with your own rates, cached vs uncached |
| Schema byte budget (MCA019) | One fat `inputSchema` can blow a client's per-tool budget and get truncated |
| Root combinators (MCA018) | Root `anyOf`/`oneOf`/`allOf` can make some clients silently drop fields |
| Deep nesting (MCA020) | Schemas nested past the depth budget cost tokens and confuse tool calls |
| Unconstrained parameters (MCA021) | A free-form `command`/`path`/`url` string is where tool abuse happens |
| Description injection (MCA022) | Tool descriptions are model-facing instructions; override language is a red flag |
| Hardcoded secrets (MCA023) | Live credential values in env/headers, reported by key name only |
| Routing ceiling (MCA024) | Past ~64 tools, selection quality degrades and the catalog is resent every request |
| Confusable names (MCA025) | `list_issues` vs `list-issues` — models route between near-identical names unreliably |
| Catalog strategy | Full vs signature-first vs dispatcher, priced with your own catalog's numbers |
| Non-NFC text (MCA026) | Decomposed characters look identical but can tokenize far more expensively and miss cache prefixes |
| Hidden characters (MCA027) | Zero-width/bidi controls can hide instructions from reviewers while the model reads them |
| Server instructions (MCA028–030) | Empty instructions get skipped, competing check-first claims waste calls, read-only claims must match exposed tools |
| Floating launch versions (MCA031) | `npx some-mcp` / `@latest` / `>=1` resolve at launch time — pin an exact version |
| Paid-tool cost gates (MCA032–034) | A billed tool with no required `max_cost` gives the agent no way to bound one call's charge |
| Tool annotations (MCA035–040) | Contradictory or understated `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint` mislead confirmation gates and reviewers |
| Timeout / unknown outcome (MCA041–043) | A timed-out call is unknown, not failed — unstated timeout rules and missing idempotency keys turn retries into duplicate charges |
| Cross-server combinations (MCA044–046) | Two benign servers compose: file-write × git = shell via `.git/config`, file-write × package/CI executor, secret-access × network egress = exfiltration path |
| Output budget (MCA047–049) | The catalog tax is paid before the first call; a tool result is paid after it — one unbounded list/log dump can evict the conversation |
| Pagination completeness (MCA050–052) | A page is half a contract: `limit` with no continuation input or `has_more`/`total` signal, a cursor with no terminator, or a truncated `tools/list` snapshot audited as the whole catalog |
| Local transport (MCA053–055) | "Local" is not private: a `0.0.0.0`/LAN bind, no Host/Origin guard visible in config, or a token file of unknown permissions exposes tools beyond your machine |
| Egress inventory | What can leave, to which destination, through which tool, carrying which parameter names — retention `unknown`, values never reported |

## Cross-server combinations: benign + benign = shell

Single-server scanners miss composition. A file-write server can plant
`.git/config` (`core.fsmonitor` / `core.hooksPath`) and a git server's next
`git_status` call executes it — neither server exposes a shell. The same
write can plant `package.json` scripts, a Makefile, or a CI workflow for a
package/CI executor server to run, and a secret-reading server paired with
a network-egress server is a ready-made exfiltration path for prompt
injection to chain.

v0.12.0 audits the pairs (enabled servers only, distinct servers only):

- **MCA044** (high) — file-write × git/VCS; downgraded to medium when a
  `.git` read-only/exclusion or hooksPath guard is stated.
- **MCA045** (medium) — file-write × config-executor (package manager,
  Docker, make, CI/workflow).
- **MCA046** (medium) — secret-access × network-egress.
- `summary.combinations` lists per-server capabilities and every pair;
  Markdown renders a table and the verdict card gains a combinations row.
  A `--read-only` write server does not pair.

```bash
npm run example:combinations   # files+git (MCA044 high) and vault+web (MCA046)
```

## Output budget: the result is paid after the call

Every other check prices what a server costs *before* it runs. A tool
result is paid *after* it runs, in the same context window — and a
single `search_logs` that returns all matching entries can evict the
whole conversation. The fix the ecosystem converged on is keeping raw
output out of context: a bounded slice, a summary/excerpt, or a
reference the agent can query. v0.13.0 audits that contract from the
tool definition alone:

- **MCA047** (medium; high for an explicit all/full/entire return) — a
  bulk-return tool (list/search/fetch/log/dump) with no limit,
  page-size, cursor, max-bytes, or summary parameter and no stated cap.
- **MCA048** (medium) — a limit-style parameter with no schema
  `maximum`: the agent can request an arbitrarily large return, so the
  bound is decorative. The server, not the prompt, must enforce it.
- **MCA049** (low) — a bounded bulk tool that never states its return
  shape: no `outputSchema` and no return description, so a client
  cannot budget or parse the result before calling.

`summary.outputBudget` lists every bulk tool with its bound parameters
and issues; Markdown renders a table and the verdict card gains an
output-budget row. Non-bulk tools are not judged, and a stated cap
("truncated to at most 2,000 characters") bounds a tool even without a
parameter.

```bash
npm run example:output   # MCA047 high + MCA048 + MCA049, one clean paginated tool
```

## Pagination completeness: is page 1 everything?

Bounding a return (MCA047–049) is only half the contract. A
`list_invoices(limit=20)` that returns 20 invoices gives the agent no
way to know whether a 21st exists, and no input to fetch it — so it
answers from a silent truncation. v0.14.0 audits the other half:

- **MCA050** (medium) — a list/search tool with a page-size parameter
  (`limit`/`page_size`/`per_page`/…) but no continuation input
  (`cursor`/`offset`/`page`/…) and no `has_more`/`total`/`next_cursor`
  signal in the `outputSchema` or description.
- **MCA051** (low) — a continuation input with no termination signal:
  the agent can continue but never knows when to stop.
- **MCA052** (medium) — the audited `tools/list` snapshot itself still
  carries `nextCursor`: a partial catalog, so token totals,
  combination pairs, and per-tool checks all understate the server.

`summary.pagination` lists every list tool with its page-size and
continuation parameters; Markdown renders a table and the verdict card
gains a pagination row. A stated signal ("response includes
`total_count` and `has_more`") counts even without an `outputSchema`.

```bash
npm run example:pagination   # MCA050 + MCA051 + MCA052, one clean paginated tool
```

## Local transport: "local" is not private

A stdio server is reachable only by the process that launched it. A
local HTTP server is reachable by whatever can route to its bind
address — and, without Host/Origin validation, by web pages trying
DNS rebinding against `127.0.0.1`. v0.15.0 audits the config layer
only: nothing is started, connected to, or read from disk, and secret
file contents are never opened.

- **MCA053** (high for wildcard, medium for LAN) — the server binds
  beyond loopback (`--host 0.0.0.0`, `HOST=192.168.…`, or a LAN URL):
  anyone on the network can reach its tools. Bind `127.0.0.1` or use
  stdio unless remote access is intentional and authenticated.
- **MCA054** (low) — a local HTTP server with no Host/Origin guard
  visible in the config. Reported as **unknown, not proven unguarded**:
  the check may live in server code a static audit cannot see. Confirm
  it, or declare `allowedHosts`/`allowedOrigins`.
- **MCA055** (low) — a secret file referenced via `--token-file`,
  `API_KEY_FILE`, etc. (key and path only, contents never read):
  verify mode `0600`, outside synced/shared folders.

Plain HTTP on loopback no longer trips MCA005 — it is the normal
local pattern, now guarded by MCA053/MCA054 instead.

```bash
npm run example:local   # MCA053 + MCA054 + MCA055, one clean guarded loopback server
```

## Egress inventory: what can leave, and where to

Your config already lists what can leave your machine — it is just
scattered across URLs, tool names, schemas, and env/header keys.
v0.16.0 renders it as one table (`summary.egress`, Markdown
`## Egress inventory`): per enabled server, the destination host
(stdio servers stay `local process` — their runtime network behaviour
is not guessed), fetch/upload/webhook/send tools, data-carrying
parameter **names** (`url`, `body`, `query`, …), env/header **key
names only**, and `retention: unknown`, because configs never state
how long a destination keeps what it receives. Tool arguments to a
remote server leave by construction, so remote rows list their
data-carrying params even without an egress-advertising tool. Rows in
a secret × egress pair are annotated (MCA046, no new finding code).
No egress surface in config is stated plainly — with the boundary
that a config inventory does not prove a local process makes no
outbound calls at runtime.

```bash
npm run example:egress   # remote docs + local webhook + local read-only notes
```

## Quickstart

```bash
git clone https://github.com/sivien10969/mcp-context-auditor.git
cd mcp-context-auditor
npm test
npm run example:safe
npm run example
```

The risky example intentionally scores **0/100**. It contains an unpinned package runner, `--allow-all`, secret-like env keys, duplicate shell tools, and a plaintext HTTP server. No example secret values are printed: reports and lockfiles contain key names only.

## Scan a config

```bash
npx mcp-context-auditor scan ~/.config/claude/claude_desktop_config.json --format markdown
npx mcp-context-auditor scan .mcp.json --max-tokens 8000 --fail-on medium
npx mcp-context-auditor scan .vscode/mcp.json --format sarif > mcp-audit.sarif
```

Supported shapes include:

- Claude/Codex/Cursor style: `{ "mcpServers": { ... } }`
- VS Code style: `{ "servers": { ... } }`
- Nested style: `{ "mcp": { "servers": { ... } } }`
- Array style: `{ "mcpServers": [{ "name": "...", ... }] }`
- JSONC comments and trailing commas

Embedded `tools`, `toolDefinitions`, `capabilities.tools`, and `manifest.tools` are audited when present. A raw `tools/list` JSON-RPC response snapshot (`{ "result": { "tools": [...] } }`) can be scanned directly — save what your server actually returns and audit that.

## Schema budget: the silent truncation tax

A server's `tools/list` reply can run to hundreds of thousands of tokens
before the first user prompt — and the damage is not just cost. Some MCP
clients enforce a per-tool schema byte budget or cannot flatten root-level
`anyOf`/`oneOf`/`allOf`, so they prune the schema or drop input fields
silently: the model then calls the tool with arguments the server never
defined, or misses arguments it requires.

v0.3.0 audits that layer directly:

- **MCA018** — root-level combinator in `inputSchema` (field-drop risk;
  prefer a flat object with optional fields).
- **MCA019** — `inputSchema` over the per-tool byte budget (default
  5,000 bytes, `--max-tool-schema-bytes` to change; high severity past 4×).
- **MCA020** — schema nesting deeper than the depth budget (default 10).
- `summary.schema` reports total schema bytes/tokens, oversized and
  root-combinator counts, and the five largest tool schemas; Markdown
  output renders the same as a table.

```bash
npm run example:schema   # synthetic tools/list snapshot: 1 root oneOf, 1 schema at 5,993 bytes
npx mcp-context-auditor scan tools-list.json --max-tool-schema-bytes 5000 --fail-on medium
```

Byte counts use the stable key-sorted serialization, so budgets are
comparable across runs and safe to gate in CI.

## Catalog loading strategy: lazy is not always cheaper

Field reports conflict: hiding most tool schemas behind a dispatcher can
cut catalog tokens sharply, but every schema expansion costs an extra
round trip — for a small catalog, lazy loading is slower *and* pricier.
v0.5.0 prices the tradeoff with your own numbers instead of a slogan:

- **MCA024** — catalog past the routing ceiling (default 64 tools,
  `--routing-ceiling` to change; high severity past 2×), where published
  benchmarks show tool-selection quality degrading.
- **MCA025** — confusable tool names that differ only in separators/case.
- `summary.catalog` recommends **full** (small catalogs),
  **signature-first** (mid-size, when name + parameter names + short
  description would cut ≥30%), or **dispatcher** (past the ceiling), with
  full vs signature-only token estimates side by side.

```bash
npm run example:catalog  # synthetic 73-tool tools/list: 6,408 full vs ~2,122 signature tokens
npx mcp-context-auditor scan tools-list.json --routing-ceiling 64 --fail-on medium
```

## Unicode hygiene: the invisible token tax

Two visually identical tool descriptions can cost very different amounts.
Decomposed (NFD) text — `Cafe\u0301` instead of `Café`, decomposed Hangul
jamo instead of syllables — carries extra combining code points that many
tokenizers charge for, produces different bytes than the NFC form (so
prompt-cache prefixes and exact-match routing miss), and is invisible in
review. Worse, zero-width and bidirectional control characters can hide
instruction text from a human reviewer while the model still reads it.

v0.6.0 audits both:

- **MCA026** — tool definition text that is not NFC-normalized, reported
  with the exact extra code points / UTF-8 bytes versus the NFC form
  (medium severity past 20 extra code points).
- **MCA027** — invisible or bidirectional control characters in tool
  names, descriptions, or schemas (high severity when bidi controls are
  present). Reports carry counts only, never the raw characters.
- `summary.unicode` totals affected tools and the aggregate delta;
  `analyzeUnicodeText` / `analyzeToolUnicode` are exported for CI use.
  SARIF results now carry stable `partialFingerprints` so code-scanning
  UIs can deduplicate findings across runs.

```bash
npm run example:unicode  # synthetic tools/list: +28 code points / +44 bytes NFD tax, 1 hidden-char tool
npx mcp-context-auditor scan tools-list.json --format sarif > mcp-audit.sarif
```

Normalize definitions to NFC and strip hidden controls before publishing;
the fix is one `.normalize("NFC")` in your server's build step.

## Server instructions: will the client consult you at all?

The `instructions` string from the MCP initialize result steers whether a
client consults a server. In one reported experiment, servers that said
"check me first" were consulted in 40/40 runs while servers without
instructions were skipped 20/20. v0.7.0 audits snapshot inputs (plain
launch configs carry no instructions and are not flagged):

- **MCA028** — a snapshot server exposes tools but its instructions are
  empty; clients may never consult it.
- **MCA029** — two or more servers each demand to be checked first;
  competing check-first claims waste calls and make routing unpredictable.
- **MCA030** — instructions claim read-only access while write-capable
  tools (`write_*`, `delete_*`, `execute_*`, ...) are exposed.
- `summary.instructions` totals snapshot servers and each mismatch;
  `analyzeInstructions` is exported for CI use.

```bash
npm run example:instructions  # synthetic 3-server snapshot: MCA028 + MCA029 + MCA030
```

## Paid-tool cost gates: can the agent bound one call's charge?

More MCP tools bill per call — search, enrichment, image generation. A
spend cap that lives only in a provider dashboard cannot be enforced per
call, and an agent in a retry loop has no argument to pass that says
"spend at most this much". v0.8.0 audits the tools that advertise billing
in their own name or description (explicitly free tools are not flagged):

- **MCA032** — paid tool with no cost-cap argument (`max_cost`,
  `budget_usd`, `spend_limit`, ...) in its `inputSchema`.
- **MCA033** — the cap exists but is optional, so the agent can omit it
  and spend without a per-call bound.
- **MCA034** — batch paid tool that never states its partial-success
  billing rule: are failed items charged, refunded, or free?
- `summary.costGates` lists every paid tool with its cap, whether the cap
  is required, and the batch/partial-billing state; Markdown renders the
  same as a table. `analyzeCostGates` is exported for CI use.

```bash
npm run example:paid   # synthetic tools/list: 3 paid tools, MCA032 + MCA033 + MCA034, score 89/100
```

The fix on the server side is one required argument and a refusal:
accept `max_cost_usd`, estimate before running, and refuse calls that
would exceed it — then a session budget is enforceable by the client
instead of discovered on the invoice.

## Tool annotations: hints that contradict the tool

Tool annotations carry pessimistic spec defaults: omit `readOnlyHint` and
it reads as `false`; omit `destructiveHint` or `openWorldHint` and they
read as `true`. So a partially annotated read tool still looks like a
destructive open-world write to clients that gate on hints — the shape
of a review rejection — while the dangerous direction is a hint that
*understates* the tool: `readOnlyHint:true` on a delete tool can talk a
client out of the confirmation the call deserved. v0.9.0 audits tools
that carry an `annotations` object (unannotated tools keep the safe
defaults and are counted, not flagged):

- **MCA035** — contradictory hints (`readOnlyHint:true` with
  `destructiveHint:true`; the latter is only meaningful when the former
  is false).
- **MCA036** — `readOnlyHint:true` on a tool whose name says it writes,
  deletes, sends, or executes (high).
- **MCA037** — `destructiveHint:false` (additive only) on a tool whose
  name/description says it deletes, drops, purges, or overwrites (high).
- **MCA038** — `openWorldHint:false` (closed domain) on a tool that
  reaches the web, email, webhooks, or another external system.
- **MCA039** — `idempotentHint:true` on an append/increment/send/charge
  tool with no upsert, dedup, or idempotency-key evidence in its
  description — a retrying client would duplicate the effect.
- **MCA040** — annotations that will not read the way the author thinks:
  a non-boolean hint clients may ignore, or a partially annotated
  read-looking tool that omits `readOnlyHint` and falls into the
  destructive-by-default trap.
- `summary.annotations` reports annotated/unannotated counts and each
  annotated tool's *effective* hints with spec defaults applied;
  Markdown renders the same as a table, annotations are covered by the
  lockfile hash, and `analyzeAnnotations` is exported for CI use.
  Name/description signals are heuristics, stated in each finding so a
  human can overrule them.

```bash
npm run example:annotations   # synthetic tools/list: one tool per rule, MCA035–040, score 27/100
```

## Timeout is not failure: the unknown third outcome

A tool call has three outcomes, not two: success, explicit failure, and
**unknown** — the request timed out or the connection dropped after the
server may already have applied the effect. For a side-effecting tool
that is long-running, paid, or destructive, an unstated timeout rule
leaves the agent guessing whether to retry, and a retry with no
idempotency key duplicates the charge, message, or record. v0.10.0
audits exactly that shape (ordinary fast tools are counted, not
flagged):

- **MCA041** — at-risk tool that never states its timeout/unknown-outcome
  rule: did the effect apply, and how does the agent check before
  retrying? (high when paid or destructive)
- **MCA042** — at-risk tool with no idempotency/dedup key argument and no
  idempotency evidence, so a retry after an unknown timeout can
  duplicate the effect.
- **MCA043** — description says errors are returned in-band (error
  message, `success:false`, never throws) but never mentions
  `isError:true`, so a failure can be read as a successful result.
- `summary.timeoutSafety` lists each at-risk tool with its long-running/
  paid/destructive signals, idempotency key, and whether a timeout rule
  is stated; Markdown renders the same as a table and
  `analyzeTimeoutSafety` is exported for CI use.

```bash
npm run example:timeout   # synthetic tools/list: MCA041 + MCA042 + MCA043, score 68/100
```

## Pre-install card: one page before you trust a server

The full report is for fixing; the card is for deciding. `--format card`
folds all 55 MCA checks into ten rows — launch & transport, secrets &
injection, context tax, server instructions, paid-tool cost gates,
annotation honesty, timeout / unknown outcome, cross-server
combinations, output budget — with a single verdict:
**install**, **caution** (warnings only), or **fix-first** (any
high-severity finding), the top blockers named, and the concrete next
actions. It is derived purely from the audit findings, so it can never
disagree with the full report:

```bash
npx mcp-context-auditor scan .mcp.json --format card
npm run example:card   # timeout example: verdict fix-first, MCA041 blocker
```

`buildInstallCard(report)` and `formatInstallCard(report)` are exported
for CI gates and PR comments.

## Lock MCP drift in CI

Create a deterministic lockfile:

```bash
npx mcp-context-auditor lock .mcp.json --out mcp.lock.json
git add .mcp.json mcp.lock.json
```

Then fail CI when a server, launch command, tool, description, or schema changes without a lock update:

```yaml
- name: Audit MCP context
  run: |
    npx mcp-context-auditor scan .mcp.json --max-tokens 8000
    npx mcp-context-auditor check .mcp.json --lock mcp.lock.json
```

Compare two locks or a lock against a new config:

```bash
npx mcp-context-auditor diff mcp.lock.json .mcp.json --format markdown
```

Since v0.15.0 the lockfile (`lockfileVersion: 2`) also stores a
per-tool, per-field fingerprint (description / inputSchema /
outputSchema / annotations hashes — never the definitions or secret
values), so a drift report names *which* tool changed and *what kind*
of field changed, instead of only "the server hash moved". Real output:

```markdown
# MCP Lock Diff

⚠️ MCP configuration drift detected.

- Changed server: docs (token delta +11)
  - Changed tool: search_docs (description, annotations changed since the lock)
```

This is a read-only, CI-friendly lockfile diff: it does not intercept
calls at runtime or block a changed tool from being invoked — it makes
the change impossible to merge unnoticed. `lockfileVersion: 1` locks
still diff, degrading to server-level detail with an explicit note;
re-lock once to get per-tool detail.

Secret **values** are intentionally excluded from hashes and reports. Rotating a credential should not require a lockfile change; adding a new secret-like key does.

## Library API

```js
import { adviseCatalogStrategy, analyzeAnnotations, analyzeCostGates, analyzeEgress, analyzeInstructions, analyzeLaunchPinning, analyzeLocalTransport, analyzeOutputBudget, analyzePagination, analyzeTimeoutSafety, analyzeUnicodeText, auditConfig, buildInstallCard, createLock, diffLocks, parseJsonc } from "mcp-context-auditor";

const config = parseJsonc(configText);
const report = auditConfig(config, { maxTotalTokens: 8000 });
console.log(report.summary); // servers, tools, estimatedTokens, score, findings

const lock = createLock(config);
const drift = diffLocks(lock, nextConfig);
if (!drift.ok) throw new Error("MCP configuration drift detected");
```

## Prompt-cache stability and monthly cost

Tool definitions sit at the front of the prompt-cache prefix. If a description
embeds a timestamp, today's date, a session/request ID, or a template
placeholder, the serialized tool block changes between requests and the cached
system prompt and conversation behind it are invalidated too — a setup meant
to save tokens can end up costing more. MCA017 flags that volatile text;
move live values into tool **results**, not definitions, and keep tool order
and descriptions byte-stable.

Price the catalog with your own provider rates (nothing is hard-coded):

```bash
npx mcp-context-auditor scan .mcp.json --format markdown \
  --requests-per-day 1000 --price-per-million 3 --cache-hit-rate 0.9
```

Example output on `examples/volatile.mcp.json` (132 estimated tokens):
$11.88/month uncached vs $2.26/month at a 90% cache hit rate — breaking the
prefix forfeits roughly $9.62/month at that volume. `--cached-price-per-million`
overrides the default cached rate (10% of input).

## Token estimates

Token counts use a transparent, stable character-based heuristic (roughly four characters per token). They are designed for budgets, comparisons, and regression detection — not as a replacement for a model-specific tokenizer.

## Exit codes

- `0` — no findings at the selected threshold / no lock drift
- `1` — findings or drift detected
- `2` — usage or input error

## Roadmap

- Live `tools/list` capture from a running server (snapshot files work today)
- Per-model tokenizer adapters
- Allowlist policies for approved high-risk tools
- GitHub Action wrapper with PR annotations
- Config adapters for more MCP clients

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports should follow [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Use in GitHub Actions

```yaml
- uses: sivien10969/mcp-context-auditor@v0.7.0
  with:
    config: .mcp.json
    format: markdown
    fail-on: high
```

## Maintainer automation in this repo

This repository dogfoods the workflow it recommends: Codex reviews pull
requests (`.github/workflows/codex-review.yml`, two-job key isolation per
the official `openai/codex-action` guidance), issues are auto-labeled by
topic, and `v*` tags publish a tested GitHub Release with generated notes.
The auditor itself is hardened against hostile configs: 10 MB input cap,
recursion depth caps, deterministic fuzz tests, and secret values are
never printed — key names only.

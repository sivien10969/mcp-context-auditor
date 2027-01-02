# Changelog

## 0.16.0 - 2027-01-02

- Egress inventory (`summary.egress` + Markdown `## Egress inventory`):
  one config-layer table of what can leave the machine — per enabled
  server, destination host (stdio stays `local process`, runtime
  network behaviour is not guessed), fetch/upload/webhook/send tools,
  data-carrying parameter names, env/header key names only (values
  never reported), and `retention: "unknown"` because configs do not
  state it. Tool arguments to a remote server leave by construction,
  so remote rows list data-carrying params even without an
  egress-advertising tool; loopback HTTP is not counted as network
  egress. No new finding code — secret x egress rows annotate the
  existing MCA046 pair. No surface found is stated with its boundary:
  a config inventory does not prove a local process makes no outbound
  calls at runtime. `analyzeEgress` exported. Synthetic
  `examples/egress.mcp.json` + `npm run example:egress`. 6 new tests
  (119 total).

## 0.15.0 - 2027-01-01

- Local-transport audit (MCA053–055), config layer only — nothing is
  started, connected to, executed, or read from disk. MCA053 flags
  binds beyond loopback (`--host 0.0.0.0` high, LAN address/URL
  medium). MCA054 flags a local HTTP server with no Host/Origin guard
  visible in the config, worded as unknown rather than proven
  unguarded. MCA055 flags secret-file references (`--token-file`,
  `API_KEY_FILE`, …) by key and path only, prompting a 0600 check;
  contents are never read and non-path secret values never enter the
  report. Plain HTTP on loopback no longer trips MCA005 (the normal
  local pattern, now covered by MCA053/MCA054). `summary.localTransport`
  + Markdown section; `analyzeLocalTransport`/`classifyHost` exported.
  Synthetic `examples/local-transport.mcp.json` +
  `npm run example:local`.
- Per-tool lockfile fingerprints (`lockfileVersion: 2`): each tool's
  description/inputSchema/outputSchema/annotations are hashed
  separately, so `diff` names the changed tool and field class instead
  of only a moved server hash. Read-only CI diff — no runtime
  interception is claimed. `lockfileVersion: 1` locks still diff,
  degrading to server-level detail with an explicit note.
  `examples/mcp.lock.json` regenerated as v2. 11 new tests (113 total).

## 0.14.0 - 2026-12-30

- Pagination-completeness audit (MCA050–052): bounding a return is half
  a contract. MCA050 flags list/search tools with a page-size parameter
  but no continuation input (cursor/offset/page) and no
  has_more/total/next_cursor signal — 20 invoices returned, is there a
  21st? MCA051 flags a cursor with no termination signal. MCA052 flags
  a tools/list snapshot still carrying nextCursor: a partial catalog
  audited as complete understates every other check. `nextCursor` is
  now preserved through normalization; `summary.pagination` + Markdown
  table + verdict-card pagination row (52 checks, ten rows);
  `analyzePagination` exported. Synthetic
  `examples/pagination.tools-list.json` + `npm run example:pagination`.
  6 new tests (102 total).

## 0.13.0 - 2026-12-26

- Output-budget audit (MCA047–049): the catalog tax is paid before the
  first call, a tool result after it — one unbounded list/log dump can
  evict the conversation. MCA047 flags bulk-return tools
  (list/search/fetch/log/dump) with no limit/page-size/cursor/max-bytes/
  summary parameter and no stated cap (high for an explicit all/full/
  entire return); MCA048 flags limit-style parameters with no schema
  `maximum`, where the bound is decorative; MCA049 flags bounded bulk
  tools with no `outputSchema` and no stated return shape.
  `outputSchema` is now preserved through normalization and the
  lockfile hash. `summary.outputBudget` + Markdown table + verdict-card
  output-budget row (49 checks, nine rows); `analyzeOutputBudget`
  exported. Synthetic `examples/output-budget.tools-list.json` +
  `npm run example:output`; the safe example now bounds its search tool
  for real. 6 new tests (96 total).

## 0.12.0 - 2026-12-24

- Cross-server combination audit (MCA044–046): individually benign
  servers compose into command execution or exfiltration. MCA044
  (high) flags file-write x git/VCS — writing `.git/config`
  (`core.fsmonitor` / `core.hooksPath`) makes the next git status call
  run an arbitrary command; a stated `.git` read-only/exclusion guard
  downgrades it to medium. MCA045 flags file-write x config-executor
  (package manager / Docker / make / CI), MCA046 secret-access x
  network-egress. Enabled, distinct servers only; `--read-only` write
  servers do not pair. `summary.combinations` + Markdown table +
  verdict-card row; `analyzeCombinations` exported. Synthetic
  `examples/combinations.mcp.json` + `npm run example:combinations`;
  5 new tests.

## 0.11.0 - 2026-12-21

- Pre-install verdict card (`--format card`): all 43 MCA checks fold
  into seven rows (launch & transport, secrets & injection, context
  tax, server instructions, paid-tool cost gates, annotation honesty,
  timeout / unknown outcome) with one verdict — install, caution
  (warnings only), or fix-first (any high-severity finding) — plus the
  top blockers and concrete next actions. Derived purely from the
  audit findings, so the card can never disagree with the full report.
  `buildInstallCard` / `formatInstallCard` exported;
  `npm run example:card` renders the timeout example as fix-first with
  the MCA041 blocker. 5 new tests (85 total).

## 0.10.0 - 2026-12-20

- Timeout / unknown-outcome safety audit (MCA041–043): a timed-out tool
  call is unknown, not failed — the effect may already have applied.
  Side-effecting tools that are long-running, paid, or destructive are
  checked for a stated timeout rule (MCA041, high when paid/destructive)
  and an idempotency/dedup key or idempotency evidence so a retry cannot
  duplicate the effect (MCA042). MCA043 flags descriptions that return
  errors in-band (error message / success:false / never throws) with no
  isError mention, where a failure can be read as success. Ordinary fast
  tools are counted, not flagged.
- `summary.timeoutSafety` lists at-risk tools with their signals,
  Markdown renders a Timeout / unknown-outcome safety table, and
  `analyzeTimeoutSafety` is exported. Synthetic
  `examples/timeout.tools-list.json` + `npm run example:timeout`
  (MCA041+042+043, score 68/100); 5 new tests (80 total).

## 0.9.0 - 2026-12-20

- Tool-annotation consistency audit (MCA035–040): tools carrying an
  `annotations` object are checked against the spec's pessimistic hint
  defaults (omitted readOnlyHint=false, destructiveHint/openWorldHint=
  true, idempotentHint=false). MCA035 contradictory readOnly+destructive
  hints, MCA036 readOnlyHint:true on a write/delete/send/execute-named
  tool (high), MCA037 destructiveHint:false on a delete/drop/purge tool
  (high), MCA038 openWorldHint:false on a web/email/webhook tool,
  MCA039 idempotentHint:true on an append/increment/send/charge tool
  with no dedup evidence, MCA040 non-boolean hints or a partially
  annotated read-looking tool that omits readOnlyHint and defaults to
  destructive. Unannotated tools are counted, not flagged.
- `summary.annotations` lists effective hints with defaults applied,
  Markdown renders a Tool annotations table, annotations are covered by
  the lockfile hash, and `analyzeAnnotations` is exported. Synthetic
  `examples/annotations.tools-list.json` + `npm run example:annotations`
  (one tool per rule, MCA035–040, score 27/100 including capability
  findings); 8 new tests (75 total).

## 0.8.0 - 2026-12-19

- Paid-tool cost-gate audit: tools that advertise billing in their name or
  description are checked for a per-call cost cap. MCA032 flags a paid tool
  with no cost-cap argument (`max_cost`, `budget_usd`, `spend_limit`, ...),
  MCA033 a cap that is optional so the agent can omit it, and MCA034 a batch
  paid tool that does not state its partial-success billing rule (are failed
  items charged?). Explicitly free tools are not flagged.
- `summary.costGates` lists every paid tool with cap/required/batch state,
  Markdown renders a Paid-tool cost gates table, and `analyzeCostGates` is
  exported. Synthetic `examples/paid-tools.tools-list.json` +
  `npm run example:paid` (3 paid tools, MCA032+033+034, score 89/100);
  5 new tests (67 total).

## 0.7.1 - 2026-12-19

- Floating-version pinning audit (MCA031): `npx`/`uvx` launch args without an
  exact pinned version are flagged (medium); `summary.pinning` lists pinned
  and floating entries. Fixes VERSION reporting 0.6.0 in the 0.7.0 package,
  with a test locking VERSION to package.json (62 tests total).

## 0.7.0 - 2026-12-18

- Server instructions audit (snapshot inputs only; plain launch configs
  are not flagged): MCA028 empty instructions on a server with tools,
  MCA029 two or more servers each demanding to be checked first,
  MCA030 read-only instructions while write-capable tools are exposed.
  `summary.instructions`, exported `analyzeInstructions`,
  `examples/instructions.mcp.json` + `npm run example:instructions`;
  5 new tests (59 total).

## 0.6.0 - 2026-12-17

- Unicode hygiene audit: MCA026 flags tool definition text that is not
  NFC-normalized, with the exact extra code points / UTF-8 bytes versus
  the NFC form (decomposed text looks identical but can tokenize far more
  expensively, miss prompt-cache prefixes, and defeat exact-match
  routing). MCA027 flags invisible and bidirectional control characters
  in tool names/descriptions/schemas (high severity for bidi controls),
  which can hide instruction text from human reviewers while the model
  still reads it; reports carry counts only, never raw characters.
- `summary.unicode` totals, Markdown Unicode hygiene section, and
  exported `analyzeUnicodeText` / `analyzeToolUnicode`.
- SARIF results carry stable `partialFingerprints` and rules carry
  `helpUri`, so code-scanning UIs deduplicate findings across runs.
- `examples/unicode.tools-list.json` (synthetic) + `npm run
  example:unicode`; 3 new tests (54 total).

## 0.5.0 - 2026-12-16

- Catalog loading strategy advisor: `summary.catalog` recommends full,
  signature-first, or dispatcher loading from the catalog's own numbers
  (full vs signature-only token estimates, savings percent), because lazy
  loading's extra round trips make it a loss for small catalogs.
  `adviseCatalogStrategy` and `estimateSignatureTokens` exported.
- MCA024 flags catalogs past the routing ceiling (default 64 tools,
  `--routing-ceiling`; high past 2x). MCA025 flags confusable tool names
  that differ only in separators/case.
- `examples/large-catalog.tools-list.json` (synthetic 73 tools) +
  `npm run example:catalog`; 4 new tests (51 total).

## 0.4.0 - 2026-12-16

- MCA021 flags sensitive-named string parameters (`command`, `path`,
  `url`, `sql`, ...) with no enum/const/pattern/maxLength/format
  constraint; `analyzeSchemaConstraints` exported.
- MCA022 flags instruction-override language in tool descriptions
  (prompt-injection patterns); MCA023 flags hardcoded credential values
  in env/headers, reported by key name only, values never printed.
- Parser hardening: 10 MB input cap, recursion depth caps in
  `stableStringify`/schema walks, deterministic fuzz tests (47 total).
- Composite GitHub Action (`action.yml`) so other repos can gate MCP
  configs in CI with one `uses:` line.
- Maintainer automation: Codex PR review workflow (two-job key
  isolation, skips cleanly without the API-key secret), keyword issue
  triage labeling, tag-driven tested releases with generated notes.

## 0.3.0 - 2026-12-15

- Schema budget audit: `analyzeSchema` measures serialized bytes, estimated
  tokens, depth, property/enum volume, and combinators per tool.
- MCA018 flags root-level `anyOf`/`oneOf`/`allOf` in `inputSchema` (some
  clients prune or silently drop fields they cannot flatten).
- MCA019 flags `inputSchema` over the per-tool byte budget (default 5,000
  bytes; `--max-tool-schema-bytes`, high severity past 4x). MCA020 flags
  nesting past the depth budget (default 10).
- `summary.schema` totals plus five-largest-tools ranking in JSON and a
  Schema budget table in Markdown; per-tool `schemaBytes`/`schemaDepth`/
  `rootCombinators` in reports.
- Raw `tools/list` JSON-RPC snapshots (`{result:{tools:[...]}}`) scan
  directly; `examples/schema-bloat.tools-list.json` + `npm run example:schema`.
- 7 new tests (38 total).

## 0.2.0 - 2026-12-14

- Flag volatile tool-definition text (MCA017): timestamps, dates, UUIDs,
  template placeholders, and live-data wording that break prompt-cache prefixes.
- Add `summary.cache` prefix-stability reporting to JSON and Markdown output.
- Add monthly catalog cost projection (`estimateCost`, `--requests-per-day`,
  `--price-per-million`, `--cached-price-per-million`, `--cache-hit-rate`)
  using caller-supplied provider rates; no pricing is hard-coded.
- Add `examples/volatile.mcp.json` and 5 new tests (31 total).

## 0.1.0 - 2026-12-14

- Initial public beta.
- Scan Claude/Codex/Cursor/VS Code MCP JSON and JSONC configs.
- Estimate server/tool context tokens and flag duplicate, bloated, shell, write, network, and secret-related tools.
- Generate deterministic `mcp.lock.json` files with secret values redacted.
- Detect lock drift and emit JSON, Markdown, and SARIF reports.

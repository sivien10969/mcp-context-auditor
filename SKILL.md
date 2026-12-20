---
name: mcp-context-auditor
description: Audit an MCP configuration or tools/list snapshot for context-window bloat, schema byte budgets and root-combinator field-drop risk, risky tools (shell, secrets, write, network), unconstrained sensitive parameters, instruction-override language in tool descriptions, hardcoded credentials, unpinned/floating-version launchers, paid tools with no required cost cap, contradictory or understated tool annotations (readOnlyHint/destructiveHint/idempotentHint/openWorldHint), plaintext HTTP endpoints, and schema drift before trusting or merging it. Use whenever the user adds, edits, reviews, or asks about an MCP server config for Claude, Codex, Cursor, or VS Code.
---

# MCP Context Auditor

An MCP config decides what tools an agent can call and how many context
tokens their schemas burn on every request. Treat a new or changed config
like code under review: audit it before enabling it, and lock it so silent
drift fails CI.

## When to use

- The user adds, removes, or edits an MCP server in `.mcp.json`,
  `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, or a
  similar file.
- The user asks why an agent is slow, why context fills up, or what tools an
  agent actually has access to.
- A pull request changes an MCP config and you need a reviewable diff of the
  capability surface.

## Workflow

1. **Audit first, enable second.** Do not start a newly added MCP server
   before scanning its config entry.
2. **Run the scanner** (zero dependencies, Node.js 20+):

   ```bash
   npx mcp-context-auditor@0.9.0 scan .mcp.json --format markdown
   ```

   For a budget gate, add `--max-tokens 8000 --fail-on medium`. For CI
   code-scanning, use `--format sarif`.
3. **Report findings by severity**, not as a raw dump. Call out, in order:
   shell/secret/write tools, unpinned package-runner launchers, plaintext
   HTTP endpoints, duplicate tools that make routing ambiguous, and the
   estimated token cost per server, plus any MCA017 volatile tool text
   (timestamps, dates, session IDs, placeholders) that would break the
   prompt-cache prefix, and any MCA018/MCA019 schema findings (root-level
   anyOf/oneOf/allOf that some clients silently drop fields from, or an
   inputSchema over the 5,000-byte per-tool budget that may be truncated;
   `--max-tool-schema-bytes` adjusts the budget), plus the v0.4.0 rules:
   MCA021 unconstrained sensitive string parameters (`command`, `path`,
   `url`, `sql`, ... with no enum/const/pattern/maxLength/format),
   MCA022 instruction-override language in tool descriptions, and
   MCA023 hardcoded credential values in env/headers (key names only,
   values never printed). A raw tools/list
   JSON-RPC snapshot can be scanned directly. For a monthly cost projection add
   `--requests-per-day <n> --price-per-million <usd> --cache-hit-rate <0..1>`
   with the user's own provider rates; never invent pricing. Reports contain
   secret key names only,
   never values — keep it that way when quoting them. For large catalogs also report MCA024 (past the 64-tool routing ceiling, `--routing-ceiling`), MCA025 confusable tool names, and the `summary.catalog` recommendation (full vs signature-first vs dispatcher) with its full/signature token estimates; lazy loading is not automatically cheaper for small catalogs. Also report MCA026 (non-NFC tool text, with its extra code points/bytes vs NFC) and MCA027 (invisible/bidi control characters that can hide instructions from reviewers) plus `summary.unicode` totals when present. For snapshot inputs also report MCA028 (empty server instructions — clients may never consult the server), MCA029 (two or more servers each demanding to be checked first), and MCA030 (read-only instructions while write-capable tools are exposed) plus `summary.instructions`; plain launch configs carry no instructions and are not flagged. Also report MCA031 (floating package version in an npx/uvx launch spec — pin an exact version) plus `summary.pinning`, and the paid-tool cost gates MCA032 (billed tool with no cost-cap argument), MCA033 (cap optional, so the agent can omit it), MCA034 (batch paid tool silent on whether failed items are charged) plus `summary.costGates`; explicitly free tools are not flagged. Also report the tool-annotation rules MCA035 (readOnlyHint+destructiveHint contradiction), MCA036 (readOnlyHint:true on a write/delete/send/execute-named tool), MCA037 (destructiveHint:false on a delete/drop/purge tool), MCA038 (openWorldHint:false on a web/email/webhook tool), MCA039 (idempotentHint:true on an append/increment/send/charge tool with no dedup evidence), and MCA040 (non-boolean hint, or a partially annotated read-looking tool omitting readOnlyHint so spec defaults make it destructive) plus `summary.annotations` effective hints; unannotated tools keep the pessimistic defaults and are counted, not flagged.
4. **Lock the surface** once the config is approved:

   ```bash
   npx mcp-context-auditor@0.9.0 lock .mcp.json --out mcp.lock.json
   npx mcp-context-auditor@0.9.0 check .mcp.json --lock mcp.lock.json
   ```

   `check` exits 1 when a server, launch command, tool, description, or
   schema changes without a lock update in the same change. Secret values
   are excluded from the hash, so credential rotation does not churn the
   lock; adding a new secret-like key does.
5. **Gate it in CI** with the composite GitHub Action, one `uses:` line:

   ```yaml
   - uses: sivien10969/mcp-context-auditor@v0.5.0
     with:
       config: .mcp.json
       fail-on: high
   ```

6. **Decide explicitly.** If a high-risk tool is genuinely needed, say so in
   the change description rather than silently accepting the finding. Never
   edit the lockfile by hand to make `check` pass.

## Exit codes

- `0` — no findings at the selected threshold / no lock drift
- `1` — findings or drift detected; stop and review before proceeding
- `2` — usage or input error; fix the invocation, do not skip the audit

## Honest limitations

- Token counts are a character heuristic (roughly 4 characters per token):
  good for budgets and regression detection, not a model tokenizer.
- Tools discovered only at runtime via `tools/list` must be snapshotted into
  the config/manifest first; the auditor reads embedded tool definitions.
- A clean scan means no known risky pattern was found. It does not prove a
  server is trustworthy.

Full docs: https://github.com/sivien10969/mcp-context-auditor#readme
Apache-2.0. Maintained by Siven Yuan.

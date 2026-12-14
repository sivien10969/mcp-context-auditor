# Changelog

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

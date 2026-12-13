# Changelog

## 0.1.0 - 2026-12-14

- Initial public beta.
- Scan Claude/Codex/Cursor/VS Code MCP JSON and JSONC configs.
- Estimate server/tool context tokens and flag duplicate, bloated, shell, write, network, and secret-related tools.
- Generate deterministic `mcp.lock.json` files with secret values redacted.
- Detect lock drift and emit JSON, Markdown, and SARIF reports.

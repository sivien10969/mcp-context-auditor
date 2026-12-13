# Contributing

Thanks for helping make MCP configurations safer and cheaper to run.

## Development

Requirements: Node.js 20 or newer. There are no runtime dependencies.

```bash
npm test
npm run example:safe
npm run example:check
```

## Pull requests

- Add tests for new config formats, audit rules, and report formats.
- Never include real credentials in fixtures; use obvious redacted placeholders.
- Keep token estimation deterministic and document heuristic changes.
- Explain false-positive/false-negative tradeoffs for new risk rules.
- Update README examples when CLI behavior changes.

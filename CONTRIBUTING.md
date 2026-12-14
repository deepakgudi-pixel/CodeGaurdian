# Contributing to Code Guardian

## Setup

Requires **Git** and **Node.js 22.16 or later**.

```sh
git clone https://github.com/deepakgudi-pixel/CodeGaurdian.git
cd CodeGaurdian
npm ci
```

Run the interactive demo (`http://127.0.0.1:4317`) or the multi-repo workspace (`http://127.0.0.1:4318`):

```sh
npm run demo
npm start
```

## Running Tests & Verification

Before opening a PR, run:

```sh
npm run check               # Node syntax check across src/, eval/, test/, extensions/, scripts/
npm test                    # Full integration and regression suite
npm run security:audit      # Independent self-security audit of Code Guardian
npm run gate:precommit      # Pre-commit gate against staged changes
```

You can also run the evaluation and performance benchmarks:

```sh
npm run accuracy            # Local DOM regression cases
npm run accuracy:synthetic  # 776 paired JS/TS synthetic cases
npm run accuracy:mozilla    # Mozilla DOM sanitizer benchmark
npm run accuracy:external   # Microsoft SDL & React benchmark
npm run benchmark           # Snapshot performance benchmark
```

## How to Add a Detection Rule

1. **Implement the rule** inside `plugins` in `src/analysis/checks.mjs`:
   - Each plugin exposes `{ run: (file, source, ctx) => [...] }` (sync or async) returning `[line, severity, message, suggestion]` tuples (`severity` is `'high'`, `'medium'`, or `'low'`).
   - Prefer Tree-sitter AST traversal (`parse` / `safeParse` and `runScopedFlow` in `src/analysis/scope-flow.mjs`) over raw line regexes to avoid false positives in comments, types, and sanitized code.
   - Any plugin added to `plugins` is automatically registered as a `check_<name>` tool on the MCP server (`src/mcp/server.mjs`).
2. **Verify review scope**: Supported web extensions are defined in `src/analysis/web-scope.mjs` (`webFile`).
3. **Add tests**: Add both positive detections and safe false-positive cases using fake values in `test/verify.test.mjs` (and DOM cases in `eval/detection.mjs` when relevant). Do not weaken existing assertions or add new debt to `config/gate-baseline.json`.
4. **Verify**: Run `npm run check`, `npm test`, `npm run security:audit`, and `npm run accuracy` / `npm run accuracy:synthetic`.

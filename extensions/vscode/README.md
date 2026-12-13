# Code Guardian for VS Code

Web development findings from your own [Code Guardian](../../README.md) installation, drawn inline as you edit.

## Install

1. Install Code Guardian and its dependencies somewhere trusted:

   ```sh
   git clone https://github.com/deepakgudi-pixel/CodeGaurdian.git code-guardian
   cd code-guardian && npm ci
   ```

2. Install the extension from the `.vsix` (or run it from `extensions/vscode` in the repository during development).
3. Set **both** of these in your user settings:

   ```jsonc
   {
     "codeGuardian.guardianPath": "/absolute/path/to/code-guardian",
     "codeGuardian.nodePath": "/absolute/path/to/node"
   }
   ```

   `guardianPath` must point at the folder containing `src/entry/ci.mjs`. The extension does not bundle the scanner or its dependencies — it runs the CLI from your installation, so upgrades are just `git pull && npm ci`.

`nodePath` is optional and only needed when VS Code cannot find Node on `PATH` (common with nvm or a GUI-launched editor). Node.js 22.16 or later is required.

## What you get

| Surface | Behaviour |
| --- | --- |
| Save a file | Scans that one file (≈0.4 s) and shows security findings inline |
| Problems panel | One diagnostic per finding, with the check name and suggested fix |
| Status bar shield | Score and verdict; click to run the full workspace gate |
| **Scan Current File** | On-demand single-file scan |
| **Check CI Merge Gate** | Same gate your GitHub Action runs |
| **Open Review Console** | Opens the dashboard (`dashboardUrl`, default port 4317) |
| **Clear Diagnostics** | Clears all editor markers |

## Signal, not noise

Editor diagnostics show **security checks only** — `secrets`, `injection`, `paths`, `dom`, `network`, `error_handling`. Code-quality metrics (`duplication`, `complexity`, `dead_code`, `hygiene`, `css`) stay in the Review Console and the CI summary, where they belong.

`codeGuardian.ignoreFixturePaths` (default `true`) skips `test/`, `tests/`, `spec/`, `fixtures/`, `eval/` and `**/*.test.*` on workspace scans, because fixtures intentionally contain dangerous-looking code. Scanning a test file explicitly always shows its findings.

Change the check list with `codeGuardian.editorChecks`.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `codeGuardian.guardianPath` | `""` | **Required.** Code Guardian install folder. |
| `codeGuardian.nodePath` | `"node"` | Node 22.16+ executable. |
| `codeGuardian.policyPath` | `""` | Optional JSON gate policy. |
| `codeGuardian.scanOnSave` | `true` | Scan the saved file automatically. |
| `codeGuardian.editorChecks` | security checks | Checks shown inline. |
| `codeGuardian.ignoreFixturePaths` | `true` | Skip fixtures/test paths on workspace scans. |
| `codeGuardian.dashboardUrl` | `http://127.0.0.1:4317` | Review console URL. |

## Packaging

```sh
cd extensions/vscode
npx --yes @vscode/vsce package --out code-guardian.vsix
```

`*.vsix` is a build artifact and is not committed. Workspaces are treated as untrusted by default, so the extension only runs in trusted folders.

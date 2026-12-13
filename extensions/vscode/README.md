# Code Guardian for VS Code

Install the VSIX, then set `codeGuardian.guardianPath` in your user settings to the absolute path of a trusted Code Guardian installation with dependencies installed. The VSIX contains the editor integration. The scanner runs from that installation and requires Node.js 22.16 or later.

Open a trusted workspace and save an eligible file. Findings appear in Problems. Use **Code Guardian: Scan Current File** for an immediate check or **Code Guardian: Check CI Merge Gate** to review the workspace. **Clear Diagnostics** clears editor markers. **Open Review Console** opens the configured dashboard URL.

Set `codeGuardian.nodePath` to your Node executable if your editor cannot find Node. Set `codeGuardian.policyPath` to a trusted JSON policy. Disable `codeGuardian.scanOnSave` for manual reviews. The direct watcher uses port 4317 and the workspace portal uses port 4318.

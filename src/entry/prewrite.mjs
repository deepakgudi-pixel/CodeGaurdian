import fs from 'node:fs';
import path from 'node:path';
import { checkContent, maxContentBytes } from '../analysis/content.mjs';
import { webFile } from '../analysis/web-scope.mjs';
import { plugins } from '../analysis/checks.mjs';
import { loadPolicy } from '../analysis/policy.mjs';

const mode = process.argv[2] || '--json';

function previewEdit(file, input) {
  const { old_string: old, new_string: replacement, replace_all: all } = input;
  if (!old || typeof old !== 'string' || typeof replacement !== 'string' ||
      (all !== undefined && typeof all !== 'boolean')) throw Error();
  const root = fs.realpathSync('.');
  const target = path.resolve(root, file);
  if (!target.startsWith(root + path.sep) || fs.realpathSync(target) !== target) throw Error();
  const stat = fs.lstatSync(target);
  if (!stat.isFile() || stat.size > maxContentBytes) throw Error();
  const source = new TextDecoder('utf-8', {fatal:true,ignoreBOM:true}).decode(fs.readFileSync(target));
  const parts = source.split(old);
  if (parts.length < 2 || (!all && source.indexOf(old) !== source.lastIndexOf(old))) throw Error();
  if ((parts.length - 1) * replacement.length > maxContentBytes) throw Error();
  return parts.join(replacement);
}

async function review(input) {
  let proposal = input;
  if (mode !== '--json') {
    if (!['--claude','--cursor'].includes(mode)) throw Error();
    const {tool_name: tool, tool_input: args} = input;
    if (!['Write','Edit'].includes(tool)) throw Error();
    const file = args.file_path ?? args.path;
    if (typeof file !== 'string' || !file.trim()) throw Error();
    const content = tool === 'Edit' && webFile(file.replaceAll('\\','/'))
      ? previewEdit(file,args) : args.content ?? args.contents;
    proposal = {file,content};
  }
  return checkContent(proposal,loadPolicy(process.env.GUARDIAN_POLICY,plugins));
}

let result;
try {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > 4 * 1024 * 1024) throw Error();
    chunks.push(chunk);
  }
  result = await review(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))));
} catch {
  result = {verdict:'error',findings:[]};
}
const blocked = ['blocked','error'].includes(result.verdict);
const reason = result.verdict === 'error'
  ? 'Guardian could not verify this change. Check the file, size and hook input.'
  : 'Guardian blocked this change. '+result.findings.map(f=>f.check+' at line '+f.line).join(', ');
if (mode === '--claude') {
  // A clean result must not bypass the host's normal permission prompts.
  console.log(JSON.stringify(blocked ? {hookSpecificOutput:{
    hookEventName:'PreToolUse',permissionDecision:'deny',permissionDecisionReason:reason
  }} : {}));
} else if (mode === '--cursor') {
  console.log(JSON.stringify(blocked ? {decision:'deny',reason,permission:'deny',agent_message:reason,user_message:reason} : {}));
} else {
  console.log(JSON.stringify(result));
  process.exitCode = result.verdict === 'error' ? 2 : blocked ? 1 : 0;
}

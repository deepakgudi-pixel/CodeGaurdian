// Parse pinned third-party tests as data. Never import or execute fixture code.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { z } from 'zod';
import { ModuleGraph, scriptFile } from '../src/analysis/flow.mjs';
import { parse, plugins, moduleInfo } from '../src/analysis/checks.mjs';
import cases from './detection.mjs';
import { syntheticCases } from './evaluation-cases.mjs';
import { language, fingerprint, summarize, regressions } from './evaluation.mjs';

import { loadPolicy } from '../src/analysis/policy.mjs';
const policy = loadPolicy(process.env.GUARDIAN_POLICY, plugins);
const commit = 'daf18a84c96b3e7667faa403e43e5bea9fc0b3b4';
const repositories = {
  'no-inner-html':'microsoft/eslint-plugin-sdl/98439dcebd0d6a1c267d927e1c7d3b7df5675499',
  'no-document-write':'microsoft/eslint-plugin-sdl/98439dcebd0d6a1c267d927e1c7d3b7df5675499',
  'no-insecure-url':'microsoft/eslint-plugin-sdl/98439dcebd0d6a1c267d927e1c7d3b7df5675499',
  'no-danger':'jsx-eslint/eslint-plugin-react/61b91b612eed65386e1d2bda39b9afeb7c92c708'
};
const hashes = {
  'no-danger':'615d2baf2625634481be6c80f20fe15e14fa6814dcdb09dda2b8914ddbd2fdb0',
  'no-document-write':'0e37ae83d94f88d4e3eb3e02c196da3e77936a911a08bab362935ac16fe10fec',
  'no-inner-html':'256cea2aab8e067ab858cdddf408e433aa45269ac7a9fb0eccbeb7b64afa9f4b',
  'no-insecure-url':'276f853a1163067d3035343048f7a37598091a90cd649b05494300f6c4909970',
  property: '7f34e295f0ee1299289097576e4e386e2599f0e89d2988db306ed3c2399100c8',
  method: '64bc15d9ee2c26ab372992f78b3355e3a84b932d2b9809baa9c94a26ac5783e0'
};
function literal(code) {
  if (code?.type === 'binary_expression' && code.childForFieldName('operator')?.text === '+') {
    return literal(code.childForFieldName('left')) + literal(code.childForFieldName('right'));
  }
  if (!['string','template_string'].includes(code?.type) ||
      code.descendantsOfType('template_substitution').length) throw Error('Unsupported fixture ' + code?.startPosition.row + ' ' + code?.type);
  return code.text.slice(1,-1).replace(/\\([\s\S])/g, (_, c) => {
    if (!['$','n','r','t','\\','"', "'", '`'].includes(c)) throw Error('Unexpected escape ' + c);
    return ({ n: '\n', r: '\r', t: '\t' })[c] ?? c;
  });
}
async function fixturesFor(rule, folder) {
  const file = rule + '.js';
  const url = repositories[rule] ? 'https://raw.githubusercontent.com/' + repositories[rule] + '/tests/lib/rules/' + file
    : 'https://raw.githubusercontent.com/mozilla/eslint-plugin-no-unsanitized/' + commit + '/tests/rules/' + file;
  const source = folder ? fs.readFileSync(path.join(folder, file), 'utf8')
    : await (await fetch(url, { signal: AbortSignal.timeout(30000) })).text();
  if (crypto.createHash('sha256').update(source).digest('hex') !== hashes[rule]) {
    throw Error('Unexpected fixture contents for ' + file);
  }
  const tree = await parse('javascript', source);
  const result = [];
  try {
    for (const pair of tree.rootNode.descendantsOfType('pair')) {
      const label = pair.childForFieldName('key').text;
      if (!['valid','invalid'].includes(label)) continue;
      const value = pair.childForFieldName('value');
      const array = value.type === 'array' ? value : value.descendantsOfType('array')[0];
      for (const item of array.namedChildren) {
        if (item.type === 'comment') continue;
        const field = item.namedChildren.find(n => n.childForFieldName('key')?.text === 'code');
        const code = item.type === 'string' ? item : field?.childForFieldName('value');
        const text = literal(code);
        result.push([repositories[rule] ? 'tsx' : item.text.includes('TYPESCRIPT_OPTIONS') ? 'ts' : 'js', text,
          label === 'invalid', rule + ':' + (code.startPosition.row + 1)]);
      }
    }
  } finally { tree.delete(); }
  if (!result.length) throw Error('No fixtures extracted');
  return result;
}

function normalize(fixture, index) {
  if (!Array.isArray(fixture)) return fixture;
  const [ext, source, expected, id] = fixture;
  const file = 'case.' + ext;
  return { id:id || 'dom-' + index, check:id?.startsWith('no-insecure-url:') ? 'network' : 'xss',
    expected:Boolean(expected), file, files:{[file]:source} };
}

const reports = {};
async function measure(label, fixtures, detailed = false) {
  const inputs = fixtures.map(normalize);
  const ids = new Set();
  const rows = [];
  for (const {id,file,files,check,expected} of inputs) {
    if (ids.has(id)) throw Error('Duplicate case ID ' + id);
    ids.add(id);
    const graph = new ModuleGraph();
    if (['xss', 'paths', 'injection'].includes(check) && Object.keys(files).length > 1) {
      const summaries = new Map();
      for (const [name, contents] of Object.entries(files)) {
        if (scriptFile(name)) summaries.set(name, await moduleInfo(name, contents, policy.htmlPolicy));
      }
      graph.update(summaries);
    }
    const warning = (await plugins[check].run(file, files[file], {graph,...policy})).length > 0;
    rows.push({id, language:language(file), check, expected, warning});
    if (warning !== expected && process.env.GUARDIAN_VERBOSE) console.log(warning ? 'FP' : 'FN', id);
  }
  const report = {digest:fingerprint([policy,inputs]), ...summarize(rows), rows};
  reports[label] = report;
  const format = ({total,tp,fp,tn,fn,...rates}) => ({total,tp,fp,tn,fn,
    ...Object.fromEntries(Object.entries(rates).map(([key,n])=>[key,n===null?'N/A':(n*100).toFixed(1)+'%']))});
  console.log(label, format(report.overall));
  if (detailed) {
    for (const group of ['byLanguage','byRule','byLanguageAndRule']) {
      console.table(Object.fromEntries(Object.entries(report[group]).map(([key,m])=>[key,format(m)])));
    }
  }
  return report;
}
const mode = process.argv[2];
const regression = await measure('Guardian regression cases', cases);
if (regression.failures.length) process.exitCode = 1;
if (mode === '--corpus') {
  const schema = z.array(z.object({
    id: z.string().min(1),
    check: z.enum(Object.keys(plugins)),
    file: z.string().min(1),
    files: z.record(z.string(), z.string()),
    expected: z.boolean()
  }).strict().refine(test => Object.hasOwn(test.files, test.file), 'Missing target file')).min(1);
  const fixtures = schema.parse(JSON.parse(fs.readFileSync(process.argv[3], 'utf8')));
  const seen = new Map();
  for (const {id,check,file,files} of fixtures) {
    const key = fingerprint([check,file,Object.entries(files).sort(([a],[b])=>a.localeCompare(b))]);
    if (seen.has(key)) throw Error('Repeated input in ' + seen.get(key) + ' and ' + id);
    seen.set(key,id);
  }
  await measure('Local labeled cases', fixtures, true);
} else if (mode === '--synthetic') {
  const report = await measure('Synthetic regression matrix', syntheticCases(), true);
  const baseline = JSON.parse(fs.readFileSync(new URL('./evaluation-baseline.json', import.meta.url)));
  const added = regressions(report, baseline);
  if (added.length) {
    console.error('Newly failing cases', added);
    process.exitCode = 1;
  }
} else if (mode === '--external') {
  const all = [];
  for (const rule of Object.keys(repositories)) {
    const group = await fixturesFor(rule, process.argv[3]);
    await measure(rule,group);
    all.push(...group);
  }
  await measure('Microsoft SDL and React, all cases',all,true);
} else if (mode) {
  console.log('Mozilla eslint-plugin-no-unsanitized', commit, 'all labels including custom rule options');
  const fixtures = [];
  for (const rule of ['property','method']) fixtures.push(...await fixturesFor(rule, mode === '--mozilla' ? null : mode));
  await measure('Mozilla', fixtures,true);
}
if (process.env.GUARDIAN_REPORT_FILE) {
  fs.writeFileSync(process.env.GUARDIAN_REPORT_FILE, JSON.stringify(reports,null,2) + '\n', {flag:'wx',mode:0o600});
}

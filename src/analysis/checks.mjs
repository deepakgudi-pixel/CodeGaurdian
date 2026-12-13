import { ModuleGraph, summarize, pythonInfo, goInfo, UNKNOWN, SANITIZED, SAFE } from './flow.mjs';
import { runScopedFlow } from './scope-flow.mjs';
import { dependencyFindings } from './dependencies.mjs';
import Parser from 'web-tree-sitter';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
await Parser.init();

const grammars = {
  py: 'python',
  java: 'java', rs: 'rust', cs: 'c_sharp', c: 'c', cpp: 'cpp', cc: 'cpp', cxx: 'cpp',
  kt: 'kotlin', php: 'php', bash: 'bash',
  js: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  htm: 'html',
  jsx: 'javascript',
  ts: 'typescript',
  tsx: 'tsx',
  go: 'go',
  html: 'html',
  css: 'css'
};

const parsers = new Map();
const LARGE_BODY_NODES = new Set([
  'while_statement',
  'for_statement',
  'if_statement',
  'function_declaration',
  'function_definition',
  'method_declaration',
  'function_item',
  'constructor_declaration'
]);

export async function parse(lang, source) {
  if (!parsers.has(lang)) {
    const parser = new Parser();
    const wasmPath = require.resolve(`tree-sitter-wasms/out/tree-sitter-${lang}.wasm`);
    parser.setLanguage(await Parser.Language.load(wasmPath));
    parsers.set(lang, parser);
  }

  return parsers.get(lang).parse(source);
}

async function safeParse(lang, source) {
  try {
    return await parse(lang, source);
  } catch {
    return null;
  }
}

/**
 * Parse supported languages with Tree-sitter WASM to flag syntax errors,
 * missing nodes, and overly long functions/control blocks.
 */
export async function syntax(file, source) {
  const lang = grammars[file.split('.').pop().toLowerCase()];
  if (typeof lang !== 'string') return [];

  const tree = await safeParse(lang, source);
  if (!tree) return [];
  try {
    const findings = [];
    const stack = [tree.rootNode];

    while (stack.length && findings.length < 20) {
      const node = stack.pop();
      if (node.type === 'ERROR' || node.isMissing()) {
        findings.push([
          node.startPosition.row + 1,
          'medium',
          'Parser found incomplete or invalid syntax',
          'Check the surrounding expression.'
        ]);
        continue;
      }

      if (
        LARGE_BODY_NODES.has(node.type) &&
        node.endPosition.row - node.startPosition.row > 80
      ) {
        findings.push([
          node.startPosition.row + 1,
          'low',
          'Large control or function body',
          'Extract independently testable units.'
        ]);
      }

      for (const child of node.children) {
        if (child.isNamed() || child.isMissing()) {
          stack.push(child);
        }
      }
    }
    return findings;
  } finally {
    tree.delete();
  }
}

export const secret =
  /(?:\b(?:password|passwd|api[_-]?key|client[_-]?secret|secret(?:[_-]?key)?|(?:access|auth|refresh)[_-]?token|token)\b|["'](?:password|passwd|api[_-]?key|client[_-]?secret|secret(?:[_-]?key)?|(?:access|auth|refresh)[_-]?token|token)["']\s*\]?)(?:\s*:\s*[A-Za-z_][\w$.<>\[\]| ?]{0,36}|\s+(?:string|str))?\s*(?::=?|=)\s*(?:"[^"\n]{4,}"|'[^'\n]{4,}')|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[A-Za-z0-9_-]{20,})/i;

const rule = (pattern, severity, message, fix, fileFilter) => ({
  run: (file, source) => {
    if (fileFilter && !fileFilter.test(file)) return [];
    return source
      .split('\n')
      .flatMap((line, index) => (pattern.test(line) ? [[index + 1, severity, message, fix]] : []));
  }
});

function memberName(node) {
  if (!node) return;
  if (node.type === 'member_expression') return node.childForFieldName('property')?.text;
  if (node.type === 'subscript_expression') {
    const index = node.childForFieldName('index');
    if (index?.type === 'string') return index.text.slice(1, -1);
  }
}

const TS_WRAPPERS = new Set([
  'parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression', 'type_assertion', 'type_conversion_expression'
]);

function unwrapTs(node, depth = 0) {
  let cur = node;
  for (let i = 0; i < 8 && cur && TS_WRAPPERS.has(cur.type); i++) {
    cur = cur.type === 'type_assertion'
      ? (cur.namedChild(1) || cur.lastNamedChild)
      : (cur.childForFieldName('operand') || cur.namedChild(0));
  }
  return cur;
}

// Fold a small, bounded set of literal operations across JS, TS, Python, and Go.
function constantText(node, depth = 0) {
  if (!node || depth > 12 || node.hasError()) return;
  if (['number', 'integer', 'float', 'int_literal', 'float_literal', 'true', 'false', 'null', 'none', 'nil'].includes(node.type)) {
    return node.text;
  }
  if (node.type === 'interpreted_string_literal' || node.type === 'raw_string_literal') {
    return node.text.slice(1, -1);
  }
  if (node.type === 'string') {
    if (node.descendantsOfType('interpolation').length) return;
    if (/^[rubfRUBF]{1,2}['"]/.test(node.text)) {
      return node.text.replace(/^[rubfRUBF]{1,2}/, '').slice(1, -1);
    }
    return node.text.slice(1, -1);
  }
  if (TS_WRAPPERS.has(node.type)) {
    return constantText(unwrapTs(node), depth + 1);
  }
  if ((node.type === 'binary_expression' || node.type === 'binary_operator') &&
      (node.childForFieldName('operator')?.text === '+' || node.children.some(c => !c.isNamed() && c.text === '+'))) {
    const left = constantText(node.childForFieldName('left'), depth + 1);
    const right = constantText(node.childForFieldName('right'), depth + 1);
    if (left != null && right != null) return left + right;
  }
  if (node.type === 'template_string') {
    let text = '';
    for (const child of node.namedChildren) {
      if (child.type === 'string_fragment') text += child.text;
      else if (child.type === 'template_substitution') {
        const value = constantText(child.namedChild(0), depth + 1);
        if (value == null) return;
        text += value;
      } else return;
    }
    return text;
  }
}

function inertText(text) {
  return text != null && !/\\|<\s*(?:script|iframe|object|embed|svg|math|link|base|meta|style)\b|\bon[\w-]+\s*=|(?:javascript|vbscript|data)\s*:|&#/i.test(text);
}

function inertLiteral(node, depth = 0) {
  if (!node || depth > 8 || node.hasError()) return false;
  if (node.type === 'ternary_expression') {
    return inertLiteral(node.childForFieldName('consequence'), depth + 1) &&
      inertLiteral(node.childForFieldName('alternative'), depth + 1);
  }
  return inertText(constantText(node, depth));
}

function jsxValue(object) {
  const unwrapped = unwrapTs(object);
  if (unwrapped?.type !== 'object' || unwrapped.namedChildCount !== 1) return;
  const pair = unwrapped.namedChild(0);
  if (pair.type === 'pair' && pair.childForFieldName('key')?.text === '__html') {
    return pair.childForFieldName('value');
  }
}

const htmlMethods = new Set([
  'createContextualFragment', 'setHTMLUnsafe', 'replaceWithHTMLUnsafe',
  'beforeHTMLUnsafe', 'afterHTMLUnsafe', 'prependHTMLUnsafe', 'appendHTMLUnsafe'
]);

function calledMember(node) {
  for (let i = 0; i < 6 && node; i++) {
    if (node.type === 'parenthesized_expression') node = node.namedChild(0);
    else if (node.type === 'assignment_expression') node = node.childForFieldName('right');
    else if (node.type === 'sequence_expression') node = node.lastNamedChild;
    else break;
  }
  return node;
}

export async function moduleInfo(file, source, htmlPolicy = {}) {
  const lang = grammars[file.split('.').pop().toLowerCase()];
  const tree = await safeParse(lang, source);
  if (!tree) return { bindings: new Map(), exports: new Set(), imports: [] };
  try {
    const info = lang === 'python'
      ? pythonInfo(tree.rootNode, inertLiteral)
      : lang === 'go'
        ? goInfo(tree.rootNode, inertLiteral)
        : summarize(tree.rootNode, inertLiteral, htmlPolicy);
    return { bindings: info.bindings, exports: info.exports, imports: info.imports };
  } finally {
    tree.delete();
  }
}

function deduplicate(rows) {
  const seen = new Set();
  return rows.filter(row => {
    const key = `${row[0]}:${row[1]}:${row[2]}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).sort((a, b) => a[0] - b[0]);
}

async function domFindings(file, source, { graph = new ModuleGraph(), offset = 0, htmlPolicy = {} } = {}) {
  const lang = grammars[file.split('.').pop().toLowerCase()];
  if (lang === 'go') {
    if (!/template\.(?:HTML|HTMLAttr|JS|JSStr|URL|CSS|Srcset)\s*\(|http\.ResponseWriter|\.Write\s*\(|fmt\.Fprintf\s*\(|io\.WriteString\s*\(/.test(source)) return [];
    const tree = await parse('go', source);
    const findings = [];
    try {
      const info = goInfo(tree.rootNode, inertLiteral);
      const rwNames = new Set();
      for (const pd of tree.rootNode.descendantsOfType('parameter_declaration')) {
        if (/\bhttp\.ResponseWriter\b/.test(pd.text)) {
          for (const id of pd.namedChildren) {
            if (id.type === 'identifier') rwNames.add(id.text);
          }
        }
      }
      runScopedFlow({
        lang: 'go',
        root: tree.rootNode,
        info,
        inert: inertLiteral,
        onNode(node, ctx) {
          if (node.type !== 'call_expression') return;
          const fn = node.childForFieldName('function');
          const fnText = fn?.text || '';
          const args = node.childForFieldName('arguments')?.namedChildren || [];
          if (/^template\.(?:HTML|HTMLAttr|JS|JSStr|URL|CSS|Srcset)$/.test(fnText)) {
            const ref = ctx.env.get('template');
            if (ref && ref.from !== 'html/template') return;
            const arg = args[0];
            if (!arg) return;
            const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(arg), 0, { remaining: 512 }, 'html');
            if (['literal', 'sanitized'].includes(resolved.kind)) return;
            findings.push([
              node.startPosition.row + 1,
              'high',
              'HTML template helper may receive untrusted input' + (resolved.origin ? ' from ' + resolved.origin : ''),
              'Rely on html/template auto-escaping or sanitize before casting to template.HTML.'
            ]);
            return;
          }
          let writerPayloads = null;
          let isFprintf = false;
          if (fn?.type === 'selector_expression' && fn.childForFieldName('field')?.text === 'Write' &&
              rwNames.has(fn.childForFieldName('operand')?.text) && args[0]) {
            writerPayloads = [args[0]];
          } else if (fnText === 'io.WriteString' && args.length >= 2 && rwNames.has(args[0]?.text)) {
            writerPayloads = [args[1]];
          } else if (fnText === 'fmt.Fprintf' && args.length >= 2 && rwNames.has(args[0]?.text)) {
            writerPayloads = args.slice(1);
            isFprintf = true;
          }
          if (writerPayloads) {
            const unsafe = writerPayloads.map(p => ({ p, r: graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(p), 0, { remaining: 512 }, 'html') }))
              .find(({ p, r }) => r.kind !== 'literal' && r.kind !== 'sanitized' &&
                (r.kind === 'input' || r.fromParam || (isFprintf && writerPayloads.length >= 2) || /fmt\.Sprintf|\+/.test(p.text)));
            if (unsafe) {
              findings.push([
                node.startPosition.row + 1,
                'high',
                'HTML sink may receive untrusted input' + (unsafe.r.origin ? ' from ' + unsafe.r.origin : ''),
                'Use html/template escaping instead of writing raw unescaped output to http.ResponseWriter.'
              ]);
            }
          }
        }
      });
      return deduplicate(findings);
    } finally {
      tree.delete();
    }
  }

  if (lang === 'python') {
    if (!/\b(?:render_template_string|make_response|HttpResponse|Markup)\s*\(|<\s*(?:script|a\b|iframe|div|span|h[1-6]|p\b|body|html|svg|form|input|img)\b/i.test(source)) return [];
    const tree = await parse('python', source);
    const findings = [];
    const PY_HTML_TAG_RE = /<\s*(?:script|a\b|iframe|div|span|h[1-6]|p\b|body|html|svg|form|input|img)\b/i;
    try {
      const info = pythonInfo(tree.rootNode, inertLiteral);
      runScopedFlow({
        lang: 'python',
        root: tree.rootNode,
        info,
        inert: inertLiteral,
        onNode(node, ctx) {
          if (node.type === 'call') {
            const fnText = node.childForFieldName('function')?.text || '';
            const args = (node.childForFieldName('arguments')?.namedChildren || []).filter(a => a.type !== 'comment');
            if (/^(?:(?:flask\.)?(?:render_template_string|make_response)|(?:django\.http\.)?HttpResponse|(?:markupsafe\.)?Markup)$/.test(fnText) && args[0]) {
              const payload = args[0].type === 'keyword_argument' ? args[0].childForFieldName('value') : args[0];
              const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(payload), 0, { remaining: 512 }, 'html');
              if (resolved.kind === 'literal' || (resolved.kind === 'sanitized' && (!resolved.domain || resolved.domain === 'html'))) return;
              if (resolved.kind === 'input' || resolved.fromParam || /render_template_string|Markup/.test(fnText) || /<|fmt|\+|%|format|f["']/.test(payload.text)) {
                findings.push([
                  node.startPosition.row + 1,
                  'high',
                  'HTML sink may receive untrusted input' + (resolved.origin ? ' from ' + resolved.origin : ''),
                  'Use auto-escaped templates or escape untrusted values before rendering HTML.'
                ]);
              }
              return;
            }
            if (node.childForFieldName('function')?.type === 'attribute' &&
                node.childForFieldName('function')?.childForFieldName('attribute')?.text === 'format') {
              const tmpl = node.childForFieldName('function').childForFieldName('object');
              if (tmpl && PY_HTML_TAG_RE.test(tmpl.text)) {
                const bad = args.map(a => graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a.type === 'keyword_argument' ? a.childForFieldName('value') : a), 0, { remaining: 512 }, 'html'))
                  .find(r => r.kind === 'input' || r.fromParam);
                if (bad) {
                  findings.push([node.startPosition.row + 1, 'high', 'HTML markup formatted with untrusted input' + (bad.origin ? ' from ' + bad.origin : ''), 'Use auto-escaped templates or html.escape().']);
                }
              }
            }
          } else if ((node.type === 'binary_operator' && !['binary_operator'].includes(node.parent?.type)) ||
              (node.type === 'string' && node.descendantsOfType('interpolation').length)) {
            if (!PY_HTML_TAG_RE.test(node.text)) return;
            const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(node), 0, { remaining: 512 }, 'html');
            if (resolved.kind === 'input' || resolved.fromParam) {
              findings.push([node.startPosition.row + 1, 'high', 'HTML markup formatted with untrusted input' + (resolved.origin ? ' from ' + resolved.origin : ''), 'Use auto-escaped templates or html.escape().']);
            }
          }
        }
      });
      return deduplicate(findings);
    } finally {
      tree.delete();
    }
  }

  if (!['javascript', 'typescript', 'tsx', 'html'].includes(lang)) return [];
  if (!/innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|write|HTMLUnsafe|createContextualFragment|<script|\.\s*send\s*\(/i.test(source)) return [];

  const tree = await safeParse(lang, source);
  if (!tree) return [];
  const findings = [];
  let info;

  function flag(node, valueNode, ctx, overrideVal) {
    let message = 'HTML sink may receive untrusted input';
    const val = overrideVal ?? (valueNode ? ctx.eval(valueNode) : undefined);
    if (val) {
      if (valueNode && valueNode.type === 'call_expression') {
        const fn = valueNode.childForFieldName('function')?.text;
        const tag = valueNode.childForFieldName('arguments')?.type === 'template_string';
        const trusted = tag ? htmlPolicy.tags : htmlPolicy.functions;
        const root = fn?.split('.')[0];
        if (trusted?.includes(fn) && !ctx.env.has(root) && !info.ambiguous.has(root)) return;
      }
      const scopedInfo = { ...info, bindings: ctx.env };
      const result = graph.resolve(file, scopedInfo, val, 0, { remaining: 512 }, 'html', htmlPolicy);
      if (result.kind === 'literal' || (result.kind === 'sanitized' && (!result.domain || result.domain === 'html'))) return;
      if (result.origin) message += ' from ' + result.origin;
    }
    findings.push([
      offset + node.startPosition.row + 1,
      'high',
      message,
      'Use textContent for plain text or sanitize intended markup.'
    ]);
  }

  try {
    if (lang === 'html') {
      for (const node of tree.rootNode.descendantsOfType(['raw_text', 'attribute'])) {
        let code;
        if (node.parent?.type === 'script_element' && node.type === 'raw_text') code = node;
        if (node.type === 'attribute' && /^on\w+$/i.test(node.namedChild(0)?.text)) {
          code = node.descendantsOfType('attribute_value')[0];
        }
        if (code) findings.push(...await domFindings('inline.js', code.text, { offset: code.startPosition.row, htmlPolicy }));
      }
      return findings;
    }

    function collectDynamicParts(rootExpr, ctx) {
      const dynVals = [];
      let hasScriptFrag = false;
      const walk = n => {
        if (!n) return;
        if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') {
          walk(n.childForFieldName('left'));
          walk(n.childForFieldName('right'));
        } else if (n.type === 'template_string') {
          for (const c of n.namedChildren) {
            if (c.type === 'string_fragment' && /<\s*script\b/i.test(c.text)) hasScriptFrag = true;
            else if (c.type === 'template_substitution') dynVals.push(ctx.eval(c.namedChild(0)));
          }
        } else if (n.type === 'string') {
          if (/<\s*script\b/i.test(n.text)) hasScriptFrag = true;
        } else {
          dynVals.push(ctx.eval(n));
        }
      };
      walk(rootExpr);
      return { dynVals, hasScriptFrag };
    }

    info = summarize(tree.rootNode, inertLiteral, htmlPolicy);
    runScopedFlow({
      lang: 'js',
      root: tree.rootNode,
      info,
      inert: inertLiteral,
      htmlPolicy,
      onNode(node, ctx) {
        if (node.type === 'jsx_attribute') {
          if (node.namedChild(0)?.text === 'dangerouslySetInnerHTML') {
            const rawAttrVal = node.namedChildren[1]?.namedChildren[0];
            const innerHtml = jsxValue(rawAttrVal);
            if (innerHtml) {
              flag(node, innerHtml, ctx);
            } else if (rawAttrVal) {
              const evalAttr = ctx.eval(rawAttrVal);
              if (evalAttr?.kind === 'object' && evalAttr.fields?.has('__html')) {
                flag(node, null, ctx, evalAttr.fields.get('__html'));
              } else {
                flag(node, rawAttrVal, ctx);
              }
            } else {
              flag(node, undefined, ctx);
            }
          }
        } else if (node.type === 'pair') {
          const key = node.childForFieldName('key')?.text.replace(/^['"]|['"]$/g, '');
          if (key === 'dangerouslySetInnerHTML') {
            const pairVal = node.childForFieldName('value');
            const innerHtml = jsxValue(pairVal);
            if (innerHtml) flag(node, innerHtml, ctx);
            else flag(node, pairVal, ctx);
          }
        } else if (node.type === 'call_expression') {
          const fn = calledMember(node.childForFieldName('function'));
          const method = memberName(fn);
          const params = node.childForFieldName('arguments');
          const args = params?.type === 'template_string'
            ? [params]
            : params?.namedChildren.filter(n => n.type !== 'comment') || [];
          if (htmlMethods.has(method) && args.length) flag(fn, args[0], ctx);
          if (method === 'insertAdjacentHTML') {
            if (params?.type === 'template_string') flag(fn, params, ctx);
            else if (args.length >= 2) flag(fn, args[1], ctx);
            else if (args[0]?.type === 'spread_element') {
              const spreadVal = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(args[0].namedChild(0)), 0, { remaining: 512 }, 'html', htmlPolicy);
              if (spreadVal?.kind === 'array' && spreadVal.items.length >= 2) {
                flag(fn, null, ctx, spreadVal.items[1]);
              } else {
                flag(fn, undefined, ctx);
              }
            }
          }
          if (['write', 'writeln'].includes(method) &&
              /(?:^|\.)(?:document\w*|contentDocument|getDocument\(.*\))$/i.test(fn.childForFieldName('object')?.text)) {
            const unsafeArgs = args.filter(arg => !inertLiteral(arg));
            if (unsafeArgs.length) {
              const firstUnsafe = unsafeArgs.find(arg => {
                const res = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(arg), 0, { remaining: 512 }, 'html', htmlPolicy);
                return res.kind !== 'literal' && !(res.kind === 'sanitized' && (!res.domain || res.domain === 'html'));
              });
              if (firstUnsafe) flag(fn, firstUnsafe, ctx);
            }
          }
          if (method === 'send' && args.length >= 1 && /^(?:res|response|reply)$/i.test(fn.childForFieldName('object')?.text || '')) {
            const arg0 = args[0];
            if (/<(?:script|[a-z][a-z0-9]*\b[^>]*>)/i.test(arg0.text)) {
              const { dynVals } = collectDynamicParts(arg0, ctx);
              if (dynVals.length) flag(fn, null, ctx, { kind: 'parts', values: dynVals });
            }
          }
        } else if ((node.type === 'template_string' || (node.type === 'binary_expression' && node.childForFieldName('operator')?.text === '+')) &&
            !['binary_expression', 'template_string'].includes(node.parent?.type)) {
          // Outermost dynamic <script> tag construction unless wrapped inside an HTML sanitizer/sink
          let insideDomOrSanitizer = false;
          for (let p = node.parent, k = 0; p && k < 6; p = p.parent, k++) {
            if (p.type === 'call_expression') {
              const cf = p.childForFieldName('function')?.text || '';
              if (/sanitize|escape|encode|innerHTML|outerHTML|insertAdjacentHTML|write|\.send$/i.test(cf)) insideDomOrSanitizer = true;
            } else if (p.type === 'assignment_expression' && /(?:innerHTML|outerHTML)$/.test(p.childForFieldName('left')?.text || '')) {
              insideDomOrSanitizer = true;
            } else if (p.type === 'jsx_attribute' && p.namedChild(0)?.text === 'dangerouslySetInnerHTML') {
              insideDomOrSanitizer = true;
            }
          }
          if (!insideDomOrSanitizer) {
            const { dynVals, hasScriptFrag } = collectDynamicParts(node, ctx);
            if (hasScriptFrag && dynVals.length) flag(node, null, ctx, { kind: 'parts', values: dynVals });
          }
        } else if (node.type === 'assignment_expression' || node.type === 'augmented_assignment_expression') {
          const left = node.childForFieldName('left');
          if (['innerHTML', 'outerHTML'].includes(memberName(left)) && !inertLiteral(node.childForFieldName('right'))) {
            flag(left.childForFieldName('property') || left.childForFieldName('index') || left, node.childForFieldName('right'), ctx);
          }
        }
      }
    });
    return deduplicate(findings);
  } finally {
    tree.delete();
  }
}

const directPath = rule(
  /\b(?:open|readFileSync|readFile|os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\(\s*(?:request|req|r\.URL)\./,
  'high',
  'Request data used directly as a file path',
  'Resolve inside an allowed directory and verify containment.'
);

const DIRECT_PATH_SOURCE = /^(?:req|request)\.|^r\.(?:URL|FormValue|Header)/;
const PATH_MOD_RE = /^(?:node:)?path(?:\/(?:posix|win32))?$/;
const FS_MOD_RE = /^(?:node:)?fs(?:\/promises)?$/;
const FS_SINK_METHODS = new Set([
  'open', 'openSync', 'readFile', 'readFileSync', 'createReadStream',
  'writeFile', 'writeFileSync', 'createWriteStream', 'appendFile', 'appendFileSync',
  'unlink', 'unlinkSync', 'rm', 'rmSync', 'readdir', 'readdirSync',
  'exists', 'existsSync', 'stat', 'statSync', 'lstat', 'lstatSync',
  'access', 'accessSync', 'mkdir', 'mkdirSync', 'rmdir', 'rmdirSync',
  'rename', 'renameSync', 'copyFile', 'copyFileSync', 'chmod', 'chmodSync',
  'chown', 'chownSync', 'realpath', 'realpathSync', 'truncate', 'truncateSync',
  'mkdtemp', 'mkdtempSync'
]);

const PY_PATH_MOD_RE = /^(?:os\.path|posixpath|ntpath)$/;

function isPathJoinCall(fn, ctx, lang) {
  if (!fn) return false;
  if (lang === 'python') {
    if (fn.type === 'attribute' && fn.childForFieldName('attribute')?.text === 'join') {
      const objText = fn.childForFieldName('object')?.text || '';
      const rootRef = ctx.env.get(objText.split('.')[0]);
      return PY_PATH_MOD_RE.test(objText) || Boolean(rootRef?.kind === 'namespace' && PY_PATH_MOD_RE.test(rootRef.from));
    }
    if (fn.type === 'identifier') {
      const ref = ctx.env.get(fn.text);
      return Boolean(ref?.kind === 'import' && PY_PATH_MOD_RE.test(ref.from) && ref.name === 'join');
    }
    return false;
  }
  if (fn.type === 'identifier') {
    const ref = ctx.env.get(fn.text);
    return Boolean(ref?.kind === 'import' && PATH_MOD_RE.test(ref.from) && ['join', 'resolve'].includes(ref.name));
  }
  if (fn.type === 'member_expression') {
    const prop = fn.childForFieldName('property')?.text;
    if (prop !== 'join' && prop !== 'resolve') return false;
    if (/^path(?:\.(?:posix|win32))?$/.test(fn.childForFieldName('object')?.text || '')) return true;
    const objVal = ctx.eval(fn.childForFieldName('object'));
    return Boolean(objVal?.kind === 'namespace' && PATH_MOD_RE.test(objVal.from));
  }
  return false;
}

const isPathTainted = r => Boolean(r && (r.kind === 'input' || (r.kind === 'unknown' && r.fromParam)));

async function pathFindings(file, source, { graph = new ModuleGraph() } = {}) {
  const rawLang = grammars[file.split('.').pop().toLowerCase()];
  if (!['python', 'javascript', 'tsx', 'typescript', 'go'].includes(rawLang)) return directPath.run(file, source);
  if (!/\b(?:open|openSync|readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|exists|existsSync|stat|statSync|lstat|lstatSync|access|accessSync|mkdir|mkdirSync|rmdir|rmdirSync|rename|renameSync|copyFile|copyFileSync|chmod|chmodSync|chown|chownSync|realpath|realpathSync|truncate|truncateSync|mkdtemp|mkdtempSync|sendFile|sendfile|download|Open|ReadFile|OpenFile|Create|read_text|read_bytes|write_text|write_bytes|send_file|join|resolve)\b/.test(source)) {
    return [];
  }
  const tree = await parse(rawLang, source);
  const flowLang = rawLang === 'python' ? 'python' : rawLang === 'go' ? 'go' : 'js';
  const result = [];
  const pendingJoins = [];
  const guardedVars = new Set();
  const sunkVars = new Set();
  const sinkTriggeredLines = new Set();
  try {
    const info = flowLang === 'python'
      ? pythonInfo(tree.rootNode, inertLiteral)
      : flowLang === 'go'
        ? goInfo(tree.rootNode, inertLiteral)
        : summarize(tree.rootNode, inertLiteral);

    runScopedFlow({
      lang: flowLang,
      root: tree.rootNode,
      info,
      inert: inertLiteral,
      onNode(node, ctx) {
        for (const [k, v] of ctx.env) {
          if (v?.kind === 'sanitized' && v.domain === 'paths') guardedVars.add(k);
        }
        const isCall = flowLang === 'python' ? node.type === 'call' : node.type === 'call_expression';
        if (!isCall) return;
        const fn = node.childForFieldName('function');
        const fnText = fn?.text || '';

        // Track unguarded path.join / path.resolve / os.path.join (reported unless guarded or later sunk)
        if ((flowLang === 'js' || flowLang === 'python') && isPathJoinCall(fn, ctx, flowLang)) {
          const args = (node.childForFieldName('arguments')?.namedChildren || []).filter(a => a.type !== 'comment');
          const scopedInfo = { ...info, bindings: ctx.env };
          let taintedArg = null;
          for (let i = 0; i < args.length; i++) {
            const valNode = flowLang === 'python' && args[i].type === 'keyword_argument' ? args[i].childForFieldName('value') : args[i];
            const res = graph.resolve(file, scopedInfo, ctx.eval(valNode), 0, { remaining: 512 }, 'paths');
            if (res.kind === 'input' || (res.fromParam && (i > 0 || args.length === 1 || /\bresolve$/.test(fnText)))) {
              taintedArg = res;
              break;
            }
          }
          if (taintedArg) {
            let p = node.parent;
            while (p && TS_WRAPPERS.has(p.type)) p = p.parent;
            let varName = null;
            if (p?.type === 'variable_declarator') varName = p.childForFieldName('name')?.text;
            else if (p?.type === 'assignment_expression' || p?.type === 'assignment') {
              varName = p.childForFieldName('left')?.text;
            }
            pendingJoins.push({ row: node.startPosition.row + 1, origin: taintedArg.origin, varName });
          }
          return;
        }

        let pathArg = null;
        if (flowLang === 'python') {
          const args = node.childForFieldName('arguments')?.namedChildren || [];
          const resolvedName = fn?.type === 'identifier' && ctx.env.get(fnText)?.kind === 'import'
            ? `${ctx.env.get(fnText).from}.${ctx.env.get(fnText).name}` : fnText;
          if (/^(?:open|io\.open|os\.open|codecs\.open|send_file|flask\.send_file|default_storage\.open)$/.test(resolvedName) ||
              /(?:^|\.)(?:default_storage|storage)\.open$/.test(fnText)) {
            const fileKw = args.find(a => a.type === 'keyword_argument' && /^(?:file|path|name)$/.test(a.childForFieldName('name')?.text || ''));
            pathArg = fileKw ? fileKw.childForFieldName('value') : args.find(a => a.type !== 'keyword_argument');
          } else if (fn?.type === 'attribute' && /^(?:open|read_text|read_bytes|write_text|write_bytes)$/.test(fn.childForFieldName('attribute')?.text || '')) {
            const obj = fn.childForFieldName('object');
            if (obj?.type === 'call' && /^(?:pathlib\.)?Path$/.test(obj.childForFieldName('function')?.text || '')) {
              pathArg = obj.childForFieldName('arguments')?.namedChild(0);
            } else if (obj?.type === 'identifier') {
              pathArg = obj;
            }
          }
        } else if (flowLang === 'go') {
          if (/^(?:os\.(?:Open|ReadFile|OpenFile|Create)|ioutil\.ReadFile)$/.test(fnText)) {
            pathArg = node.childForFieldName('arguments')?.namedChild(0);
          }
        } else {
          if (/^(?:window|document|indexedDB|xhr|xmlhttp)\b/.test(fnText)) return;
          const bareRef = fn?.type === 'identifier' ? ctx.env.get(fnText) : null;
          const importedFsCall = Boolean(bareRef?.kind === 'import' && FS_MOD_RE.test(bareRef.from) && FS_SINK_METHODS.has(bareRef.name));
          if (importedFsCall || /^(?:open|readFileSync|readFile|openSync|.*(?:^|\.)(?:fs|fsPromises|promises)\.(?:readFileSync|readFile|open|openSync|createReadStream|createWriteStream|writeFileSync|writeFile|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|exists|existsSync|stat|statSync|lstat|lstatSync|access|accessSync|mkdir|mkdirSync|rmdir|rmdirSync|rename|renameSync|copyFile|copyFileSync|chmod|chmodSync|chown|chownSync|truncate|truncateSync|mkdtemp|mkdtempSync)|.*\.(?:readFileSync|readFile|createReadStream|createWriteStream|writeFileSync|writeFile|sendFile|sendfile|download))$/.test(fnText)) {
            pathArg = node.childForFieldName('arguments')?.namedChild(0);
          }
        }
        if (!pathArg) return;
        const rawPathIdent = unwrapTs(pathArg);
        if (rawPathIdent?.type === 'identifier') sunkVars.add(rawPathIdent.text);
        const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(pathArg), 0, { remaining: 512 }, 'paths');
        if (resolved.kind === 'literal' || resolved.kind === 'sanitized') return;
        if (!isPathTainted(resolved) && !resolved.origin && !DIRECT_PATH_SOURCE.test(pathArg.text)) return;
        sinkTriggeredLines.add(resolved.origin || '');
        result.push([
          node.startPosition.row + 1,
          'high',
          'Request data used as a file path' + (resolved.origin ? ' from ' + resolved.origin : ''),
          'Resolve inside an allowed directory and verify containment.'
        ]);
      }
    });
    for (const join of pendingJoins) {
      if ((join.varName && (guardedVars.has(join.varName) || sunkVars.has(join.varName))) ||
          (join.origin && sinkTriggeredLines.has(join.origin))) {
        continue;
      }
      result.push([
        join.row,
        'high',
        'Request data used as a file path' + (join.origin ? ' from ' + join.origin : ''),
        'Resolve inside an allowed directory and verify containment.'
      ]);
    }
    return deduplicate(result);
  } finally {
    tree.delete();
  }
}

const fallbackInjection = rule(
  /\bshell\s*=\s*True|\beval\s*\(|\b(?:SELECT\s+.+\s+FROM|DELETE\s+FROM|UPDATE\s+\S+\s+SET|INSERT\s+INTO)\b.*?(?:\$\{|["']\s*\+|%s.*%)/i,
  'high',
  'Dynamic execution or query construction needs review',
  'Use bound parameters or a structured argument list.'
);

const SQL_PATTERN = /\b(?:SELECT\s+(?:[\s\S]*?\s+)?FROM|DELETE\s+(?:[\w.`"']+\s+)?FROM|UPDATE\s+["'`[\w.$%{}]+(?:\s+(?:AS\s+)?\w+)?\s+SET|INSERT\s+(?:IGNORE\s+|OR\s+\w+\s+)?INTO|REPLACE\s+INTO|CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMPORARY\s+)?(?:TABLE|VIEW|DATABASE)|ALTER\s+TABLE|DROP\s+(?:TABLE|VIEW|DATABASE))\b/i;

function isDynamicSqlExpr(node, lang) {
  if (!node) return false;
  if (lang === 'js') {
    if (['template_string', 'binary_expression', 'augmented_assignment_expression'].includes(node.type)) return true;
    if (node.type === 'call_expression') {
      const fnText = node.childForFieldName('function')?.text || '';
      return /(?:^|\.)(?:concat|format|sprintf)$/.test(fnText);
    }
    return false;
  }
  if (lang === 'python') return ['string', 'concatenated_string', 'binary_operator', 'call', 'augmented_assignment'].includes(node.type);
  if (lang === 'go') return ['binary_expression', 'call_expression', 'assignment_statement'].includes(node.type);
  return false;
}

const hasSqlTag = (val, depth = 0) => Boolean(val && depth < 6 &&
  (val.sql || (val.kind === 'parts' && val.values?.some(v => hasSqlTag(v, depth + 1)))));

const hasNonSafePart = (val, graph, file, scopedInfo, depth = 0) => {
  if (!val || depth > 6) return true;
  if (val.kind === 'input' || val.kind === 'unknown') return true;
  if (val.kind === 'literal' || val.kind === 'sanitized') return false;
  if (val.kind === 'parts') return val.values?.some(v => hasNonSafePart(v, graph, file, scopedInfo, depth + 1));
  if (val.kind === 'array') return val.items?.some(it => hasNonSafePart(it, graph, file, scopedInfo, depth + 1));
  const res = graph.resolve(file, scopedInfo, val, 0, { remaining: 512 });
  if (res.kind === 'array') return res.items?.some(it => hasNonSafePart(it, graph, file, scopedInfo, depth + 1));
  return res.kind !== 'literal' && res.kind !== 'sanitized';
};

function sqlHasUnsafeInterpolation(node, lang, ctx, graph, file, info) {
  if ((lang === 'js' && node.type === 'augmented_assignment_expression') ||
      (lang === 'python' && node.type === 'augmented_assignment') ||
      (lang === 'go' && node.type === 'assignment_statement' && node.children.some(c => !c.isNamed() && c.text === '+='))) {
    const leftNode = node.childForFieldName('left')?.type === 'expression_list'
      ? node.childForFieldName('left').namedChild(0)
      : node.childForFieldName('left');
    const rightNode = node.childForFieldName('right')?.type === 'expression_list'
      ? node.childForFieldName('right').namedChild(0)
      : node.childForFieldName('right');
    const leftVal = leftNode ? ctx.eval(leftNode) : null;
    if (!hasSqlTag(leftVal) && !SQL_PATTERN.test(node.text)) return false;
    if (!rightNode) return false;
    const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(rightNode), 0, { remaining: 512 });
    return r.kind !== 'literal' && r.kind !== 'sanitized';
  }
  const isJsConcat = lang === 'js' && node.type === 'call_expression' &&
    node.childForFieldName('function')?.childForFieldName('property')?.text === 'concat';
  const isJsFormat = lang === 'js' && node.type === 'call_expression' &&
    node.childForFieldName('function')?.text === 'util.format';
  if (isJsConcat) {
    const objVal = ctx.eval(node.childForFieldName('function').childForFieldName('object'));
    if (!hasSqlTag(objVal) && !SQL_PATTERN.test(node.text)) return false;
    const args = node.childForFieldName('arguments')?.namedChildren || [];
    return args.some(a => {
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a), 0, { remaining: 512 });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  const isSqlExpr = SQL_PATTERN.test(node.text) || hasSqlTag(ctx.eval(node));
  if (!isSqlExpr) return false;
  if (isJsFormat) {
    const args = node.childForFieldName('arguments')?.namedChildren.slice(1) || [];
    return args.some(a => {
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a), 0, { remaining: 512 });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  if (lang === 'js' && node.type === 'template_string') {
    const subs = node.namedChildren.filter(c => c.type === 'template_substitution');
    if (!subs.length) return false;
    return subs.some(s => {
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(s.namedChild(0)), 0, { remaining: 512 });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  if (lang === 'js' && node.type === 'binary_expression') {
    const op = node.childForFieldName('operator')?.text;
    if (op !== '+') return false;
    const val = ctx.eval(node);
    const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, val, 0, { remaining: 512 });
    return resolved.kind !== 'literal' && resolved.kind !== 'sanitized';
  }
  if (lang === 'python') {
    if (['string', 'concatenated_string'].includes(node.type)) {
      const interps = node.descendantsOfType('interpolation');
      if (!interps.length) return false;
      return interps.some(i => {
        const exprNode = i.childForFieldName('expression') || i.namedChild(0);
        const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(exprNode), 0, { remaining: 512 });
        return r.kind !== 'literal' && r.kind !== 'sanitized';
      });
    }
    if (node.type === 'binary_operator') {
      const op = node.childForFieldName('operator')?.text || node.children.find(c => !c.isNamed())?.text;
      if (op === '+') {
        return hasNonSafePart(ctx.eval(node), graph, file, { ...info, bindings: ctx.env });
      }
      if (op !== '%') return false;
      if (!SQL_PATTERN.test(node.text) && !hasSqlTag(ctx.eval(node.childForFieldName('left')))) return false;
      const right = node.childForFieldName('right');
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(right), 0, { remaining: 512 });
      if (r.kind === 'array') return r.items.some(it => hasNonSafePart(it, graph, file, { ...info, bindings: ctx.env }));
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    }
    if (node.type === 'call' && node.childForFieldName('function')?.type === 'attribute' &&
        node.childForFieldName('function')?.childForFieldName('attribute')?.text === 'format') {
      const tmplObj = node.childForFieldName('function')?.childForFieldName('object');
      if (!SQL_PATTERN.test(node.text) && !hasSqlTag(ctx.eval(tmplObj))) return false;
      const args = node.childForFieldName('arguments')?.namedChildren || [];
      return args.some(a => {
        const valNode = a.type === 'keyword_argument' ? a.childForFieldName('value') : a;
        const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(valNode), 0, { remaining: 512 });
        return r.kind !== 'literal' && r.kind !== 'sanitized';
      });
    }
  }
  if (lang === 'go') {
    if (node.type === 'binary_expression' && node.childForFieldName('operator')?.text === '+') {
      const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(node), 0, { remaining: 512 });
      return resolved.kind !== 'literal' && resolved.kind !== 'sanitized';
    }
    const fnTextGo = node.childForFieldName('function')?.text;
    if (node.type === 'call_expression' && (fnTextGo === 'fmt.Sprintf' || fnTextGo === 'fmt.Printf' || fnTextGo === 'fmt.Fprintf')) {
      const args = node.childForFieldName('arguments')?.namedChildren.slice(fnTextGo === 'fmt.Fprintf' ? 2 : 1) || [];
      return args.some(a => {
        const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a), 0, { remaining: 512 });
        return r.kind !== 'literal' && r.kind !== 'sanitized';
      });
    }
  }
  return false;
}

const SHELL_BINS = new Set(['sh', 'bash', 'zsh', 'dash', 'csh', 'ksh', '/bin/sh', '/bin/bash', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);
const INTERP_BINS = new Set(['python', 'python2', 'python3', 'node', 'ruby', 'perl', 'php']);

function isInterpUnsafeArgs(binNode, listNodesOrValues, evalFn, graph, file, scopedInfo, isAst) {
  const binTxt = (isAst ? constantText(binNode) : null) || '';
  const binBase = binTxt.split('/').pop().replace(/\.exe$/i, '').toLowerCase();
  if (!INTERP_BINS.has(binBase) || !listNodesOrValues.length) return false;
  const firstArgNode = listNodesOrValues[0];
  const firstTxt = isAst ? constantText(firstArgNode) : null;
  const firstRes = graph.resolve(file, scopedInfo, isAst ? evalFn(firstArgNode) : firstArgNode, 0, { remaining: 512 });
  if (firstRes.kind !== 'literal') return true;
  if (/^(?:-c|-e|--eval|-r)$/.test(firstTxt || '') && listNodesOrValues.length >= 2) {
    const secondRes = graph.resolve(file, scopedInfo, isAst ? evalFn(listNodesOrValues[1]) : listNodesOrValues[1], 0, { remaining: 512 });
    return secondRes.kind !== 'literal';
  }
  return false;
}

function isShellArg(argNode, evalExpr, graph, file, scopedInfo) {
  const txt = constantText(argNode);
  if (txt && SHELL_BINS.has(txt)) return true;
  const v = evalExpr(argNode);
  if (v?.shell) return true;
  const r = graph.resolve(file, scopedInfo, v, 0, { remaining: 512 });
  return Boolean(r?.shell);
}

async function injectionFindings(file, source, { graph = new ModuleGraph() } = {}) {
  const rawLang = grammars[file.split('.').pop().toLowerCase()];
  if (!['python', 'javascript', 'tsx', 'typescript', 'go'].includes(rawLang)) return fallbackInjection.run(file, source);
  if (!/\b(?:eval|exec|execSync|spawn|spawnSync|execFile|execFileSync|runInNewContext|runInThisContext|runInContext|compileFunction|Script|Function|evaluate|setContent|addScriptTag|system|popen|posix_spawn|posix_spawnp|subprocess|yaml|load_all|unsafe_load|pickle|_pickle|cPickle|dill|shelve|Command|Cmd|syscall|StdinPipe|Printf|Fprintf|concat|format|RawSQL|extra|QueryOne|ExecOne|Where|WhereOr|SELECT|DELETE|UPDATE|INSERT|CREATE|ALTER|DROP)\b/i.test(source)) {
    return [];
  }
  const tree = await parse(rawLang, source);
  const flowLang = rawLang === 'python' ? 'python' : rawLang === 'go' ? 'go' : 'js';
  const findings = [];
  const reportedLines = new Set();
  const pendingSql = new Map();
  const consumedSql = new Set();
  const execCmdVars = new Set();
  const stdinPipeVars = new Set();
  const push = (row, msg = 'Dynamic execution or query construction needs review') => {
    if (reportedLines.has(row)) return;
    reportedLines.add(row);
    findings.push([row, 'high', msg, 'Use bound parameters or a structured argument list.']);
  };
  try {
    const info = flowLang === 'python'
      ? pythonInfo(tree.rootNode, inertLiteral)
      : flowLang === 'go'
        ? goInfo(tree.rootNode, inertLiteral)
        : summarize(tree.rootNode, inertLiteral);

    const hasWildcardYaml = flowLang === 'python' &&
      tree.rootNode.descendantsOfType('import_from_statement').some(imp =>
        imp.childForFieldName('module_name')?.text === 'yaml' &&
        imp.descendantsOfType('wildcard_import').length > 0
      );

    runScopedFlow({
      lang: flowLang,
      root: tree.rootNode,
      info,
      inert: inertLiteral,
      onNode(node, ctx) {
        const scopedInfo = { ...info, bindings: ctx.env };
        if (isDynamicSqlExpr(node, flowLang) && sqlHasUnsafeInterpolation(node, flowLang, ctx, graph, file, info)) {
          let outer = node.parent;
          while (outer && outer.type === 'parenthesized_expression') outer = outer.parent;
          if (!isDynamicSqlExpr(outer, flowLang) || !SQL_PATTERN.test(outer.text)) {
            let assignedVar = null;
            let p = outer;
            if (p?.type === 'expression_list') p = p.parent;
            if (p?.type === 'variable_declarator') assignedVar = p.childForFieldName('name')?.text;
            else if (['assignment_expression', 'augmented_assignment_expression', 'assignment', 'augmented_assignment'].includes(p?.type)) {
              assignedVar = p.childForFieldName('left')?.text;
            } else if (['assignment_statement', 'short_var_declaration'].includes(p?.type)) {
              assignedVar = p.childForFieldName('left')?.namedChild(0)?.text;
            } else if (['assignment_expression', 'augmented_assignment_expression', 'augmented_assignment', 'assignment_statement'].includes(node.type)) {
              assignedVar = node.childForFieldName('left')?.text || node.childForFieldName('left')?.namedChild(0)?.text;
            }
            if (assignedVar) {
              pendingSql.set(assignedVar, node.startPosition.row + 1);
            } else {
              push(node.startPosition.row + 1);
            }
          }
          return;
        }
        if (flowLang === 'go' && node.type === 'var_spec' && /\bexec\.Cmd$/.test(node.text)) {
          const vn = node.childForFieldName('name')?.text;
          if (vn) execCmdVars.add(vn);
        }
        if (flowLang === 'go' && node.type === 'assignment_statement') {
          const left = node.childForFieldName('left')?.namedChild(0);
          const right = node.childForFieldName('right')?.namedChild(0);
          if (left?.type === 'selector_expression' && right) {
            const recv = left.childForFieldName('operand')?.text;
            const fld = left.childForFieldName('field')?.text;
            if (execCmdVars.has(recv) && (fld === 'Path' || fld === 'Args')) {
              const r = graph.resolve(file, scopedInfo, ctx.eval(right), 0, { remaining: 512 });
              if (r.kind === 'array') {
                if (r.items.some(it => graph.resolve(file, scopedInfo, it, 0, { remaining: 512 }).kind !== 'literal')) {
                  push(node.startPosition.row + 1);
                }
              } else if (r.kind !== 'literal') {
                push(node.startPosition.row + 1);
              }
              return;
            }
          }
        }
        if (flowLang === 'js' && node.type === 'new_expression' && /^(?:Function|vm\.Script|Script)$/.test(node.childForFieldName('constructor')?.text || '')) {
          const lastArg = node.childForFieldName('arguments')?.namedChildren.at(-1);
          if (lastArg && graph.resolve(file, scopedInfo, ctx.eval(lastArg), 0, { remaining: 512 }).kind !== 'literal') {
            push(node.startPosition.row + 1);
          }
          return;
        }
        if (flowLang === 'go' && node.type === 'composite_literal' &&
            /^(?:exec\.)?Cmd$/.test(node.childForFieldName('type')?.text || '')) {
          let p = node.parent;
          while (p && ['unary_expression', 'parenthesized_expression', 'expression_list'].includes(p.type)) p = p.parent;
          if (p?.type === 'short_var_declaration' || p?.type === 'assignment_statement') {
            const v = p.childForFieldName('left')?.namedChild(0)?.text;
            if (v) execCmdVars.add(v);
          } else if (p?.type === 'var_spec') {
            const v = p.childForFieldName('name')?.text;
            if (v) execCmdVars.add(v);
          }
          const body = node.childForFieldName('body');
          const elts = body?.namedChildren.filter(c => c.type === 'keyed_element') || [];
          let unsafe = false;
          for (const kv of elts) {
            const key = kv.namedChild(0)?.text;
            const val = kv.namedChild(1)?.namedChild(0) || kv.namedChild(1);
            if (key === 'Path' && val && graph.resolve(file, scopedInfo, ctx.eval(val), 0, { remaining: 512 }).kind !== 'literal') {
              unsafe = true;
            }
            if (key === 'Args' && val) {
              const valRes = graph.resolve(file, scopedInfo, ctx.eval(val), 0, { remaining: 512 });
              if (valRes.kind === 'array') {
                if (valRes.items.some(el => graph.resolve(file, scopedInfo, el, 0, { remaining: 512 }).kind !== 'literal')) unsafe = true;
              } else if (val.type === 'composite_literal') {
                const items = val.childForFieldName('body')?.namedChildren || [];
                if (items.some(el => graph.resolve(file, scopedInfo, ctx.eval(el.namedChild(0) || el), 0, { remaining: 512 }).kind !== 'literal')) {
                  unsafe = true;
                }
              } else if (valRes.kind !== 'literal') {
                unsafe = true;
              }
            }
          }
          if (unsafe) push(node.startPosition.row + 1);
          return;
        }
        const isCall = flowLang === 'python' ? node.type === 'call' : node.type === 'call_expression';
        if (!isCall) return;
        const fn = node.childForFieldName('function');
        const fnText = fn?.text || '';
        const args = node.childForFieldName('arguments')?.namedChildren.filter(n => n.type !== 'comment') || [];

        // Check SQL execution calls receiving dynamically built SQL variables or direct SQL fragments
        const methodName = flowLang === 'python'
          ? fn?.childForFieldName('attribute')?.text
          : (fn?.childForFieldName('property')?.text || fn?.childForFieldName('field')?.text);
        const directSqlFn = flowLang === 'python' && fnText === 'RawSQL';
        const isOrmClause = ['Where', 'WhereOr', 'Having', 'Order', 'extra'].includes(methodName);
        const isPreparedExec = flowLang === 'js' &&
          ['all', 'get', 'run'].includes(methodName) &&
          fn?.type === 'member_expression' &&
          fn.childForFieldName('object')?.type === 'call_expression' &&
          /(?:^|\.)prepare$/.test(fn.childForFieldName('object')?.childForFieldName('function')?.text || '');
        if (!isPreparedExec && (directSqlFn || ['execute', 'executemany', 'executescript', 'mogrify', 'exec', 'fetch', 'fetchrow', 'fetchval', 'fetchmany', 'query', 'raw', 'Raw', 'extra', 'whereRaw', 'havingRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'andWhereRaw', 'orWhereRaw', 'selectRaw', 'fromRaw', 'Query', 'QueryEx', 'QueryOne', 'Exec', 'ExecEx', 'ExecOne', 'QueryRow', 'QueryRowEx', 'QueryContext', 'ExecContext', 'QueryRowContext', 'Prepare', 'PrepareContext', 'Queryx', 'QueryRowx', 'MustExec', 'Where', 'WhereOr', 'Having', 'Order', 'Select', 'Get', 'all', 'get', 'run', 'prepare'].includes(methodName)) && args.length) {
          let sqlArg = null;
          if (args[0]?.type === 'object') {
            sqlArg = args[0].namedChildren.find(p => p.type === 'pair' && /^(?:sql|text)$/.test(p.childForFieldName('key')?.text?.replace(/^['"]|['"]$/g, '') || ''))?.childForFieldName('value');
          } else if (methodName === 'extra') {
            const extraKw = args.find(a => a.type === 'keyword_argument' && /^(?:where|select|tables|order_by)$/.test(a.childForFieldName('name')?.text || ''));
            sqlArg = extraKw ? extraKw.childForFieldName('value') : args[0];
          } else {
            for (const cand of args.slice(0, 2)) {
              const cv = ctx.eval(cand);
              if ((cand.type === 'identifier' && pendingSql.has(cand.text)) || hasSqlTag(cv) || SQL_PATTERN.test(cand.text)) {
                sqlArg = cand;
                break;
              }
            }
            if (!sqlArg) sqlArg = methodName?.endsWith('Context') && args.length >= 2 ? args[1] : args[0];
          }
          if (sqlArg) {
            const v = ctx.eval(sqlArg);
            const dynSqlArg = (sqlArg.type === 'identifier' && pendingSql.has(sqlArg.text)) ||
              hasSqlTag(v) ||
              (!isOrmClause && (directSqlFn || methodName === 'raw' || methodName === 'Raw') && hasNonSafePart(v, graph, file, scopedInfo)) ||
              (isDynamicSqlExpr(sqlArg, flowLang) && hasNonSafePart(v, graph, file, scopedInfo));
            if (dynSqlArg && hasNonSafePart(v, graph, file, scopedInfo)) {
              if (sqlArg.type === 'identifier') {
                consumedSql.add(sqlArg.text);
                pendingSql.delete(sqlArg.text);
              }
              push(node.startPosition.row + 1);
              return;
            }
          }
        }

        if (flowLang === 'js') {
          const fnObj = fn?.type === 'member_expression' ? fn.childForFieldName('object') : null;
          const fnProp = fn?.type === 'member_expression' ? fn.childForFieldName('property')?.text : fnText;
          const bound = fn?.type === 'identifier' ? ctx.env.get(fnText) : (fnObj ? ctx.eval(fnObj) : null);
          const resolvedCpMethod = bound?.kind === 'import' ? bound.name : fnProp;
          const fromCp = fnText.startsWith('child_process.') ||
            Boolean(bound && ['namespace', 'import'].includes(bound.kind) && /(?:^|node:)child_process$/.test(bound.from || ''));

          if (fnText === 'eval' || /^vm\.(?:runIn(?:New|This)Context|runInContext|compileFunction|Script)$/.test(fnText)) {
            if (args[0] && graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (/(?:^|\.)(?:page|frame)\.(?:evaluate|evaluateOnNewDocument|setContent|addScriptTag)$/.test(fnText) && args[0]) {
            if (!['arrow_function', 'function_expression'].includes(args[0].type) &&
                graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (fnText === 'exec' || fnText === 'execSync' || (fromCp && /^(?:exec|execSync)$/.test(resolvedCpMethod || ''))) {
            if (args[0] && graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (/^(?:spawn|spawnSync|execFile|execFileSync)$/.test(resolvedCpMethod || '') ||
              /(?:^|\.)(?:spawn|spawnSync|execFile|execFileSync)$/.test(fnText)) {
            const effectiveCp = fromCp || (!bound && !info.imports.size && /^(?:spawnSync|execFileSync)$/.test(resolvedCpMethod || ''));
            const opts = args.find(a => {
              if (a.type === 'object') return /\bshell\s*:\s*(?:true\b|['"])/.test(a.text);
              if (a.type === 'identifier') {
                const v = ctx.eval(a);
                return v?.kind === 'object' && v.fields?.has('shell') && v.fields.get('shell') !== SAFE;
              }
              return false;
            });
            if (!effectiveCp && !opts) return;
            const cmdLit = Boolean(args[0] && (
              args[0].text === 'process.execPath' ||
              graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: 512 }).kind === 'literal'
            ));
            const shellCmd = args[0] && isShellArg(args[0], ctx.eval, graph, file, scopedInfo);
            const argListNode = args[1] && args[1] !== opts ? args[1] : null;
            const hasUnsafeArgList = argListNode && (() => {
              if (argListNode.type === 'array') {
                const elts = argListNode.namedChildren;
                const unsafeElt = elts.some(el => graph.resolve(file, scopedInfo, ctx.eval(el), 0, { remaining: 512 }).kind !== 'literal');
                if (shellCmd && unsafeElt) return true;
                if (isInterpUnsafeArgs(args[0], elts, ctx.eval, graph, file, scopedInfo, true)) return true;
                return Boolean(opts) && unsafeElt;
              }
              const arrVal = graph.resolve(file, scopedInfo, ctx.eval(argListNode), 0, { remaining: 512 });
              if (arrVal.kind === 'array') return arrVal.items.some(it => graph.resolve(file, scopedInfo, it, 0, { remaining: 512 }).kind !== 'literal');
              return arrVal.kind !== 'literal';
            })();
            if ((opts && (!cmdLit || hasUnsafeArgList || args.length <= 2)) || (!cmdLit) ||
                ((shellCmd || (argListNode?.type === 'array' && isInterpUnsafeArgs(args[0], argListNode.namedChildren, ctx.eval, graph, file, scopedInfo, true))) && hasUnsafeArgList)) {
              push(node.startPosition.row + 1);
            }
          }
        } else if (flowLang === 'python') {
          const rootName = fnText.split('.')[0];
          const pyAttr = fn?.type === 'attribute' ? fn.childForFieldName('attribute')?.text : fnText;
          const rootBinding = ctx.env.get(rootName);
          const pyResolvedMethod = rootBinding?.kind === 'import' ? rootBinding.name : pyAttr;
          const isOsExec = /^(?:eval|exec|os\.system|os\.popen)$/.test(fnText) ||
            ((rootBinding?.from === 'os' || fnText.startsWith('os.')) &&
              /^(?:system|popen|posix_spawnp?|spawn[lv]p?e?|exec[lv]p?e?)$/.test(pyResolvedMethod || ''));
          const isSubprocess = /^subprocess\.(?:run|Popen|call|check_output|check_call|getoutput|getstatusoutput|capture_output)$/.test(fnText) ||
            (rootBinding?.from === 'subprocess' &&
              ['run', 'Popen', 'call', 'check_output', 'check_call', 'getoutput', 'getstatusoutput', 'capture_output'].includes(pyResolvedMethod));
          const isYaml = rootName === 'yaml' || rootBinding?.from === 'yaml' ||
            (hasWildcardYaml && !rootBinding && ['load', 'load_all', 'unsafe_load', 'unsafe_load_all'].includes(fnText));

          if (isOsExec) {
            const posArgs = args.filter(a => a.type !== 'keyword_argument');
            const targetArg = /^spawn/.test(pyResolvedMethod || '') ? posArgs[1] : posArgs[0];
            if (targetArg && graph.resolve(file, scopedInfo, ctx.eval(targetArg), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (isSubprocess) {
            const shellTrue = args.some(a => a.type === 'keyword_argument' &&
              a.childForFieldName('name')?.text === 'shell' && a.childForFieldName('value')?.text === 'True');
            const kwArgsNode = args.find(a => a.type === 'keyword_argument' && a.childForFieldName('name')?.text === 'args');
            const firstArg = kwArgsNode ? kwArgsNode.childForFieldName('value') : args.find(a => a.type !== 'keyword_argument');
            const firstRes = firstArg ? graph.resolve(file, scopedInfo, ctx.eval(firstArg), 0, { remaining: 512 }) : SAFE;
            let listUnsafe = false;
            if (firstArg?.type === 'list' && firstArg.namedChildCount >= 1) {
              const binNode = firstArg.namedChild(0);
              const binSafe = graph.resolve(file, scopedInfo, ctx.eval(binNode), 0, { remaining: 512 }).kind === 'literal';
              const binShell = isShellArg(binNode, ctx.eval, graph, file, scopedInfo);
              const tail = firstArg.namedChildren.slice(1);
              const anyArgUnsafe = tail.some(el =>
                graph.resolve(file, scopedInfo, ctx.eval(el), 0, { remaining: 512 }).kind !== 'literal');
              listUnsafe = !binSafe || (binShell && anyArgUnsafe) || isInterpUnsafeArgs(binNode, tail, ctx.eval, graph, file, scopedInfo, true);
            } else if (firstRes.kind === 'array' && firstRes.items.length >= 1) {
              const binSafe = graph.resolve(file, scopedInfo, firstRes.items[0], 0, { remaining: 512 }).kind === 'literal';
              const binShell = Boolean(firstRes.items[0]?.shell);
              const anyArgUnsafe = firstRes.items.slice(1).some(it => graph.resolve(file, scopedInfo, it, 0, { remaining: 512 }).kind !== 'literal');
              listUnsafe = !binSafe || (binShell && anyArgUnsafe);
            } else if (firstRes.kind !== 'literal') {
              listUnsafe = true;
            }
            if (shellTrue || listUnsafe) push(node.startPosition.row + 1);
          } else if (isYaml &&
              (['unsafe_load', 'unsafe_load_all'].includes(pyResolvedMethod) ||
                ['load', 'load_all'].includes(pyResolvedMethod))) {
            const isInherentlyUnsafe = pyResolvedMethod === 'unsafe_load' || pyResolvedMethod === 'unsafe_load_all';
            const positionalArgs = args.filter(a => a.type !== 'keyword_argument');
            const kwLoader = args.find(a => a.type === 'keyword_argument' && a.childForFieldName('name')?.text === 'Loader')?.childForFieldName('value');
            const loaderNode = kwLoader || positionalArgs[1];
            const safeLoader = !isInherentlyUnsafe && loaderNode && /SafeLoader|CSafeLoader/.test(loaderNode.text || '');
            if (!safeLoader) push(node.startPosition.row + 1);
          } else if ((['pickle', '_pickle', 'cPickle', 'dill', 'shelve'].includes(rootName) ||
              ['pickle', '_pickle', 'cPickle', 'dill', 'shelve'].includes(rootBinding?.from)) &&
              ['load', 'loads', 'open', 'Unpickler'].includes(pyResolvedMethod) && args[0]) {
            if (graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          }
        } else if (flowLang === 'go') {
          const pkg = fn?.type === 'selector_expression' ? fn.childForFieldName('operand')?.text : '';
          const sel = fn?.type === 'selector_expression' ? fn.childForFieldName('field')?.text : '';
          if (sel === 'StdinPipe') {
            let p = node.parent;
            while (p && ['parenthesized_expression', 'expression_list'].includes(p.type)) p = p.parent;
            if (p?.type === 'short_var_declaration' || p?.type === 'assignment_statement') {
              const v = p.childForFieldName('left')?.namedChild(0)?.text;
              if (v) stdinPipeVars.add(v);
            }
          }
          if ((stdinPipeVars.has(pkg) && (sel === 'Write' || sel === 'WriteString') && args[0]) ||
              (pkg === 'io' && sel === 'WriteString' && stdinPipeVars.has(args[0]?.text) && args[1])) {
            const payload = pkg === 'io' ? args[1] : args[0];
            if (graph.resolve(file, scopedInfo, ctx.eval(payload), 0, { remaining: 512 }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          }
          const isGoExec = ((pkg === 'exec' || ctx.env.get(pkg)?.from === 'os/exec') && (sel === 'Command' || sel === 'CommandContext')) ||
            ((pkg === 'syscall' || pkg === 'unix') && (sel === 'Exec' || sel === 'ForkExec'));
          if (isGoExec) {
            let p = node.parent;
            while (p && ['parenthesized_expression', 'expression_list'].includes(p.type)) p = p.parent;
            if (p?.type === 'short_var_declaration' || p?.type === 'assignment_statement') {
              const v = p.childForFieldName('left')?.namedChild(0)?.text;
              if (v) execCmdVars.add(v);
            }
            const cmdArgs = sel === 'CommandContext' ? args.slice(1) : args;
            if (cmdArgs.length) {
              const cmdLit = graph.resolve(file, scopedInfo, ctx.eval(cmdArgs[0]), 0, { remaining: 512 }).kind === 'literal';
              const isShell = isShellArg(cmdArgs[0], ctx.eval, graph, file, scopedInfo);
              const anyUnsafeArg = cmdArgs.slice(1).some(a => graph.resolve(file, scopedInfo, ctx.eval(a), 0, { remaining: 512 }).kind !== 'literal');
              if (!cmdLit || (isShell && anyUnsafeArg)) push(node.startPosition.row + 1);
            }
          }
        }
      }
    });
    for (const [varName, row] of pendingSql) {
      if (!consumedSql.has(varName)) push(row);
    }
    return deduplicate(findings);
  } finally {
    tree.delete();
  }
}

const TLS_DISABLE_RE = /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|cert_reqs\s*=\s*(?:ssl\.CERT_(?:NONE|OPTIONAL)|['"](?:NONE|CERT_NONE|OPTIONAL)['"])|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]/i;
const CLEARTEXT_URL_RE = /\b(?:http|ws|ftp):\/\/([^\s"'`>)}]*)/gi;
const SAFE_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::(?:\d+|\$\{[^}\s/]*))?(?:[/?#]|$)/i;
const SAFE_XML_NS_RE = /^(?:www\.w3\.org\/(?:2000\/svg|1999\/(?:xhtml|xlink|02\/22-rdf-syntax-ns)|2001\/XMLSchema)|schemas\.xmlsoap\.org\/|schemas\.microsoft\.com\/|purl\.org\/|www\.opengis\.net\/)/i;
const SECRET_PROP_RE = /^(?:secret(?:[_-]?key)?|client[_-]?secret|jwt[_-]?secret(?:[_-]?key)?|session[_-]?secret|cookie[_-]?secret|signing[_-]?(?:key|secret)|api[_-]?key|password|passwd|private[_-]?key|auth[_-]?(?:token|secret)|access[_-]?token|refresh[_-]?token)$/i;
const fallbackSecret = rule(
  secret,
  'high',
  'Possible hard-coded credential',
  'Remove the literal, rotate the credential and use secret storage.'
);

async function secretFindings(file, source) {
  const findings = [];
  const rawLang = grammars[file.split('.').pop().toLowerCase()];
  if (typeof rawLang !== 'string') {
    return fallbackSecret.run(file, source);
  }
  const tree = await safeParse(rawLang, source);
  if (!tree) return fallbackSecret.run(file, source);
  const ignoredSpans = [];
  try {
    for (const node of tree.rootNode.descendantsOfType(['comment'])) {
      ignoredSpans.push([node.startIndex, node.endIndex]);
    }
    const inComment = idx => ignoredSpans.some(([s, e]) => idx >= s && idx < e);
    const lines = source.split('\n');
    let offset = 0;
    for (let i = 0; i < lines.length; i++) {
      const m = secret.exec(lines[i]);
      if (m && !inComment(offset + m.index)) {
        findings.push([i + 1, 'high', 'Possible hard-coded credential', 'Remove the literal, rotate the credential and use secret storage.']);
      }
      offset += lines[i].length + 1;
    }

    if (['javascript', 'typescript', 'tsx', 'python', 'go'].includes(rawLang)) {
      const flowLang = rawLang === 'python' ? 'python' : rawLang === 'go' ? 'go' : 'js';
      const info = flowLang === 'python'
        ? pythonInfo(tree.rootNode, inertLiteral)
        : flowLang === 'go'
          ? goInfo(tree.rootNode, inertLiteral)
          : summarize(tree.rootNode, inertLiteral);
      const isTsTypeDecl = n => {
        for (let p = n; p; p = p.parent) {
          if (['interface_declaration', 'type_alias_declaration', 'property_signature'].includes(p.type)) return true;
        }
        return false;
      };
      const pushIfSecret = (node, valNode, ctx) => {
        if (!valNode) return;
        let unwrapped = unwrapTs(valNode);
        if (unwrapped?.type === 'call_expression' && /^Buffer\.from$/.test(unwrapped.childForFieldName('function')?.text || '')) {
          unwrapped = unwrapped.childForFieldName('arguments')?.namedChild(0);
        }
        const v = unwrapped ? ctx.eval(unwrapped) : null;
        if (v?.kind === 'literal' && v.nonEmpty) {
          findings.push([node.startPosition.row + 1, 'high', 'Possible hard-coded credential', 'Remove the literal, rotate the credential and use secret storage.']);
        }
      };
      runScopedFlow({
        lang: flowLang,
        root: tree.rootNode,
        info,
        inert: inertLiteral,
        onNode(node, ctx) {
          if ((node.type === 'pair' || node.type === 'keyed_element') && !isTsTypeDecl(node)) {
            const k = node.type === 'keyed_element'
              ? node.namedChild(0)?.text?.replace(/^['"]|['"]$/g, '')
              : node.childForFieldName('key')?.text?.replace(/^['"]|['"]$/g, '');
            const vNode = node.type === 'keyed_element'
              ? (node.namedChild(1)?.namedChild(0) || node.namedChild(1))
              : node.childForFieldName('value');
            if (k && SECRET_PROP_RE.test(k)) pushIfSecret(node, vNode, ctx);
          } else if (flowLang === 'python' && ['default_parameter', 'keyword_argument'].includes(node.type)) {
            const pName = node.childForFieldName('name')?.text;
            if (pName && SECRET_PROP_RE.test(pName)) pushIfSecret(node, node.childForFieldName('value'), ctx);
          } else if (['variable_declarator', 'assignment_expression', 'assignment', 'short_var_declaration'].includes(node.type)) {
            const lhs = node.childForFieldName('name') || node.childForFieldName('left')?.namedChild(0) || node.childForFieldName('left');
            const rhs = node.childForFieldName('value') || node.childForFieldName('right')?.namedChild(0) || node.childForFieldName('right');
            if (lhs?.type === 'identifier' && SECRET_PROP_RE.test(lhs.text)) pushIfSecret(node, rhs, ctx);
          } else if ((flowLang === 'js' && node.type === 'call_expression') || (flowLang === 'python' && node.type === 'call')) {
            const fnText = node.childForFieldName('function')?.text || '';
            const args = node.childForFieldName('arguments')?.namedChildren || [];
            if (/\bjwt\.(?:sign|verify|encode)$/.test(fnText) && args[1]) {
              pushIfSecret(node, args[1], ctx);
            } else if (/^crypto\.createHmac$/.test(fnText) && args[1]) {
              pushIfSecret(node, args[1], ctx);
            } else if (flowLang === 'js' && /\b(?:jwt|expressJwt|expressjwt)$/.test(fnText) && args[0]) {
              const argVal = ctx.eval(args[0]);
              if (argVal?.kind === 'object' && argVal.fields?.get('secret')?.kind === 'literal' && argVal.fields.get('secret')?.nonEmpty) {
                findings.push([node.startPosition.row + 1, 'high', 'Possible hard-coded credential', 'Remove the literal, rotate the credential and use secret storage.']);
              }
            }
          }
        }
      });
    }
    return deduplicate(findings);
  } finally {
    tree.delete();
  }
}

async function networkFindings(file, source) {
  if (!/(?:https?:|ws:\/\/|ftp:\/\/|HTTPConnection|ftplib\.FTP|telnetlib|ListenAndServe|verify\s*=|rejectUnauthorized|InsecureSkipVerify|cert_reqs|NODE_TLS_REJECT_UNAUTHORIZED)/i.test(source)) return [];
  const lang = grammars[file.split('.').pop().toLowerCase()];
  const ignoredSpans = [];
  const findings = [];
  if (typeof lang === 'string') {
    const tree = await safeParse(lang, source);
    if (tree) try {
      for (const node of tree.rootNode.descendantsOfType(['comment', 'regex'])) {
        ignoredSpans.push([node.startIndex, node.endIndex]);
      }
      if (lang === 'python') {
        for (const str of tree.rootNode.descendantsOfType('string')) {
          if (str.parent?.type === 'expression_statement' && ['module', 'block'].includes(str.parent?.parent?.type)) {
            ignoredSpans.push([str.startIndex, str.endIndex]);
          }
        }
      }
      if (['javascript', 'typescript', 'tsx', 'python', 'go'].includes(lang)) {
        const flowLang = lang === 'python' ? 'python' : lang === 'go' ? 'go' : 'js';
        const info = flowLang === 'python'
          ? pythonInfo(tree.rootNode, inertLiteral)
          : flowLang === 'go'
            ? goInfo(tree.rootNode, inertLiteral)
            : summarize(tree.rootNode, inertLiteral);
        const hasUrlHttp = (val, d = 0) => Boolean(val && d < 6 &&
          (val.urlHttp || (val.kind === 'parts' && val.values?.some(v => hasUrlHttp(v, d + 1)))));
        runScopedFlow({
          lang: flowLang,
          root: tree.rootNode,
          info,
          inert: inertLiteral,
          onNode(node, ctx) {
            const isCall = flowLang === 'python' ? node.type === 'call' : node.type === 'call_expression';
            if (!isCall) return;
            const fn = node.childForFieldName('function');
            const fnText = fn?.text || '';
            const args = node.childForFieldName('arguments')?.namedChildren || [];
            if (flowLang === 'go' && /(?:^|\.)ListenAndServe$/.test(fnText) && args[0]) {
              const addr = args[0].text.replace(/^["'`]|["'`]$/g, '');
              if (!/^(?:localhost|127\.0\.0\.1|\[::1\]):/.test(addr)) {
                findings.push([node.startPosition.row + 1, 'medium', 'Insecure network transport or certificate setting', 'Enable TLS verification and require HTTPS.']);
              }
            }
            if (flowLang === 'python' && (/(?:^|\.)(?:HTTPConnection|FTP|Telnet)$/.test(fnText) ||
                ctx.env.get(fnText)?.kind === 'import' && /^(?:HTTPConnection|FTP|Telnet)$/.test(ctx.env.get(fnText).name))) {
              const hostArg = args[0]?.text?.replace(/^['"]|['"]$/g, '') || '';
              if (!/^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(hostArg)) {
                findings.push([node.startPosition.row + 1, 'medium', 'Insecure network transport or certificate setting', 'Enable TLS verification and require HTTPS.']);
              }
            }
            const isNetCall = /^(?:fetch|urlopen|Request|request\.urlopen|urllib\.request\.urlopen|http\.(?:Get|Post|Head|NewRequest)|requests\.(?:get|post|put|delete|patch|head|request|Request)|session\.(?:get|post|put|delete|patch|head|request)|axios(?:\.(?:get|post|put|delete|request))?)$/i.test(fnText) ||
              (flowLang === 'python' && ctx.env.get(fnText)?.kind === 'import' && /^(?:urlopen|Request)$/.test(ctx.env.get(fnText).name || '')) ||
              (flowLang === 'python' && /\.(?:get|post|put|delete|patch|head|request)$/.test(fnText));
            if (isNetCall && args.some(a => hasUrlHttp(ctx.eval(a?.type === 'keyword_argument' ? a.childForFieldName('value') : a)))) {
              findings.push([node.startPosition.row + 1, 'medium', 'Insecure network transport or certificate setting', 'Enable TLS verification and require HTTPS.']);
            }
          }
        });
      }
    } finally {
      tree.delete();
    }
  }
  const inIgnored = idx => ignoredSpans.some(([s, e]) => idx >= s && idx < e);

  const lines = source.split('\n');
  let offset = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineStart = offset;
    offset += line.length + 1;

    let flagged = false;
    const tls = TLS_DISABLE_RE.exec(line);
    if (tls && !inIgnored(lineStart + tls.index)) flagged = true;
    if (!flagged) {
      CLEARTEXT_URL_RE.lastIndex = 0;
      let match;
      while ((match = CLEARTEXT_URL_RE.exec(line))) {
        if (inIgnored(lineStart + match.index)) continue;
        const rest = match[1];
        const before = line.slice(0, match.index);
        if (!rest && !/^(?:ws|ftp):\/\//i.test(match[0])) continue;
        if (/(?:startsWith|endsWith|indexOf|includes|replace|match|split)\s*\(\s*["'`]$/.test(before)) continue;
        if (!rest && /(?:===?|!==?)\s*["']$/.test(before)) continue;
        if (/\bxmlns(?::[\w-]+)?\s*=\s*["']$/i.test(before)) continue;
        if (SAFE_HOST_RE.test(rest) || SAFE_XML_NS_RE.test(rest)) continue;
        flagged = true;
        break;
      }
    }
    if (flagged) {
      findings.push([i + 1, 'medium', 'Insecure network transport or certificate setting', 'Enable TLS verification and require HTTPS.']);
    }
  }
  return deduplicate(findings);
}

/**
 * Declarative check plugins automatically exposed as `check_*` MCP tools.
 */
export const plugins = {
  secrets: { run: secretFindings },
  injection: { run: injectionFindings },
  xss: { run: domFindings },
  error_handling: rule(
    /except(?: Exception)?\s*:\s*pass|catch\s*(?:\([^)]*\))?\s*\{\s*\}|\b_\s*=\s*[^=].*\.Close\(/,
    'medium',
    'Failure is discarded',
    'Handle the error or document the recovery behavior.'
  ),
  paths: { run: pathFindings },
  network: { run: networkFindings },
  dead_code: rule(
    /\bif\s*(?:False\s*:|\(false\)|false\s*\{)/,
    'low',
    'Constant-false branch',
    'Remove or correct the unreachable branch.'
  ),
  dependencies: { run: dependencyFindings },
  css: {
    run: (file, source) => {
      if (!file.endsWith('.css')) return [];
      const seen = new Set();
      return source.split('\n').flatMap((line, index) => {
        const match = line.match(/^\s*(\.[\w-]+)\s*\{/);
        if (!match) return [];
        if (seen.has(match[1])) {
          return [[
            index + 1,
            'low',
            'Repeated class selector',
            'Review cascade order before merging declarations.'
          ]];
        }
        seen.add(match[1]);
        return [];
      });
    }
  },
  complexity: { run: syntax },
  duplication: {
    run: (file, source) => {
      const seen = new Set();
      return source.split('\n').flatMap((line, index) => {
        const trimmed = line.trim();
        if (trimmed.length < 70) return [];
        if (seen.has(trimmed)) {
          return [[
            index + 1,
            'low',
            'Repeated long source line',
            'Review repeated behavior for extraction.'
          ]];
        }
        seen.add(trimmed);
        return [];
      });
    }
  },
  hygiene: rule(
    /[ \t]+$/,
    'low',
    'Trailing whitespace',
    'Remove trailing spaces on this line.'
  )
};

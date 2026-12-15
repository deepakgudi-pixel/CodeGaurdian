import { ModuleGraph, summarize, UNKNOWN, SANITIZED, SAFE } from './flow.mjs';
import { runScopedFlow } from './scope-flow.mjs';
import { dependencyFindings } from './dependencies.mjs';
import Parser from 'web-tree-sitter';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
await Parser.init();

const grammars = {
  js: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  htm: 'html',
  jsx: 'javascript',
  ts: 'typescript',
  mts: 'typescript',
  cts: 'typescript',
  tsx: 'tsx',
  html: 'html',
  css: 'css'
};

/**
 * Resolve the Tree-sitter language for a file path.
 * Handles dotfiles (e.g. .eslintrc) and multi-dot extensions (e.g. config.min.js).
 * @param {string} file - File path
 * @returns {string | undefined} Tree-sitter language name, or undefined if unsupported
 */
function getLanguage(file) {
  const parts = file.split('.');
  // No extension, or dotfile without extension (e.g. .eslintrc, Dockerfile)
  if (parts.length <= 1 || (parts.length === 2 && parts[0] === '')) return undefined;
  const ext = parts.pop().toLowerCase();
  return grammars[ext];
}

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

// Shared module graph instance used when callers don't supply one.
// Prevents O(n²) rebuilds when scanning many files in the same process.
const sharedGraph = new ModuleGraph();

// Named constants replacing magic numbers throughout this module.
const MAX_FINDINGS_PER_SCAN = 20;
const LARGE_BODY_THRESHOLD_ROWS = 80;
const MAX_CONSTANT_FOLD_DEPTH = 12;
const MAX_INERT_LITERAL_DEPTH = 8;
const MAX_GRAPH_RESOLVE_REMAINING = 512;
const MAX_SECRET_LINE_CHARS = 4096;

/**
 * A single static-analysis finding row.
 * @typedef {number[]} FindingRow
 * @property {number} 0 - 1-based line number
 * @property {'low' | 'medium' | 'high'} 1 - Severity
 * @property {string} 2 - Human-readable message
 * @property {string} 3 - Remediation suggestion
 */

/**
 * Result of resolving a value through the import/data-flow graph.
 * @typedef {Object} GraphResolveResult
 * @property {'literal' | 'sanitized' | 'input' | 'unknown' | 'parts' | 'array'} kind
 * @property {string} [origin] - Taint origin description
 * @property {boolean} [fromParam] - Whether value originated from a function parameter
 * @property {boolean} [shell] - Whether value is shell-tainted
 * @property {boolean} [urlHttp] - Whether value is an insecure URL
 * @property {boolean} [sql] - Whether value contains SQL
 * @property {boolean} [nonEmpty] - Whether literal is non-empty
 * @property {string} [text] - Literal text value
 * @property {GraphResolveResult[]} [items] - Array items when kind === 'array'
 * @property {GraphResolveResult[]} [values] - Parts when kind === 'parts'
 * @property {Map<string, GraphResolveResult>} [fields] - Object fields when kind === 'object'
 * @property {string} [domain] - Sanitization domain (e.g. 'html', 'paths')
 */

/**
 * Evaluation context passed to flow callbacks.
 * @typedef {Object} EvalContext
 * @property {Map<string, GraphResolveResult>} env - Variable bindings
 * @property {(node: ImportedNode) => GraphResolveResult | null} eval - Evaluate a syntax node
 */

/**
 * Tree-sitter syntax node (minimal shape used by checks).
 * @typedef {Object} SyntaxNode
 * @property {string} type - Node type
 * @property {string} text - Source text
 * @property {number} startPosition - { row, column }
 * @property {number} endPosition - { row, column }
 * @property {boolean} isMissing - Whether node is missing
 * @property {boolean} hasError - Whether subtree contains parse errors
 * @property {SyntaxNode[]} children - Child nodes
 * @property {SyntaxNode[]} namedChildren - Named child nodes
 * @property {SyntaxNode} parent - Parent node
 * @property {SyntaxNode} [lastNamedChild] - Last named child
 * @property {SyntaxNode[]} descendantsOfType - (types) => matching descendants
 * @property {SyntaxNode | null} childForFieldName - (name) => child node
 * @property {number} namedChildCount - Count of named children
 * @property {SyntaxNode} namedChild - (index) => named child
 * @property {number} startIndex - Byte offset
 * @property {number} endIndex - Byte offset
 */

/**
 * Check plugin shape exposed as `check_*` MCP tools.
 * @typedef {Object} CheckPlugin
 * @property {(file: string, source: string, opts?: { graph?: ModuleGraph, denyPackages?: string[], htmlPolicy?: Object }) => Promise<FindingRow[]>} run
 */

/**
 * Parse source text with Tree-sitter WASM for a supported web language.
 * @param {string} lang - Language name (javascript, typescript, tsx, html, css)
 * @param {string} source - Source code text
 * @returns {Promise<import('web-tree-sitter').Tree>} Tree-sitter tree
 */
export async function parse(lang, source) {
  if (!Object.values(grammars).includes(lang)) throw Error('Unsupported web grammar');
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
  } catch (err) {
    console.error(
      `[code-guardian] Tree-sitter parse failed for language "${lang}":`,
      err instanceof Error ? err.message : String(err)
    );
    return null;
  }
}

/**
 * Parse supported languages with Tree-sitter WASM to flag syntax errors,
 * missing nodes, and overly long functions/control blocks.
 *
 * @param {string} file - File path (extension determines language)
 * @param {string} source - Source code text
 * @returns {Promise<FindingRow[]>} Syntax findings (max 20)
 */
export async function syntax(file, source) {
  const lang = getLanguage(file);
  if (typeof lang !== 'string') return [];

  const tree = await safeParse(lang, source);
  if (!tree) return [];
  try {
    const findings = [];
    const stack = [tree.rootNode];

    while (stack.length && findings.length < MAX_FINDINGS_PER_SCAN) {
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
        node.endPosition.row - node.startPosition.row > LARGE_BODY_THRESHOLD_ROWS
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

const SECRET_KEY_BODY = '(?:[a-z0-9_-]*?(?:password|passwd|api[_-]?key|client[_-]?secret|jwt[_-]?secret(?:[_-]?key)?|session[_-]?secret|cookie[_-]?secret|signing[_-]?(?:key|secret)|private[_-]?key|secret[_-]?(?:access[_-]?)?key|secret|(?:access|auth|refresh|bearer|api)[_-]?token|token))';
const SECRET_KEY_RE = new RegExp(`^(?:[a-z0-9_-]+\\.)*${SECRET_KEY_BODY}(?:\\d+)?$`, 'i');
const NON_SECRET_KEY_RE = /^(?:[a-z0-9_-]+\.)*(?:forgot|reset|change|recover|empty|blank|missing|invalid|incorrect|wrong|weak|valid|validate|check|verify|require|required|confirm|repeat|retype|show|hide|toggle|mask|unmask|has|is|min|max)[_-]?(?:password|passwd)$/i;
const isSecretKeyName = key => Boolean(key) && SECRET_KEY_RE.test(key) && !NON_SECRET_KEY_RE.test(key);
const SECRET_TOKEN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:sk_live_[A-Za-z0-9_-]{6,}|rk_live_[A-Za-z0-9_-]{6,}|sk-(?:proj-|ant-|or-v\d+-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[A-Za-z0-9_-]{20,})\b/;
const DB_URL_RE = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|mssql|sqlserver|cockroachdb|amqps?|clickhouse):\/\/([^:\s"'`<>]*):([^\s@"'`<>]+)@/gi;
const QUOTED_KV_RE = new RegExp(`(?:(["'])(?:[A-Za-z0-9_-]+\\.)*([A-Za-z0-9_-]+)\\1\\s*\\]?|\\b((?:[A-Za-z0-9_-]+\\.)*[A-Za-z0-9_-]+))\\s*(?:\\?\\s*)?(?::\\s*[A-Za-z_][\\w$.<>\\[\\]| ?]{0,36}|\\s+(?:string|str))?\\s*(?::=?|=)\\s*(\`[^\`\\n\${}]*\`|"[^"\\n]*"|'[^'\\n]*')`, 'g');
const UNQUOTED_KV_RE = /^\s*(?:export\s+|-\s+)?(["']?(?:[A-Za-z0-9_-]+\.)*[A-Za-z0-9_-]+["']?)\s*(?:=|:)\s*(.+)$/;
const ROUTE_PATH_RE = /^\/[a-z0-9_-]+(?:\/[a-z0-9_-]+)*\/?$/i;
const UI_COPY_RE = /^(?:(?:invalid|incorrect|wrong|missing|empty|required|weak|forgot|reset)\s+(?:password|passphrase|token|secret|key|credentials?)\??|(?:password|passphrase|token|secret|key|credentials?)\s+(?:is\s+required|cannot\s+be\s+empty|must\s+(?:be|contain|include|have)\b.*|do(?:es)?\s+not\s+match.*|too\s+(?:short|long|weak).*|is\s+(?:invalid|incorrect|missing).*))$/i;
const PLACEHOLDER_RE = /^(?:changeme|change[_-]?(?:me|this)|replace[_-]?(?:me|this)|replace[_-]?with[_-]?.*|placeholder|todo|fixme|tbd|redacted|\[redacted(?:\s+line)?\]|your[_-].*|<[^>\s]{1,40}>|\[[^\]\s]{1,40}\]|__[A-Z0-9_]{2,40}__|\*{3,}|x{4,}|\.{3,}|-{3,}|none|null|nil|undefined|empty|blank|~|true|false|(?:enter|insert|put|add|set|paste|type)\s+(?:your\s+)?(?:password|passwd|secret|key|token|value|credential).*|(?:password|passwd|api[_-]?key|secret|token)[_-]here)$/i;

function unquoteScalar(raw) {
  const s = String(raw || '').trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")) || (s.startsWith('`') && s.endsWith('`')))) {
    return { text: s.slice(1, -1), quoted: true };
  }
  return { text: s, quoted: false };
}

function isEnvReference(raw) {
  const v = String(raw || '').trim();
  if (!v) return false;
  if (/^(?:\$\{+(?:env:)?[A-Za-z0-9_.]+\}+|\$[A-Za-z_][A-Za-z0-9_.]*|\$\([A-Za-z_][A-Za-z0-9_.]*\)|%[A-Za-z_][A-Za-z0-9_]*%|\{\{\s*[\w.-]+\s*\}\}|\$\{\{\s*[^}]+\s*\}\})$/.test(v)) {
    return true;
  }
  if (/\$\{\{[^}]+\}\}|\$\{[A-Za-z_][^}]*\}/.test(v) && /^[\s\w./:@+-]*(?:\$\{\{[^}]+\}\}|\$\{[A-Za-z_][^}]*\})[\s\w./:@+-]*$/.test(v)) {
    return true;
  }
  return /^(?:process|import\.meta|Bun)\.env(?:\.|\[)|^Deno\.env\.get\b|^os\.environ\b/i.test(v);
}

function isPlaceholder(raw) {
  const v = String(raw || '').trim();
  return !v || PLACEHOLDER_RE.test(v) || ROUTE_PATH_RE.test(v) || UI_COPY_RE.test(v);
}

function isRealSecretValue(raw, { unquoted = false, minLen = 1 } = {}) {
  const { text, quoted } = unquoteScalar(raw);
  const trimmed = text.trim();
  if (!trimmed || trimmed.length < minLen) return false;
  if (unquoted && !quoted && (/^[|>][+-]?$/.test(trimmed) || /^[*&][A-Za-z0-9_-]+$/.test(trimmed))) return false;
  return !isEnvReference(trimmed) && !isPlaceholder(trimmed);
}

/**
 * Test a single line for hard-coded secrets.
 *
 * @param {string} line - Source line to scan
 * @param {Object} [opts]
 * @param {boolean} [opts.allowUnquoted] - Allow unquoted key/value detection
 * @param {boolean} [opts.skipKeyValues] - Skip key=value pattern matching
 * @returns {boolean} True if a likely secret is present
 */
export function hasSecretLine(line, { allowUnquoted = false, skipKeyValues = false } = {}) {
  if (!line || (allowUnquoted && /^\s*#/.test(line))) return false;
  if (SECRET_TOKEN_RE.test(line)) return true;

  DB_URL_RE.lastIndex = 0;
  for (let m; (m = DB_URL_RE.exec(line)) !== null;) {
    if (isRealSecretValue(m[2])) return true;
  }

  if (!skipKeyValues) {
    QUOTED_KV_RE.lastIndex = 0;
    for (let m; (m = QUOTED_KV_RE.exec(line)) !== null;) {
      const key = m[2] || m[3];
      if (isSecretKeyName(key) && isRealSecretValue(m[4], { minLen: 3 })) return true;
    }
  }

  if (allowUnquoted && !/^\s*(?:const|let|var)\b/.test(line)) {
    const m = UNQUOTED_KV_RE.exec(line);
    if (m) {
      const key = unquoteScalar(m[1]).text;
      const rhs = m[2].replace(/\s+#.*$/, '').trim();
      if (rhs && !rhs.startsWith('#') && isSecretKeyName(key) && isRealSecretValue(rhs, { unquoted: true, minLen: 3 })) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Secret-check plugin shape used by the `check_secrets` MCP tool.
 * @type {{ test: (line: string) => boolean }}
 */
export const secret = { test: line => hasSecretLine(line, { allowUnquoted: true }) };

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

// Fold a small, bounded set of literal operations in JavaScript and TypeScript.
function constantText(node, depth = 0) {
  if (!node || depth > MAX_CONSTANT_FOLD_DEPTH || node.hasError()) return;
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
  if (!node || depth > MAX_INERT_LITERAL_DEPTH || node.hasError()) return false;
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

/**
 * Extract module bindings, exports, and imports from a source file.
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @param {Object} [htmlPolicy] - HTML sanitizer policy
 * @returns {Promise<{ bindings: Map<string, any>, exports: Set<string>, imports: any[] }>}
 */
export async function moduleInfo(file, source, htmlPolicy = {}) {
  const lang = getLanguage(file);
  const tree = await safeParse(lang, source);
  if (!tree) return { bindings: new Map(), exports: new Set(), imports: [] };
  try {
    const info = summarize(tree.rootNode, inertLiteral, htmlPolicy);
    return { bindings: info.bindings, exports: info.exports, imports: info.imports };
  } finally {
    tree.delete();
  }
}

function deduplicate(rows) {
  const seen = new Set();
  return rows.filter(row => {
    if (!Array.isArray(row) || row.length < 3) return false;
    const key = `${row[0]}:${row[1]}:${row[2]}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).sort((a, b) => a[0] - b[0]);
}

/**
 * Detect XSS / dangerous HTML sinks (innerHTML, dangerouslySetInnerHTML, etc.)
 * using Tree-sitter AST and data-flow tracking.
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @param {Object} [opts]
 * @param {ModuleGraph} [opts.graph] - Module import graph
 * @param {number} [opts.offset] - Line offset for inline HTML
 * @param {Object} [opts.htmlPolicy] - HTML sanitizer policy
 * @returns {Promise<FindingRow[]>} XSS findings
 */
async function domFindings(file, source, { graph = sharedGraph, offset = 0, htmlPolicy = {} } = {}) {
  const lang = getLanguage(file);

  if (!lang || !['javascript', 'typescript', 'tsx', 'html'].includes(lang)) return [];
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
      const result = graph.resolve(file, scopedInfo, val, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }, 'html', htmlPolicy);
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
              const spreadVal = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(args[0].namedChild(0)), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }, 'html', htmlPolicy);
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
                const res = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(arg), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }, 'html', htmlPolicy);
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

function isPathJoinCall(fn, ctx, lang) {
  if (!fn) return false;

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

/**
 * Detect unsafe filesystem access using request data as file paths.
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @param {Object} [opts]
 * @param {ModuleGraph} [opts.graph] - Module import graph
 * @returns {Promise<FindingRow[]>} Path traversal findings
 */
async function pathFindings(file, source, { graph = sharedGraph } = {}) {
  const rawLang = getLanguage(file);
  if (!rawLang || !['javascript', 'tsx', 'typescript'].includes(rawLang)) return directPath.run(file, source);
  if (!/\b(?:open|openSync|readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|exists|existsSync|stat|statSync|lstat|lstatSync|access|accessSync|mkdir|mkdirSync|rmdir|rmdirSync|rename|renameSync|copyFile|copyFileSync|chmod|chmodSync|chown|chownSync|realpath|realpathSync|truncate|truncateSync|mkdtemp|mkdtempSync|sendFile|sendfile|download|Open|ReadFile|OpenFile|Create|read_text|read_bytes|write_text|write_bytes|send_file|join|resolve)\b/.test(source)) {
    return [];
  }
  const tree = await parse(rawLang, source);
  const flowLang = 'js';
  const result = [];
  const pendingJoins = [];
  const guardedVars = new Set();
  const sunkVars = new Set();
  const sinkTriggeredLines = new Set();
  try {
    const info = summarize(tree.rootNode, inertLiteral);

    runScopedFlow({
      lang: flowLang,
      root: tree.rootNode,
      info,
      inert: inertLiteral,
      onNode(node, ctx) {
        for (const [k, v] of ctx.env) {
          if (v?.kind === 'sanitized' && v.domain === 'paths') guardedVars.add(k);
        }
        const isCall = node.type === 'call_expression';
        if (!isCall) return;
        const fn = node.childForFieldName('function');
        const fnText = fn?.text || '';

        // Track unguarded path.join / path.resolve / os.path.join (reported unless guarded or later sunk)
        if ((flowLang === 'js') && isPathJoinCall(fn, ctx, flowLang)) {
          const args = (node.childForFieldName('arguments')?.namedChildren || []).filter(a => a.type !== 'comment');
          const scopedInfo = { ...info, bindings: ctx.env };
          let taintedArg = null;
          for (let i = 0; i < args.length; i++) {
            const valNode = args[i];
            const res = graph.resolve(file, scopedInfo, ctx.eval(valNode), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }, 'paths');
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
        {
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
        const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(pathArg), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }, 'paths');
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
  const res = graph.resolve(file, scopedInfo, val, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
  if (res.kind === 'array') return res.items?.some(it => hasNonSafePart(it, graph, file, scopedInfo, depth + 1));
  return res.kind !== 'literal' && res.kind !== 'sanitized';
};

function sqlHasUnsafeInterpolation(node, lang, ctx, graph, file, info) {
  if ((lang === 'js' && node.type === 'augmented_assignment_expression')) {
    const leftNode = node.childForFieldName('left')?.type === 'expression_list'
      ? node.childForFieldName('left').namedChild(0)
      : node.childForFieldName('left');
    const rightNode = node.childForFieldName('right')?.type === 'expression_list'
      ? node.childForFieldName('right').namedChild(0)
      : node.childForFieldName('right');
    const leftVal = leftNode ? ctx.eval(leftNode) : null;
    if (!hasSqlTag(leftVal) && !SQL_PATTERN.test(node.text)) return false;
    if (!rightNode) return false;
    const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(rightNode), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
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
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  const isSqlExpr = SQL_PATTERN.test(node.text) || hasSqlTag(ctx.eval(node));
  if (!isSqlExpr) return false;
  if (isJsFormat) {
    const args = node.childForFieldName('arguments')?.namedChildren.slice(1) || [];
    return args.some(a => {
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(a), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  if (lang === 'js' && node.type === 'template_string') {
    const subs = node.namedChildren.filter(c => c.type === 'template_substitution');
    if (!subs.length) return false;
    return subs.some(s => {
      const r = graph.resolve(file, { ...info, bindings: ctx.env }, ctx.eval(s.namedChild(0)), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
      return r.kind !== 'literal' && r.kind !== 'sanitized';
    });
  }
  if (lang === 'js' && node.type === 'binary_expression') {
    const op = node.childForFieldName('operator')?.text;
    if (op !== '+') return false;
    const val = ctx.eval(node);
    const resolved = graph.resolve(file, { ...info, bindings: ctx.env }, val, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
    return resolved.kind !== 'literal' && resolved.kind !== 'sanitized';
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
  const firstRes = graph.resolve(file, scopedInfo, isAst ? evalFn(firstArgNode) : firstArgNode, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
  if (firstRes.kind !== 'literal') return true;
  if (/^(?:-c|-e|--eval|-r)$/.test(firstTxt || '') && listNodesOrValues.length >= 2) {
    const secondRes = graph.resolve(file, scopedInfo, isAst ? evalFn(listNodesOrValues[1]) : listNodesOrValues[1], 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
    return secondRes.kind !== 'literal';
  }
  return false;
}

function isShellArg(argNode, evalExpr, graph, file, scopedInfo) {
  const txt = constantText(argNode);
  if (txt && SHELL_BINS.has(txt)) return true;
  const v = evalExpr(argNode);
  if (v?.shell) return true;
  const r = graph.resolve(file, scopedInfo, v, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
  return Boolean(r?.shell);
}

/**
 * Detect SQL injection, command injection, and unsafe dynamic execution.
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @param {Object} [opts]
 * @param {ModuleGraph} [opts.graph] - Module import graph
 * @returns {Promise<FindingRow[]>} Injection findings
 */
async function injectionFindings(file, source, { graph = sharedGraph } = {}) {
  const rawLang = getLanguage(file);
  if (!rawLang || !['javascript', 'tsx', 'typescript'].includes(rawLang)) return fallbackInjection.run(file, source);
  if (!/\b(?:eval|exec|execSync|spawn|spawnSync|execFile|execFileSync|runInNewContext|runInThisContext|runInContext|compileFunction|Script|Function|evaluate|setContent|addScriptTag|system|popen|posix_spawn|posix_spawnp|subprocess|yaml|load_all|unsafe_load|pickle|_pickle|cPickle|dill|shelve|Command|Cmd|syscall|StdinPipe|Printf|Fprintf|concat|format|RawSQL|extra|QueryOne|ExecOne|Where|WhereOr|SELECT|DELETE|UPDATE|INSERT|CREATE|ALTER|DROP)\b/i.test(source)) {
    return [];
  }
  const tree = await parse(rawLang, source);
  const flowLang = 'js';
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
    const info = summarize(tree.rootNode, inertLiteral);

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

        if (flowLang === 'js' && node.type === 'new_expression' && /^(?:Function|vm\.Script|Script)$/.test(node.childForFieldName('constructor')?.text || '')) {
          const lastArg = node.childForFieldName('arguments')?.namedChildren.at(-1);
          if (lastArg && graph.resolve(file, scopedInfo, ctx.eval(lastArg), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal') {
            push(node.startPosition.row + 1);
          }
          return;
        }

        const isCall = node.type === 'call_expression';
        if (!isCall) return;
        const fn = node.childForFieldName('function');
        const fnText = fn?.text || '';
        const args = node.childForFieldName('arguments')?.namedChildren.filter(n => n.type !== 'comment') || [];

        // Check SQL execution calls receiving dynamically built SQL variables or direct SQL fragments
        const methodName = (fn?.childForFieldName('property')?.text || fn?.childForFieldName('field')?.text);
        const isOrmClause = ['Where', 'WhereOr', 'Having', 'Order', 'extra'].includes(methodName);
        const isPreparedExec = flowLang === 'js' &&
          ['all', 'get', 'run'].includes(methodName) &&
          fn?.type === 'member_expression' &&
          fn.childForFieldName('object')?.type === 'call_expression' &&
          /(?:^|\.)prepare$/.test(fn.childForFieldName('object')?.childForFieldName('function')?.text || '');
        if (!isPreparedExec && (['execute', 'executemany', 'executescript', 'mogrify', 'exec', 'fetch', 'fetchrow', 'fetchval', 'fetchmany', 'query', 'raw', 'Raw', 'extra', 'whereRaw', 'havingRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'andWhereRaw', 'orWhereRaw', 'selectRaw', 'fromRaw', 'Query', 'QueryEx', 'QueryOne', 'Exec', 'ExecEx', 'ExecOne', 'QueryRow', 'QueryRowEx', 'QueryContext', 'ExecContext', 'QueryRowContext', 'Prepare', 'PrepareContext', 'Queryx', 'QueryRowx', 'MustExec', 'Where', 'WhereOr', 'Having', 'Order', 'Select', 'Get', 'all', 'get', 'run', 'prepare'].includes(methodName)) && args.length) {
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
              (!isOrmClause && (methodName === 'raw' || methodName === 'Raw') && hasNonSafePart(v, graph, file, scopedInfo)) ||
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
            if (args[0] && graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (/(?:^|\.)(?:page|frame)\.(?:evaluate|evaluateOnNewDocument|setContent|addScriptTag)$/.test(fnText) && args[0]) {
            if (!['arrow_function', 'function_expression'].includes(args[0].type) &&
                graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal') {
              push(node.startPosition.row + 1);
            }
          } else if (fnText === 'exec' || fnText === 'execSync' || (fromCp && /^(?:exec|execSync)$/.test(resolvedCpMethod || ''))) {
            if (args[0] && graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal') {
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
              graph.resolve(file, scopedInfo, ctx.eval(args[0]), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind === 'literal'
            ));
            const shellCmd = args[0] && isShellArg(args[0], ctx.eval, graph, file, scopedInfo);
            const argListNode = args[1] && args[1] !== opts ? args[1] : null;
            const hasUnsafeArgList = argListNode && (() => {
              if (argListNode.type === 'array') {
                const elts = argListNode.namedChildren;
                const unsafeElt = elts.some(el => graph.resolve(file, scopedInfo, ctx.eval(el), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal');
                if (shellCmd && unsafeElt) return true;
                if (isInterpUnsafeArgs(args[0], elts, ctx.eval, graph, file, scopedInfo, true)) return true;
                return Boolean(opts) && unsafeElt;
              }
              const arrVal = graph.resolve(file, scopedInfo, ctx.eval(argListNode), 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING });
              if (arrVal.kind === 'array') return arrVal.items.some(it => graph.resolve(file, scopedInfo, it, 0, { remaining: MAX_GRAPH_RESOLVE_REMAINING }).kind !== 'literal');
              return arrVal.kind !== 'literal';
            })();
            if ((opts && (!cmdLit || hasUnsafeArgList || args.length <= 2)) || (!cmdLit) ||
                ((shellCmd || (argListNode?.type === 'array' && isInterpUnsafeArgs(args[0], argListNode.namedChildren, ctx.eval, graph, file, scopedInfo, true))) && hasUnsafeArgList)) {
              push(node.startPosition.row + 1);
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
const ENV_OR_YAML_RE = /(?:^|\/)\.env(?:\.[\w.-]+)?$|\.(?:ya?ml)$/i;
const SECRET_MSG = ['high', 'Possible hard-coded credential', 'Remove the literal, rotate the credential and use secret storage.'];

function scanSecretLines(lines, { allowUnquoted = false, skipKeyValues = false, skipLine = () => false } = {}) {
  const findings = [];
  for (let i = 0; i < lines.length; i++) {
    if (!skipLine(i) && hasSecretLine(lines[i], { allowUnquoted, skipKeyValues })) {
      findings.push([i + 1, ...SECRET_MSG]);
    }
  }
  return findings;
}

// Fold literals only. Never evaluate repository code or decode arbitrary blobs.
function hiddenCredential(node) {
  let text;
  if (node.type === 'call_expression') {
    const fn = node.childForFieldName('function')?.text;
    if (fn !== 'Buffer.from' && fn !== 'atob') return false;
    const args = node.childForFieldName('arguments')?.namedChildren || [];
    if (fn === 'Buffer.from' && constantText(args[1])?.toLowerCase() !== 'base64') return false;
    const encoded = constantText(args[0]);
    if (!encoded || encoded.length > 4096 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return false;
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64').replace(/=+$/, '') !== encoded.replace(/=+$/, '')) return false;
    text = bytes.toString('utf8');
  } else if (node.type === 'binary_expression' || node.type === 'template_string') {
    text = constantText(node);
  }
  return Boolean(text && hasSecretLine(text, { skipKeyValues: true }));
}

/**
 * Scan a file for hard-coded credentials (secrets, tokens, keys, DB URLs).
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @returns {Promise<FindingRow[]>} Secret findings
 */
async function secretFindings(file, source) {
  const lines = source.split('\n');
  const rawLang = getLanguage(file);
  if (typeof rawLang !== 'string') {
    return scanSecretLines(lines, { allowUnquoted: ENV_OR_YAML_RE.test(file) });
  }
  const tree = await safeParse(rawLang, source);
  if (!tree) return scanSecretLines(lines, { allowUnquoted: ENV_OR_YAML_RE.test(file) });
  const ignoredSpans = [];
  try {
    for (const node of tree.rootNode.descendantsOfType(['comment'])) {
      ignoredSpans.push([node.startIndex, node.endIndex]);
    }
    const lineStarts = [];
    for (let i = 0, pos = 0; i < lines.length; i++) {
      lineStarts.push(pos);
      pos += lines[i].length + 1;
    }
    const isScript = ['javascript', 'typescript', 'tsx'].includes(rawLang);
    const inComment = idx => {
      const start = lineStarts[idx];
      const lineLen = lines[idx].trimStart();
      if (!lineLen) return false;
      const offset = start + (lines[idx].length - lineLen.length);
      return ignoredSpans.some(([s, e]) => offset >= s && offset < e);
    };
    const findings = scanSecretLines(lines, { allowUnquoted: false, skipKeyValues: isScript, skipLine: inComment });

    if (isScript) {
      const flowLang = 'js';
      const info = summarize(tree.rootNode, inertLiteral);
      const isTsTypeDecl = n => {
        for (let p = n; p; p = p.parent) {
          if (['interface_declaration', 'type_alias_declaration', 'property_signature'].includes(p.type)) return true;
        }
        return false;
      };
      for (const node of tree.rootNode.descendantsOfType(['binary_expression','template_string','call_expression'])) {
        if (hiddenCredential(node) && !isTsTypeDecl(node)) findings.push([node.startPosition.row + 1, ...SECRET_MSG]);
      }
      const pushIfSecret = (node, valNode, ctx) => {
        if (!valNode) return;
        let unwrapped = unwrapTs(valNode);
        if (unwrapped?.type === 'call_expression' && /^Buffer\.from$/.test(unwrapped.childForFieldName('function')?.text || '')) {
          unwrapped = unwrapped.childForFieldName('arguments')?.namedChild(0);
        }
        const v = unwrapped ? ctx.eval(unwrapped) : null;
        if (v?.kind === 'literal' && v.nonEmpty) {
          const text = constantText(unwrapped) ?? v.text;
          if (text != null && !isRealSecretValue(text)) return;
          findings.push([node.startPosition.row + 1, ...SECRET_MSG]);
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
            if (isSecretKeyName(k)) pushIfSecret(node, vNode, ctx);
          } else if (['variable_declarator', 'assignment_expression', 'assignment', 'short_var_declaration', 'assignment_pattern', 'required_parameter', 'optional_parameter', 'field_definition', 'public_field_definition'].includes(node.type)) {
            const lhs = node.childForFieldName('name') || node.childForFieldName('property') || node.childForFieldName('pattern') || node.childForFieldName('left');
            const rhs = node.childForFieldName('value') || node.childForFieldName('right');
            const lhsName = ['identifier', 'property_identifier'].includes(lhs?.type) ? lhs.text : memberName(lhs);
            if (isSecretKeyName(lhsName)) pushIfSecret(node, rhs, ctx);
          } else if ((flowLang === 'js' && node.type === 'call_expression')) {
            const fnText = node.childForFieldName('function')?.text || '';
            const args = node.childForFieldName('arguments')?.namedChildren || [];
            if (/\bjwt\.(?:sign|verify|encode)$/.test(fnText) && args[1]) {
              pushIfSecret(node, args[1], ctx);
            } else if (/^crypto\.createHmac$/.test(fnText) && args[1]) {
              pushIfSecret(node, args[1], ctx);
            } else if (flowLang === 'js' && /\b(?:jwt|expressJwt|expressjwt)$/.test(fnText) && args[0]) {
              const argVal = ctx.eval(args[0]);
              const sec = argVal?.kind === 'object' ? argVal.fields?.get('secret') : null;
              if (sec?.kind === 'literal' && sec?.nonEmpty && (sec.text == null || isRealSecretValue(sec.text))) {
                findings.push([node.startPosition.row + 1, ...SECRET_MSG]);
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

/**
 * Detect insecure network transport (cleartext HTTP, disabled TLS verification).
 *
 * @param {string} file - File path
 * @param {string} source - Source code text
 * @returns {Promise<FindingRow[]>} Network findings
 */
async function networkFindings(file, source) {
  if (!/(?:https?:|ws:\/\/|ftp:\/\/|HTTPConnection|ftplib\.FTP|telnetlib|ListenAndServe|verify\s*=|rejectUnauthorized|InsecureSkipVerify|cert_reqs|NODE_TLS_REJECT_UNAUTHORIZED)/i.test(source)) return [];
  const lang = getLanguage(file);
  const ignoredSpans = [];
  const findings = [];
  if (typeof lang === 'string') {
    const tree = await safeParse(lang, source);
    if (tree) try {
      for (const node of tree.rootNode.descendantsOfType(['comment', 'regex'])) {
        ignoredSpans.push([node.startIndex, node.endIndex]);
      }

      if (['javascript', 'typescript', 'tsx'].includes(lang)) {
        const flowLang = 'js';
        const info = summarize(tree.rootNode, inertLiteral);
        const hasUrlHttp = (val, d = 0) => Boolean(val && d < 6 &&
          (val.urlHttp || (val.kind === 'parts' && val.values?.some(v => hasUrlHttp(v, d + 1)))));
        runScopedFlow({
          lang: flowLang,
          root: tree.rootNode,
          info,
          inert: inertLiteral,
          onNode(node, ctx) {
            const isCall = node.type === 'call_expression';
            if (!isCall) return;
            const fn = node.childForFieldName('function');
            const fnText = fn?.text || '';
            const args = node.childForFieldName('arguments')?.namedChildren || [];

            const isNetCall = /^(?:fetch|urlopen|Request|request\.urlopen|urllib\.request\.urlopen|http\.(?:Get|Post|Head|NewRequest)|requests\.(?:get|post|put|delete|patch|head|request|Request)|session\.(?:get|post|put|delete|patch|head|request)|axios(?:\.(?:get|post|put|delete|request))?)$/i.test(fnText);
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
 * Keys are check names: secrets, injection, xss, error_handling, paths, network,
 * dead_code, dependencies, css, complexity, duplication, hygiene.
 * @type {Record<string, CheckPlugin>}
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

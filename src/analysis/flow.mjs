import path from 'node:path';

const extensions = ['js', 'mjs', 'jsx', 'ts', 'tsx', 'cjs'];
export const scriptFile = file => /\.(?:[cm]?js|jsx|tsx?|py|go)$/i.test(file);

export const UNKNOWN = { kind: 'unknown' };
export const SAFE = { kind: 'literal' };
export const field = (node, name) => node?.childForFieldName(name);

export const SANITIZED = domain => ({ kind: 'sanitized', domain });

const HTML_LIBS = new Set([
  'dompurify',
  'isomorphic-dompurify',
  'sanitize-html',
  'xss',
  'insane',
  'escape-html',
  'he',
  'lodash',
  'lodash-es',
  '@braintree/sanitize-url'
]);

const PY_HTML_LIBS = new Set(['html', 'cgi', 'markupsafe', 'bleach', 'django.utils.html']);
const GO_HTML_LIBS = new Set(['html', 'html/template']);

const JS_PRIMITIVE_CALLS = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean', 'isNaN', 'isFinite']);
const JS_SAFE_METHODS = new Set([
  'startsWith', 'endsWith', 'includes', 'test', 'indexOf', 'lastIndexOf', 'localeCompare'
]);
const SAFE_PROP_PASSTHROUGH = new Set(['trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase']);

export function valueDomain(value) {
  return value?.kind === 'sanitized' ? value.domain || 'html' : undefined;
}

export function joinValues(a, b) {
  if (a === b) return a || UNKNOWN;
  if (!a) return b || UNKNOWN;
  if (!b) return a || UNKNOWN;
  if (a.kind === 'input') return a;
  if (b.kind === 'input') return b;
  if (a.kind === 'literal' && b.kind === 'literal') {
    if (a.shell || b.shell) return { kind: 'literal', shell: true, sql: Boolean(a.sql || b.sql) };
    if (a.sql || b.sql) return { kind: 'literal', sql: true };
    return SAFE;
  }
  if (a.kind === 'sanitized' && (b.kind === 'literal' || (b.kind === 'sanitized' && valueDomain(a) === valueDomain(b)))) {
    return a;
  }
  if (b.kind === 'sanitized' && a.kind === 'literal') return b;
  if (a.kind === 'param' && b.kind === 'param' && a.index === b.index) return a;
  if (a.kind === b.kind && ['namespace', 'import'].includes(a.kind) && a.from === b.from && a.name === b.name) {
    return a;
  }
  return { kind: 'parts', values: [a, b], isBranch: true };
}

export function unsafeHtmlOptions(node) {
  if (!node) return false;
  const text = node.text;
  if (/ALLOW_UNKNOWN_PROTOCOLS\s*:\s*true/i.test(text)) return true;
  if (/ADD_TAGS\s*:\s*\[[^\]]*['"](?:script|iframe|object|embed|svg|math|style|base|meta)['"]/i.test(text)) return true;
  if (/allowedTags\s*:\s*\[[^\]]*['"](?:script|iframe|object|embed)['"]/i.test(text)) return true;
  return false;
}

export function substituteParams(value, argValues, depth = 0) {
  if (!value || depth > 10) return UNKNOWN;
  if (value.kind === 'param') return argValues[value.index] || UNKNOWN;
  if (value.kind === 'parts') {
    return {
      kind: 'parts',
      isBranch: value.isBranch,
      values: value.values.map(v => substituteParams(v, argValues, depth + 1))
    };
  }
  if (value.kind === 'array') {
    return { kind: 'array', items: value.items.map(v => substituteParams(v, argValues, depth + 1)) };
  }
  if (value.kind === 'object') {
    return {
      kind: 'object',
      fields: new Map([...value.fields].map(([k, v]) => [k, substituteParams(v, argValues, depth + 1)]))
    };
  }
  if (value.kind === 'call') {
    return {
      ...value,
      args: (value.args || []).map(a => substituteParams(a, argValues, depth + 1)),
      arg: value.arg ? substituteParams(value.arg, argValues, depth + 1) : undefined
    };
  }
  return value;
}

function isStaticAstExpr(node, depth = 0) {
  if (!node || depth > 10) return false;
  if (['string', 'number', 'true', 'false', 'null', 'undefined'].includes(node.type)) return true;
  if (['parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression'].includes(node.type)) {
    return isStaticAstExpr(node.namedChild(0), depth + 1);
  }
  if (node.type === 'binary_expression' && field(node, 'operator')?.text === '+') {
    return isStaticAstExpr(field(node, 'left'), depth + 1) && isStaticAstExpr(field(node, 'right'), depth + 1);
  }
  if (node.type === 'template_string') {
    return node.namedChildren.every(c =>
      c.type === 'string_fragment' || (c.type === 'template_substitution' && isStaticAstExpr(c.namedChild(0), depth + 1))
    );
  }
  return false;
}

const ACTIVE_MARKUP_RE = /<\s*(?:script|iframe|object|embed|svg|math|link|base|meta|style)\b|\bon[\w-]+\s*=|(?:javascript|vbscript|data)\s*:|&#/i;

function unquote(node) {
  if (!node) return '';
  const text = node.text;
  if (text.startsWith('r"') || text.startsWith("r'") || text.startsWith('u"') || text.startsWith("u'") ||
      text.startsWith('b"') || text.startsWith("b'") || text.startsWith('f"') || text.startsWith("f'")) {
    return text.slice(2, -1);
  }
  if ((text.startsWith('"""') && text.endsWith('"""')) || (text.startsWith("'''") && text.endsWith("'''"))) {
    return text.slice(3, -3);
  }
  return text.slice(1, -1);
}

const JS_SOURCE_RE = /^(?:(?:globalThis\.|window\.|self\.)?location(?:\.(?:search|hash|href|pathname))?|(?:req|request|ctx\.request)\.(?:query|body|params|headers|cookies|originalUrl|url|path|files?|hostname)\b|ctx\.(?:query|params|headers)\b|[\w$]+\.value$|(?:process\.argv|Deno\.args)\b)/;
const PY_SOURCE_RE = /^(?:(?:flask\.|cherrypy\.|web\.)?(?:request|req)\.(?:args|form|values|GET|POST|query_params|query|json|data|body|cookies|headers|files|get_json|META|get_full_path)\b|sys\.argv\b)/;
const GO_SOURCE_RE = /^(?:(?:r|req|request)\.(?:URL\.Query\(\)|FormValue|PostFormValue|Header\.Get|PathValue|Cookie|URL\.Path)|c\.(?:Query|DefaultQuery|Param|PostForm|GetHeader)|os\.Args\b)/;
const SHELL_LITERAL_RE = /^['"]?(?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|csh|ksh|cmd|cmd\.exe|powershell|pwsh)['"]?$/i;
const SQL_TAG_RE = /\b(?:SELECT\s+(?:[\s\S]*?\s+)?FROM|DELETE\s+(?:[\w.`"']+\s+)?FROM|UPDATE\s+["'`[\w.$%{}]+(?:\s+(?:AS\s+)?\w+)?\s+SET|INSERT\s+(?:IGNORE\s+|OR\s+\w+\s+)?INTO|REPLACE\s+INTO|CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMPORARY\s+)?(?:TABLE|VIEW|DATABASE)|ALTER\s+TABLE|DROP\s+(?:TABLE|VIEW|DATABASE))\b/i;
const CLEARTEXT_EXT_URL_RE = /\b(?:http|ws|ftp):\/\/([^\s"'`>)}]*)/i;
const LOCAL_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/i;

function tagLiteralText(txt) {
  if (!txt) return SAFE;
  const shell = SHELL_LITERAL_RE.test(txt);
  const sql = SQL_TAG_RE.test(txt);
  const urlMatch = CLEARTEXT_EXT_URL_RE.exec(txt);
  const urlHttp = Boolean(urlMatch && !LOCAL_HOST_RE.test(urlMatch[1]) &&
    (urlMatch[1] || /^(?:ws|ftp):\/\//i.test(urlMatch[0])));
  return {
    kind: 'literal',
    nonEmpty: true,
    ...(shell && { shell: true }),
    ...(sql && { sql: true }),
    ...(urlHttp && { urlHttp: true })
  };
}

function tagLiteral(node) {
  return tagLiteralText(unquote(node));
}

/**
 * Create a bounded expression evaluator bound to a language syntax and lexical scope env.
 */
export function makeEvaluator(lang, inert, htmlPolicy = {}) {
  const line = node => node.startPosition.row + 1;

  function evalMemberOrImport(baseVal, propName) {
    if (!baseVal) return UNKNOWN;
    if (baseVal.kind === 'namespace') return { kind: 'import', from: baseVal.from, name: propName };
    if (baseVal.kind === 'object' && baseVal.fields?.has(propName)) return baseVal.fields.get(propName);
    if (baseVal.kind === 'input') return baseVal;
    if (baseVal.kind === 'unknown' && baseVal.fromParam) return baseVal;
    return UNKNOWN;
  }

  function evalSanitizerCall(fnNode, args, env, evalFn) {
    const isPy = lang === 'python';
    const isGo = lang === 'go';

    if (lang === 'js') {
      const fnName = fnNode.text;
      const rootName = fnName.split('.')[0];
      // Built-in / stdlib path.basename
      if (fnName === 'basename' || /^path\.(?:posix\.|win32\.)?basename$/.test(fnName)) {
        const ref = env.get(rootName);
        if ((fnNode.type === 'member_expression' && !ref) ||
            (ref && ['import', 'namespace'].includes(ref.kind) && /^node:path|^path(?:\/|$)/.test(ref.from))) {
          return SANITIZED('paths');
        }
      }
      if (fnNode.type === 'member_expression') {
        const obj = field(fnNode, 'object');
        const prop = field(fnNode, 'property')?.text;
        const baseName = obj?.text;
        const baseVal = baseName ? env.get(baseName) : undefined;
        // e.g. DOMPurify.sanitize(x, opts), purify.sanitize(x), he.escape(x), _.escape(x)
        if (prop === 'sanitize' && args.length >= 1 && args.length <= 2 && args[0].type !== 'spread_element') {
          if (args.length === 2 && unsafeHtmlOptions(args[1])) return UNKNOWN;
          if (baseVal?.kind === 'import' && ['dompurify', 'isomorphic-dompurify'].includes(baseVal.from)) {
            return SANITIZED('html');
          }
          // Chained createDOMPurify(window).sanitize(x)
          if (obj?.type === 'call_expression') {
            const innerRef = env.get(field(obj, 'function')?.text);
            if (innerRef?.kind === 'import' && ['dompurify', 'isomorphic-dompurify'].includes(innerRef.from)) {
              return SANITIZED('html');
            }
          }
          if (baseVal?.kind === 'sanitizeRef' || baseVal?.kind === 'namespace') {
            if (['dompurify', 'isomorphic-dompurify'].includes(baseVal.from)) return SANITIZED('html');
          }
        }
        if ((prop === 'escape' || prop === 'encode') && args.length >= 1 && args.length <= 2 && args[0].type !== 'spread_element') {
          if (baseVal?.kind === 'namespace' || baseVal?.kind === 'import') {
            if (['he', 'escape-html', 'lodash', 'lodash-es'].includes(baseVal.from)) return SANITIZED('html');
          }
        }
      }
      if (fnNode.type === 'identifier' && args.length >= 1 && args.length <= 2 && args[0].type !== 'spread_element') {
        const ref = env.get(fnName);
        if (ref?.kind === 'import' && HTML_LIBS.has(ref.from)) {
          if (ref.from === 'sanitize-html' && args.length === 2 && unsafeHtmlOptions(args[1])) return UNKNOWN;
          return SANITIZED('html');
        }
      }
      // htmlPolicy.functions when NOT shadowed in env
      if (htmlPolicy.functions?.includes(fnName) && !env.has(rootName)) {
        return SANITIZED('html');
      }
    }

    if (isPy) {
      if (fnNode.type === 'attribute') {
        const objText = field(fnNode, 'object')?.text;
        const attr = field(fnNode, 'attribute')?.text;
        const rootRef = env.get(objText?.split('.')[0]);
        if ((objText === 'os.path' || objText === 'posixpath' || objText === 'ntpath') && attr === 'basename' &&
            (!rootRef || rootRef.kind === 'namespace')) {
          return SANITIZED('paths');
        }
        if (rootRef?.kind === 'namespace' && PY_HTML_LIBS.has(rootRef.from) &&
            ['escape', 'clean'].includes(attr)) {
          return SANITIZED('html');
        }
        if (attr === 'utils' ? false : objText === 'werkzeug.utils' && attr === 'secure_filename') {
          return SANITIZED('paths');
        }
      } else if (fnNode.type === 'identifier') {
        const ref = env.get(fnNode.text);
        if (ref?.kind === 'import') {
          if (PY_HTML_LIBS.has(ref.from) && ['escape', 'clean'].includes(ref.name)) return SANITIZED('html');
          if (['os.path', 'posixpath', 'werkzeug.utils'].includes(ref.from) &&
              ['basename', 'secure_filename'].includes(ref.name)) {
            return SANITIZED('paths');
          }
        }
      }
      // Path(x).name evaluated in member access below
    }

    if (isGo) {
      if (fnNode.type === 'selector_expression') {
        const pkgName = field(fnNode, 'operand')?.text;
        const sel = field(fnNode, 'field')?.text;
        const ref = env.get(pkgName);
        if ((sel === 'Base' && (ref?.from === 'path/filepath' || ref?.from === 'path' || (!ref && (pkgName === 'filepath' || pkgName === 'path'))))) {
          return SANITIZED('paths');
        }
        if ((sel === 'EscapeString' && ref?.from === 'html') ||
            (sel === 'HTMLEscapeString' && ref?.from === 'html/template') ||
            (!ref && ((pkgName === 'html' && sel === 'EscapeString') || (pkgName === 'template' && sel === 'HTMLEscapeString')))) {
          return SANITIZED('html');
        }
        if (pkgName === 'strconv' && ['Atoi', 'Itoa', 'ParseInt', 'ParseUint', 'ParseFloat', 'ParseBool', 'FormatInt'].includes(sel) &&
            (!ref || ref.from === 'strconv')) {
          return SAFE;
        }
      }
    }
    return null;
  }

  function expression(node, env = new Map(), depth = 0) {
    if (depth > 14 || !node || node.hasError()) return UNKNOWN;
    if (inert(node)) return ['string', 'interpreted_string_literal', 'raw_string_literal'].includes(node.type) ? tagLiteral(node) : SAFE;

    if (lang === 'js') {
      if (['number', 'true', 'false', 'null', 'undefined'].includes(node.type)) return SAFE;
      if (node.type === 'identifier') {
        if (node.text === 'undefined' || node.text === '__dirname' || node.text === '__filename') return SAFE;
        return env.has(node.text) ? env.get(node.text) : { kind: 'ref', name: node.text };
      }
      if (node.type === 'type_assertion') {
        return expression(node.namedChild(1) || node.lastNamedChild, env, depth + 1);
      }
      if (['parenthesized_expression', 'as_expression', 'non_null_expression', 'satisfies_expression'].includes(node.type)) {
        return expression(node.namedChild(0), env, depth + 1);
      }
      if (node.type === 'unary_expression') {
        const op = node.firstChild?.text;
        if (['!', 'typeof', 'void', '~', '-', '+'].includes(op)) return SAFE;
      }
      if (node.type === 'array') {
        const items = [];
        for (const child of node.namedChildren) {
          if (child.type === 'spread_element') {
            const spread = expression(child.namedChild(0), env, depth + 1);
            if (spread.kind === 'array') items.push(...spread.items);
            else items.push(UNKNOWN);
          } else {
            items.push(expression(child, env, depth + 1));
          }
        }
        return { kind: 'array', items };
      }
      if (node.type === 'object') {
        const fields = new Map();
        for (const pair of node.namedChildren) {
          if (pair.type === 'pair') {
            const key = pair.childForFieldName('key')?.text.replace(/^['"]|['"]$/g, '');
            if (key) fields.set(key, expression(pair.childForFieldName('value'), env, depth + 1));
          } else if (pair.type === 'shorthand_property_identifier') {
            fields.set(pair.text, env.has(pair.text) ? env.get(pair.text) : { kind: 'ref', name: pair.text });
          } else if (pair.type === 'spread_element') {
            return UNKNOWN;
          }
        }
        return { kind: 'object', fields };
      }
      if (node.type === 'ternary_expression') {
        const test = field(node, 'condition');
        const yes = field(node, 'consequence');
        const no = field(node, 'alternative');
        if (yes?.type === 'identifier' && test?.type === 'binary_expression' &&
            field(test, 'operator')?.text === '===' && field(test, 'left')?.text === 'typeof ' + yes.text &&
            /^['"](?:number|boolean)['"]$/.test(field(test, 'right')?.text) &&
            expression(no, env, depth + 1).kind === 'literal') {
          return SAFE;
        }
        return { kind: 'parts', isBranch: true, values: [expression(yes, env, depth + 1), expression(no, env, depth + 1)] };
      }
      if (node.type === 'binary_expression') {
        const op = field(node, 'operator')?.text;
        if (['===', '!==', '==', '!=', '<', '<=', '>', '>=', 'instanceof', 'in', '-', '*', '/', '%', '**', '<<', '>>', '>>>', '&', '^', '|'].includes(op)) {
          return SAFE;
        }
        // If pure static concatenation wasn't cleared by inert(node), preserve it as unsafe.
        if (op === '+' && isStaticAstExpr(node)) return UNKNOWN;
        return {
          kind: 'parts',
          isBranch: ['||', '??'].includes(op),
          values: [expression(field(node, 'left'), env, depth + 1), expression(field(node, 'right'), env, depth + 1)]
        };
      }
      if (node.type === 'template_string') {
        if (isStaticAstExpr(node)) return UNKNOWN;
        const skeleton = node.namedChildren.map(c => (c.type === 'string_fragment' ? c.text : '_')).join('');
        if (ACTIVE_MARKUP_RE.test(skeleton)) return UNKNOWN;
        const subs = node.namedChildren.filter(c => c.type === 'template_substitution');
        if (!subs.length) return SAFE;
        return { kind: 'parts', values: subs.slice(0, 24).map(c => expression(c.namedChild(0), env, depth + 1)) };
      }
      if (['member_expression', 'subscript_expression'].includes(node.type)) {
        if (JS_SOURCE_RE.test(node.text.replaceAll('?.', '.'))) return { kind: 'input', line: line(node) };
        if (node.type === 'member_expression') {
          const objNode = field(node, 'object');
          const propName = field(node, 'property')?.text;
          const baseVal = expression(objNode, env, depth + 1);
          const resolvedProp = evalMemberOrImport(baseVal, propName);
          if (resolvedProp.kind !== 'unknown') return resolvedProp;
        }
        if (node.type === 'subscript_expression') {
          const objNode = field(node, 'object');
          const idxNode = field(node, 'index');
          const baseVal = expression(objNode, env, depth + 1);
          if (baseVal.kind === 'input') return baseVal;
          if (idxNode?.type === 'string') {
            const resolvedProp = evalMemberOrImport(baseVal, unquote(idxNode));
            if (resolvedProp.kind !== 'unknown') return resolvedProp;
          }
        }
        return UNKNOWN;
      }
      if (node.type === 'call_expression') {
        const fn = field(node, 'function');
        const paramsNode = field(node, 'arguments');
        if (paramsNode?.type === 'template_string') {
          const tagName = fn?.text;
          const rootName = tagName?.split('.')[0];
          if (htmlPolicy.tags?.includes(tagName) && !env.has(rootName)) return SANITIZED('html');
          if (!env.has(rootName)) {
            return { kind: 'policySanitize', name: tagName, root: rootName, kindType: 'tag' };
          }
        }
        const args = paramsNode?.namedChildren.filter(n => n.type !== 'comment') || [];
        const san = fn ? evalSanitizerCall(fn, args, env, expression) : null;
        if (san) return san;

        if (fn?.type === 'identifier') {
          if (fn.text === 'require' && args[0]?.type === 'string') {
            return { kind: 'namespace', from: unquote(args[0]) };
          }
          if (JS_PRIMITIVE_CALLS.has(fn.text)) return SAFE;
          const unsafeOpts = args.length >= 2 && unsafeHtmlOptions(args[1]);
          const argVals = args.map(a => a.type === 'spread_element' ? UNKNOWN : expression(a, env, depth + 1));
          const calleeVal = env.get(fn.text);
          if (calleeVal?.kind === 'import' && /^(?:node:)?path(?:\/(?:posix|win32))?$/.test(calleeVal.from) &&
              ['join', 'resolve', 'normalize'].includes(calleeVal.name)) {
            return { kind: 'parts', values: argVals };
          }
          if (calleeVal?.kind === 'fn') {
            return substituteParams(calleeVal.returns, argVals);
          }
          if (calleeVal?.kind === 'identity') return argVals[0] || SAFE;
          if (calleeVal?.kind === 'helper') return substituteParams(calleeVal.value, argVals);
          return {
            kind: 'call',
            name: fn.text,
            shadowed: env.has(fn.text) && !['import', 'namespace', 'fn', 'helper', 'identity'].includes(env.get(fn.text)?.kind),
            unsafeOpts,
            args: argVals,
            arg: argVals[0],
            singleArgument: args.length >= 1 && args.length <= 2 && args[0].type !== 'spread_element' && !unsafeOpts && paramsNode?.type === 'arguments'
          };
        }
        if (fn?.type === 'member_expression') {
          const objNode = field(fn, 'object');
          const method = field(fn, 'property')?.text;
          const objName = objNode?.text;
          if (objName === 'Math' || objName === 'Number' || fn.text === 'process.cwd' || fn.text === 'os.tmpdir' || fn.text === 'os.homedir') return SAFE;
          if (JS_SAFE_METHODS.has(method)) return SAFE;
          // Request method reads: req.get('header'), url.searchParams.get('k'), c.req.query('k')
          if (/^(?:req|request)\.(?:get|header|param)$/.test(fn.text) ||
              /^(?:searchParams|URLSearchParams|params)\.get(?:All)?$/.test(fn.text) ||
              /\.URLSearchParams\([^)]*\)\.get/.test(fn.text)) {
            return { kind: 'input', line: line(node) };
          }
          if (SAFE_PROP_PASSTHROUGH.has(method)) {
            return expression(objNode, env, depth + 1);
          }
          if (fn.text === 'util.format' && args.length >= 1) {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          if (fn.text === 'Object.assign' && args.length >= 1) {
            const fields = new Map();
            let valid = true;
            for (const a of args) {
              if (a.type === 'spread_element') { valid = false; break; }
              const v = expression(a, env, depth + 1);
              if (v?.kind === 'object' && v.fields) {
                for (const [k, val] of v.fields) fields.set(k, val);
              } else if (v?.kind !== 'unknown' && v?.kind !== 'ref') {
                valid = false;
              }
            }
            if (valid && fields.size) return { kind: 'object', fields };
          }
          if ((method === 'join' || method === 'resolve' || method === 'normalize') &&
              (/^(?:path(?:\.(?:posix|win32))?)$/.test(objName) || /^node:path|^path(?:\/|$)/.test(env.get(objName)?.from || ''))) {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          if ((method === 'join' || method === 'concat') && args.every(a => a.type !== 'spread_element')) {
            const base = expression(objNode, env, depth + 1);
            if (base.kind === 'array' && method === 'join') {
              return { kind: 'parts', values: [...base.items, ...args.map(a => expression(a, env, depth + 1))] };
            }
            if (base.kind !== 'unknown') {
              return { kind: 'parts', values: [base, ...args.map(a => expression(a, env, depth + 1))] };
            }
          }
          // Imported namespace or local wrapper helper call: mod.helper(arg)
          const argVals = args.map(a => a.type === 'spread_element' ? UNKNOWN : expression(a, env, depth + 1));
          const base = expression(objNode, env, depth + 1);
          if (base?.kind === 'namespace') {
            return { kind: 'invoke', from: base.from, name: method, args: argVals, arg: argVals[0] };
          }
          if (base?.kind === 'object' && base.fields?.get(method)?.kind === 'fn') {
            return substituteParams(base.fields.get(method).returns, argVals);
          }
          const ref = env.get(fn.text);
          if (htmlPolicy.functions?.includes(fn.text) && !env.has(objName)) {
            return SANITIZED('html');
          }
          if (!env.has(objName)) {
            return {
              kind: 'policyCall',
              name: fn.text,
              argVals
            };
          }
          void ref;
        }
      }
      return UNKNOWN;
    }

    if (lang === 'python') {
      if (['integer', 'float', 'true', 'false', 'none'].includes(node.type)) return SAFE;
      if (node.type === 'identifier') {
        if (node.text === '__file__') return SAFE;
        return env.has(node.text) ? env.get(node.text) : { kind: 'ref', name: node.text };
      }
      if (node.type === 'parenthesized_expression') return expression(node.namedChild(0), env, depth + 1);
      if (node.type === 'unary_operator' || node.type === 'not_operator' || node.type === 'comparison_operator') return SAFE;
      if (node.type === 'string' || node.type === 'concatenated_string') {
        const interps = node.descendantsOfType('interpolation');
        if (!interps.length) {
          const text = node.type === 'concatenated_string'
            ? node.namedChildren.map(unquote).join('')
            : unquote(node);
          return tagLiteralText(text);
        }
        return { kind: 'parts', values: interps.slice(0, 24).map(i => expression(field(i, 'expression') || i.namedChild(0), env, depth + 1)) };
      }
      if (node.type === 'list' || node.type === 'tuple') {
        return { kind: 'array', items: node.namedChildren.map(c => expression(c, env, depth + 1)) };
      }
      if (node.type === 'dictionary') {
        const fields = new Map();
        let allSafe = true;
        for (const pair of node.namedChildren) {
          if (pair.type === 'pair') {
            const keyNode = field(pair, 'key');
            const val = expression(field(pair, 'value'), env, depth + 1);
            if (val.kind !== 'literal') allSafe = false;
            if (keyNode?.type === 'string') fields.set(unquote(keyNode), val);
          } else {
            allSafe = false;
          }
        }
        return { kind: 'object', fields, allSafe };
      }
      if (node.type === 'conditional_expression') {
        const parts = node.namedChildren;
        if (parts.length >= 3) {
          return { kind: 'parts', isBranch: true, values: [expression(parts[0], env, depth + 1), expression(parts[2], env, depth + 1)] };
        }
      }
      if (['attribute', 'subscript', 'call'].includes(node.type) && PY_SOURCE_RE.test(node.text)) {
        return { kind: 'input', line: line(node) };
      }
      if (node.type === 'subscript') {
        const baseVal = expression(field(node, 'value'), env, depth + 1);
        const idxNode = field(node, 'subscript');
        if (baseVal.kind === 'input') return baseVal;
        if (baseVal.kind === 'object') {
          if (idxNode?.type === 'string' && baseVal.fields?.has(unquote(idxNode))) {
            return baseVal.fields.get(unquote(idxNode));
          }
          if (baseVal.allSafe) return SAFE;
        }
        return UNKNOWN;
      }
      if (node.type === 'attribute') {
        const obj = field(node, 'object');
        const attr = field(node, 'attribute')?.text;
        // Path(x).name -> basename
        if (attr === 'name' && obj?.type === 'call' && field(obj, 'function')?.text === 'Path') {
          return SANITIZED('paths');
        }
        const baseVal = expression(obj, env, depth + 1);
        return evalMemberOrImport(baseVal, attr);
      }
      if (node.type === 'binary_operator') {
        const op = field(node, 'operator')?.text || node.children.find(c => !c.isNamed())?.text;
        if (['-', '*', '/', '//', '**'].includes(op) && expression(field(node, 'left'), env, depth + 1).kind === 'literal' &&
            expression(field(node, 'right'), env, depth + 1).kind === 'literal') {
          return SAFE;
        }
        return {
          kind: 'parts',
          values: [expression(field(node, 'left'), env, depth + 1), expression(field(node, 'right'), env, depth + 1)]
        };
      }
      if (node.type === 'boolean_operator') {
        return {
          kind: 'parts',
          isBranch: true,
          values: [expression(field(node, 'left'), env, depth + 1), expression(field(node, 'right'), env, depth + 1)]
        };
      }
      if (node.type === 'call') {
        const fn = field(node, 'function');
        const args = (field(node, 'arguments')?.namedChildren || []).filter(n => n.type !== 'comment');
        const san = fn ? evalSanitizerCall(fn, args, env, expression) : null;
        if (san) return san;
        if (fn?.type === 'identifier') {
          if (['int', 'float', 'bool', 'len', 'isinstance'].includes(fn.text)) return SAFE;
          if (fn.text === 'Path') return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          const argVals = args.map(a => expression(a, env, depth + 1));
          const calleeVal = env.get(fn.text);
          if (calleeVal?.kind === 'fn') return substituteParams(calleeVal.returns, argVals);
          if (calleeVal?.kind === 'identity') return argVals[0] || SAFE;
          if (calleeVal?.kind === 'helper') return substituteParams(calleeVal.value, argVals);
          return { kind: 'call', name: fn.text, args: argVals, arg: argVals[0], singleArgument: args.length === 1 };
        }
        if (fn?.type === 'attribute') {
          const obj = field(fn, 'object');
          const method = field(fn, 'attribute')?.text;
          if (['startswith', 'endswith', 'isdigit', 'isnumeric', 'isalnum'].includes(method)) return SAFE;
          if (['strip', 'lstrip', 'rstrip', 'lower', 'upper'].includes(method)) {
            return expression(obj, env, depth + 1);
          }
          if (method === 'format') {
            const vals = args.map(a => expression(a.type === 'keyword_argument' ? field(a, 'value') : a, env, depth + 1));
            return { kind: 'parts', values: [expression(obj, env, depth + 1), ...vals] };
          }
          if (['Identifier', 'Literal', 'Placeholder'].includes(method) && obj?.text?.endsWith('sql')) {
            return SANITIZED('sql');
          }
          if (fn.text === 'sql.SQL') {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          if (['join', 'abspath', 'normpath', 'realpath', 'dirname'].includes(method) && (obj?.text === 'os.path' || obj?.text === 'posixpath')) {
            const inner = args.map(a => expression(a, env, depth + 1));
            if (method === 'dirname' && inner.every(v => v.kind === 'literal')) return SAFE;
            return { kind: 'parts', values: inner };
          }
          if (fn.text === 'pathlib.Path') {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          const ref = env.get(obj?.text);
          const argVals = args.map(a => expression(a, env, depth + 1));
          if (ref?.kind === 'namespace') return { kind: 'invoke', from: ref.from, name: method, args: argVals, arg: argVals[0] };
        }
      }
      return UNKNOWN;
    }

    if (lang === 'go') {
      if (['interpreted_string_literal', 'raw_string_literal'].includes(node.type)) return tagLiteral(node);
      if (['int_literal', 'float_literal', 'imaginary_literal', 'rune_literal', 'true', 'false', 'nil', 'iota'].includes(node.type)) {
        return SAFE;
      }
      if (node.type === 'identifier') return env.has(node.text) ? env.get(node.text) : { kind: 'ref', name: node.text };
      if (['parenthesized_expression', 'type_conversion_expression'].includes(node.type)) {
        const inner = field(node, 'operand') || node.namedChild(0);
        return expression(inner, env, depth + 1);
      }
      if (node.type === 'composite_literal' && node.childForFieldName('type')?.type === 'slice_type') {
        const body = field(node, 'body');
        return {
          kind: 'array',
          items: (body?.namedChildren || []).map(el => expression(el.namedChild(0) || el, env, depth + 1))
        };
      }
      if (node.type === 'unary_expression') {
        const op = field(node, 'operator')?.text;
        if (op === '!' || op === '-') return SAFE;
      }
      if (node.type === 'binary_expression') {
        const op = field(node, 'operator')?.text;
        if (['==', '!=', '<', '<=', '>', '>=', '-', '*', '/', '%', '&&', '||', '&', '^', '|', '<<', '>>'].includes(op)) return SAFE;
        return {
          kind: 'parts',
          values: [expression(field(node, 'left'), env, depth + 1), expression(field(node, 'right'), env, depth + 1)]
        };
      }
      if (GO_SOURCE_RE.test(node.text)) return { kind: 'input', line: line(node) };
      if (node.type === 'call_expression') {
        const fn = field(node, 'function');
        const args = (field(node, 'arguments')?.namedChildren || []).filter(n => n.type !== 'comment');
        const san = fn ? evalSanitizerCall(fn, args, env, expression) : null;
        if (san) return san;
        if (fn?.type === 'identifier') {
          if (fn.text === 'len') return SAFE;
          const argVals = args.map(a => expression(a, env, depth + 1));
          const calleeVal = env.get(fn.text);
          if (calleeVal?.kind === 'fn') return substituteParams(calleeVal.returns, argVals);
          return { kind: 'call', name: fn.text, args: argVals, arg: argVals[0], singleArgument: args.length === 1 };
        }
        if (fn?.type === 'selector_expression') {
          const operand = field(fn, 'operand');
          const sel = field(fn, 'field')?.text;
          const pkg = operand?.text;
          if (pkg === 'exec' && sel === 'LookPath' && args[0]) {
            const target = expression(args[0], env, depth + 1);
            if (target.kind === 'literal') {
              return SHELL_LITERAL_RE.test(args[0].text) ? { kind: 'literal', shell: true } : SAFE;
            }
          }
          if (pkg === 'fmt' && ['Sprintf', 'Printf', 'Fprintf', 'Sprint', 'Sprintln'].includes(sel)) {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          if ((pkg === 'filepath' || pkg === 'path') && ['Join', 'Clean', 'Abs'].includes(sel)) {
            return { kind: 'parts', values: args.map(a => expression(a, env, depth + 1)) };
          }
          if (pkg === 'strings' && sel === 'Join' && args.length >= 1) {
            const first = expression(args[0], env, depth + 1);
            return first.kind === 'array' ? { kind: 'parts', values: first.items } : first;
          }
          if (pkg === 'strings' && ['TrimSpace', 'Trim', 'ToLower', 'ToUpper'].includes(sel) && args.length >= 1) {
            return expression(args[0], env, depth + 1);
          }
          if (pkg === 'strings' && ['HasPrefix', 'HasSuffix', 'Contains'].includes(sel)) return SAFE;
          const ref = env.get(pkg);
          const argVals = args.map(a => expression(a, env, depth + 1));
          if (ref?.kind === 'namespace') return { kind: 'invoke', from: ref.from, name: sel, args: argVals, arg: argVals[0] };
        }
      }
      return UNKNOWN;
    }

    return UNKNOWN;
  }

  return expression;
}

function summarizeHelperBody(lang, params, bodyNode, evalExpr, outerEnv) {
  const paramNames = [];
  for (const p of params) {
    if (!p) return UNKNOWN;
    if (lang === 'js') {
      const id = field(p, 'pattern') || p;
      if (id.type !== 'identifier') return UNKNOWN;
      paramNames.push(id.text);
    } else if (lang === 'python') {
      const id = p.type === 'typed_parameter' || p.type === 'default_parameter' ? p.namedChild(0) : p;
      if (!id || id.type !== 'identifier') return UNKNOWN;
      paramNames.push(id.text);
    } else if (lang === 'go') {
      for (const n of p.namedChildren) {
        if (n.type === 'identifier') paramNames.push(n.text);
      }
    }
  }
  const env = new Map(outerEnv);
  paramNames.forEach((name, index) => env.set(name, { kind: 'param', index, name }));

  const blockType = lang === 'js' ? 'statement_block' : 'block';
  if (bodyNode?.type !== blockType) {
    const val = evalExpr(bodyNode, env);
    if (paramNames.length === 1 && val.kind === 'param' && val.index === 0) return { kind: 'identity' };
    return { kind: 'fn', params: paramNames.length, returns: val };
  }

  const stmts = bodyNode.namedChildren;
  if (stmts.length > 30) return UNKNOWN;
  const returns = [];
  for (const stmt of stmts) {
    const node = stmt.type === 'expression_statement' ? stmt.namedChild(0) : stmt;
    if (lang === 'js') {
      if (node.type === 'lexical_declaration' || node.type === 'variable_declaration') {
        for (const decl of node.namedChildren) {
          const name = field(decl, 'name');
          const val = field(decl, 'value');
          if (name?.type === 'identifier') env.set(name.text, val ? evalExpr(val, env) : SAFE);
        }
      } else if (node.type === 'assignment_expression' && field(node, 'left')?.type === 'identifier') {
        env.set(field(node, 'left').text, evalExpr(field(node, 'right'), env));
      } else if (node.type === 'return_statement') {
        returns.push(node.namedChildCount ? evalExpr(node.namedChild(0), env) : SAFE);
      } else if (['if_statement', 'for_statement', 'while_statement', 'switch_statement', 'try_statement'].includes(node.type)) {
        // Conservatively handle guard returns `if (...) return <safe>; return clean;`
        if (node.type === 'if_statement' && !field(node, 'alternative')) {
          const ret = field(node, 'consequence')?.namedChild(0);
          const altRet = field(node, 'consequence');
          if (altRet?.type === 'return_statement') returns.push(altRet.namedChildCount ? evalExpr(altRet.namedChild(0), env) : SAFE);
          else if (altRet?.type === 'statement_block' && altRet.namedChildCount === 1 && ret?.type === 'return_statement') {
            returns.push(ret.namedChildCount ? evalExpr(ret.namedChild(0), env) : SAFE);
          } else return UNKNOWN;
        } else return UNKNOWN;
      }
    } else if (lang === 'python') {
      if (node.type === 'assignment' && field(node, 'left')?.type === 'identifier') {
        env.set(field(node, 'left').text, evalExpr(field(node, 'right'), env));
      } else if (node.type === 'return_statement') {
        returns.push(node.namedChildCount ? evalExpr(node.namedChild(0), env) : SAFE);
      } else if (['if_statement', 'for_statement', 'while_statement', 'try_statement'].includes(node.type)) {
        return UNKNOWN;
      }
    } else if (lang === 'go') {
      if (node.type === 'short_var_declaration' || node.type === 'var_declaration') {
        const left = node.type === 'short_var_declaration' ? field(node, 'left')?.namedChildren : [node.namedChild(0)?.childForFieldName('name')];
        const right = node.type === 'short_var_declaration' ? field(node, 'right')?.namedChildren : node.namedChild(0)?.childForFieldName('value')?.namedChildren;
        left?.forEach((l, i) => {
          if (l?.type === 'identifier') env.set(l.text, right?.[i] ? evalExpr(right[i], env) : SAFE);
        });
      } else if (node.type === 'return_statement') {
        const list = node.namedChildren[0];
        const firstRet = list?.type === 'expression_list' ? list.namedChild(0) : list;
        returns.push(firstRet ? evalExpr(firstRet, env) : SAFE);
      } else if (['if_statement', 'for_statement', 'switch_statement'].includes(node.type)) {
        return UNKNOWN;
      }
    }
  }
  if (!returns.length) return UNKNOWN;
  const combined = returns.reduce((acc, val) => (acc ? joinValues(acc, val) : val), null);
  if (paramNames.length === 1 && combined.kind === 'param' && combined.index === 0) return { kind: 'identity' };
  return { kind: 'fn', params: paramNames.length, returns: combined };
}

export function summarize(root, inert, htmlPolicy = {}) {
  const imports = new Set();
  for (const node of root.descendantsOfType(['import_statement', 'export_statement', 'call_expression'])) {
    const fn = field(node, 'function');
    const arg = fn && ['require', 'import'].includes(fn.text) ? field(node, 'arguments')?.namedChild(0) : null;
    const spec = field(node, 'source') || arg;
    if (spec?.type === 'string') imports.add(spec.text.slice(1, -1));
  }
  const evalExpr = makeEvaluator('js', inert, htmlPolicy);
  const bindings = new Map();
  const exports = new Set();
  const ambiguous = new Set();
  const assignments = new Map();
  const line = node => node.startPosition.row + 1;

  const helper = node => {
    if (node.children.some(n => ['async', '*'].includes(n.type))) return UNKNOWN;
    const params = field(node, 'parameters')?.namedChildren || [field(node, 'parameter')].filter(Boolean);
    if (params.length > 4) return UNKNOWN;
    return summarizeHelperBody('js', params, field(node, 'body'), evalExpr, bindings);
  };

  function bind(name, value, node, exported) {
    if (!name) return;
    if (bindings.has(name)) ambiguous.add(name);
    bindings.set(name, { ...value, line: line(node) });
    if (exported) exports.add(name);
  }

  for (const statement of root.namedChildren) {
    const exported = statement.type === 'export_statement';
    const node = exported ? field(statement, 'declaration') : statement;
    if (exported && /^export\s+default\s/.test(statement.text)) {
      const value = node || field(statement, 'value');
      const callable = ['function_declaration', 'arrow_function', 'function_expression'].includes(value?.type);
      bind('default', callable ? helper(value) : evalExpr(value, bindings), statement, true);
    }
    if (exported && !node) {
      const from = field(statement, 'source')?.text.slice(1, -1);
      for (const spec of statement.descendantsOfType('export_specifier')) {
        const name = field(spec, 'name')?.text;
        const alias = field(spec, 'alias')?.text || name;
        if (from) bind(alias, { kind: 'import', from, name }, spec, true);
        else if (alias === name) exports.add(name);
        else bind(alias, { kind: 'ref', name }, spec, true);
      }
    }
    if (!node) continue;
    if (node.type === 'import_statement') {
      const reqClause = node.namedChildren.find(n => n.type === 'import_require_clause');
      if (reqClause) {
        const alias = reqClause.namedChild(0)?.text;
        const from = field(reqClause, 'source')?.text.slice(1, -1);
        if (alias && from) bind(alias, { kind: 'namespace', from }, node);
        continue;
      }
      const from = field(node, 'source')?.text.slice(1, -1);
      const clause = node.namedChildren.find(n => n.type === 'import_clause');
      if (!clause || !from || /^import\s+type\b/.test(node.text)) continue;
      for (const spec of clause.descendantsOfType('import_specifier')) {
        const name = field(spec, 'name')?.text;
        bind(field(spec, 'alias')?.text || name, { kind: 'import', from, name }, spec);
      }
      const ns = clause.namedChildren.find(n => n.type === 'namespace_import')?.namedChild(0);
      if (ns) bind(ns.text, { kind: 'namespace', from }, node);
      const primary = clause.namedChildren.find(n => n.type === 'identifier');
      if (primary) bind(primary.text, { kind: 'import', from, name: 'default' }, node);
    } else if ((node.type === 'lexical_declaration' && ['const', 'let'].includes(node.firstChild.type)) ||
               node.type === 'variable_declaration') {
      for (const item of node.namedChildren.filter(n => n.type === 'variable_declarator')) {
        const name = field(item, 'name');
        const value = field(item, 'value');
        const kind = value?.type;
        if (name?.type === 'object_pattern' && kind === 'call_expression' && field(value, 'function')?.text === 'require') {
          const arg = field(value, 'arguments')?.namedChild(0);
          if (arg?.type === 'string') {
            for (const part of name.namedChildren) {
              const key = field(part, 'key')?.text || part.text;
              const local = field(part, 'value')?.text || part.text;
              bind(local, { kind: 'import', from: arg.text.slice(1, -1), name: key }, part, exported);
            }
          }
          continue;
        }
        if (name?.type !== 'identifier') continue;
        if (kind === 'call_expression' && field(value, 'function')?.text === 'require') {
          const arg = field(value, 'arguments')?.namedChild(0);
          if (arg?.type === 'string') bind(name.text, { kind: 'namespace', from: arg.text.slice(1, -1) }, item, exported);
        } else if (!value) {
          bind(name.text, SAFE, item, exported);
        } else {
        const callable = ['arrow_function', 'function_expression'].includes(kind);
        const evaluated = callable ? helper(value) : evalExpr(value, bindings);
        const topVar = node.type === 'variable_declaration' && !exported;
        bind(name.text, topVar && evaluated.kind !== 'input' ? UNKNOWN : evaluated, item, exported);
        }
      }
    } else if (node.type === 'function_declaration') {
      bind(field(node, 'name')?.text, helper(node), node, exported);
    }
  }

  for (const node of root.descendantsOfType([
    'formal_parameters', 'arrow_function', 'catch_clause', 'variable_declarator',
    'assignment_expression', 'augmented_assignment_expression', 'for_in_statement', 'function_declaration'
  ])) {
    const name = field(node, 'name') || field(node, 'parameter') || field(node, 'left');
    if (node.type === 'assignment_expression' && name?.type === 'identifier' && bindings.get(name.text)?.kind === 'literal') {
      const next = evalExpr(field(node, 'right'), bindings);
      if (!assignments.has(name.text)) assignments.set(name.text, []);
      assignments.get(name.text).push(next);
      continue;
    }
    if (node.type === 'formal_parameters') {
      for (const id of node.descendantsOfType('identifier')) ambiguous.add(id.text);
    } else if (name && (node.type.endsWith('assignment_expression') ||
        !['program', 'export_statement'].includes(node.type === 'variable_declarator'
          ? node.parent?.parent?.type : node.parent?.type))) {
      ambiguous.add(name.text);
      for (const id of name.descendantsOfType('identifier')) ambiguous.add(id.text);
    }
  }
  for (const [key, writes] of assignments) {
    if (!writes.every(v => v.kind === 'literal' || (v.kind === 'ref' &&
        !ambiguous.has(v.name) && !assignments.has(v.name) && bindings.get(v.name)?.kind === 'literal'))) {
      ambiguous.add(key);
    }
  }
  const moduleBindings = new Map(bindings);
  for (const name of ambiguous) bindings.delete(name);
  return { bindings, moduleBindings, exports, expression: (n, e = bindings) => evalExpr(n, e), imports, ambiguous };
}

export function pythonInfo(root, inert = () => false) {
  const imports = new Set(), bindings = new Map(), exports = new Set();
  const evalExpr = makeEvaluator('python', inert);
  for (const statement of root.namedChildren) {
    if (['import_statement', 'import_from_statement'].includes(statement.type)) {
      const module = field(statement, 'module_name');
      for (const item of statement.namedChildren) {
        if (item.id === module?.id || !['aliased_import', 'dotted_name'].includes(item.type)) continue;
        const name = field(item, 'name')?.text || item.text;
        const alias = field(item, 'alias')?.text || name;
        const from = module?.text || name;
        imports.add(from);
        bindings.set(alias, { kind: module ? 'import' : 'namespace', name, from });
      }
    }
    const assign = statement.namedChild(0);
    if (statement.type === 'expression_statement' && assign?.type === 'assignment') {
      const left = field(assign, 'left');
      if (left?.type === 'identifier') bindings.set(left.text, evalExpr(field(assign, 'right'), bindings));
    }
    if (statement.type === 'function_definition') {
      const params = field(statement, 'parameters')?.namedChildren || [];
      if (params.length <= 4) {
        bindings.set(field(statement, 'name').text, summarizeHelperBody('python', params, field(statement, 'body'), evalExpr, bindings));
      }
    }
  }
  for (const key of bindings.keys()) exports.add(key);
  return { imports, bindings, exports, ambiguous: new Set(), expression: (n, e = bindings) => evalExpr(n, e) };
}

export function goInfo(root, inert = () => false) {
  const imports = new Set(), bindings = new Map(), exports = new Set();
  const evalExpr = makeEvaluator('go', inert);
  for (const spec of root.descendantsOfType('import_spec')) {
    const rawPath = field(spec, 'path')?.text?.slice(1, -1);
    if (!rawPath) continue;
    const alias = field(spec, 'name')?.text || rawPath.split('/').pop();
    if (alias === '_' || alias === '.') continue;
    imports.add(rawPath);
    bindings.set(alias, { kind: 'namespace', from: rawPath });
  }
  for (const statement of root.namedChildren) {
    if (statement.type === 'var_declaration' || statement.type === 'const_declaration') {
      for (const spec of statement.namedChildren) {
        const name = field(spec, 'name')?.text;
        const val = field(spec, 'value')?.namedChild(0);
        if (!name) continue;
        bindings.set(name, val ? evalExpr(val, bindings) : SAFE);
        if (/^[A-Z]/.test(name)) exports.add(name);
      }
    }
    if (statement.type === 'function_declaration') {
      const name = field(statement, 'name')?.text;
      if (!name) continue;
      const params = field(statement, 'parameters')?.namedChildren || [];
      bindings.set(name, summarizeHelperBody('go', params, field(statement, 'body'), evalExpr, bindings));
      if (/^[A-Z]/.test(name)) exports.add(name);
    }
  }
  return { imports, bindings, exports, ambiguous: new Set(), expression: (n, e = bindings) => evalExpr(n, e) };
}

function targets(file, from, modules) {
  if (file.endsWith('.py')) {
    const dots = from.match(/^\.+/)?.[0]?.length || 0;
    const folder = dots ? path.posix.join(path.posix.dirname(file), '../'.repeat(dots - 1)) : '.';
    const target = path.posix.join(folder, from.slice(dots).replaceAll('.', '/'));
    return target.startsWith('../') ? [] : [target + '.py', target + '/__init__.py'];
  }
  if (file.endsWith('.go')) {
    if (!modules) return [];
    const clean = from.replace(/^\.\//, '');
    const out = [];
    for (const candidate of modules.keys()) {
      if (!candidate.endsWith('.go') || candidate === file) continue;
      const dir = path.posix.dirname(candidate);
      if (dir === clean || clean.endsWith('/' + dir) || (clean === '.' && dir === path.posix.dirname(file))) {
        out.push(candidate);
      }
    }
    return out;
  }
  if (!/^\.\.?\//.test(from)) return [];
  const base = path.posix.join(path.posix.dirname(file), from);
  if (base.startsWith('../')) return [];
  if (base.endsWith('.js')) return [base, base.slice(0, -3) + '.ts', base.slice(0, -3) + '.tsx'];
  if (scriptFile(base)) return [base];
  return extensions.flatMap(ext => [base + '.' + ext, base + '/index.' + ext]);
}

export class ModuleGraph {
  modules = new Map();

  diagram() {
    const edges = [];
    for (const [file, info] of this.modules) {
      for (const from of info.imports || []) {
        const matches = targets(file, from, this.modules).filter(f => this.modules.has(f));
        if (matches.length === 1 || (file.endsWith('.go') && matches.length)) {
          for (const target of matches) edges.push([file, target]);
        }
      }
    }
    return { nodes: [...this.modules.keys()].sort(), edges };
  }

  update(changes, seeds = new Set(changes.keys())) {
    for (const [file, info] of changes) {
      if (info) this.modules.set(file, info);
      else this.modules.delete(file);
    }
    const reverse = new Map();
    for (const [file, info] of this.modules) {
      for (const from of info.imports || []) {
        for (const key of targets(file, from, this.modules)) {
          if (!reverse.has(key)) reverse.set(key, new Set());
          reverse.get(key).add(file);
        }
      }
    }
    const impacted = new Set(seeds);
    for (const file of impacted) {
      for (const importer of reverse.get(file) || []) impacted.add(importer);
    }
    return [...impacted].filter(key => !seeds.has(key));
  }

  resolve(file, info, value, depth = 0, budget = { remaining: 512 }, domain, htmlPolicy) {
    if (--budget.remaining < 0 || depth > 14 || !value) return UNKNOWN;
    if (value.kind === 'input') return value.origin ? value : { kind: 'input', origin: file + ':' + value.line };
    if (value.kind === 'unknown' && value.fromParam) return value.origin ? value : { ...value, origin: file + ':' + value.line };
    if (value.kind === 'literal' || value.kind === 'param' || value.kind === 'object') return value;
    if (value.kind === 'array') {
      return {
        kind: 'array',
        items: value.items.map(it => this.resolve(file, info, it, depth + 1, budget, domain, htmlPolicy))
      };
    }
    if (value.kind === 'sanitized') {
      return !domain || !value.domain || value.domain === domain ? value : UNKNOWN;
    }
    if (value.kind === 'policySanitize') {
      const allowed = value.kindType === 'tag'
        ? htmlPolicy?.tags?.includes(value.name)
        : htmlPolicy?.functions?.includes(value.name);
      if (allowed && (!domain || domain === 'html')) return SANITIZED('html');
      return UNKNOWN;
    }
    if (value.kind === 'policyCall') {
      if (htmlPolicy?.functions?.includes(value.name) && (!domain || domain === 'html')) return SANITIZED('html');
      return UNKNOWN;
    }
    if (value.kind === 'parts') {
      let hasSanitized = null;
      let anyUnknown = false;
      let firstFromParam = null;
      const resolvedParts = [];
      for (const part of value.values) {
        if (budget.remaining <= 0) return UNKNOWN;
        const resolved = this.resolve(file, info, part, depth + 1, budget, domain, htmlPolicy);
        resolvedParts.push(resolved);
        if (resolved.kind === 'input') return resolved;
        if (resolved.kind === 'array') {
          const inp = resolved.items.find(it => it.kind === 'input');
          if (inp) return inp;
          const prm = resolved.items.find(it => it.kind === 'unknown' && it.fromParam);
          if (prm && !firstFromParam) firstFromParam = prm;
          const san = resolved.items.find(it => it.kind === 'sanitized');
          if (resolved.items.some(it => it.kind !== 'literal' && it.kind !== 'sanitized')) anyUnknown = true;
          else if (san) hasSanitized = san;
          continue;
        }
        if (resolved.kind === 'sanitized') hasSanitized = resolved;
        else if (resolved.kind !== 'literal') {
          if (resolved.fromParam && !firstFromParam) firstFromParam = resolved;
          anyUnknown = true;
        }
      }
      if (resolvedParts.some(p => p.kind === 'param' || (p.kind === 'parts' && p.values.some(x => x.kind === 'param')))) {
        return { kind: 'parts', isBranch: value.isBranch, values: resolvedParts };
      }
      if (firstFromParam) return firstFromParam;
      if (anyUnknown) return UNKNOWN;
      if (hasSanitized) return hasSanitized;
      return {
        kind: 'literal',
        ...(resolvedParts.some(p => p?.sql) && { sql: true }),
        ...(resolvedParts.some(p => p?.urlHttp) && { urlHttp: true }),
        ...(resolvedParts.some(p => p?.nonEmpty) && { nonEmpty: true })
      };
    }
    if (value.kind === 'invoke') {
      const argVals = (value.args || (value.arg ? [value.arg] : [])).map(a =>
        this.resolve(file, info, a, depth + 1, budget, domain, htmlPolicy));
      const imported = this.resolve(file, info, { ...value, kind: 'import' }, depth + 1, budget, domain, htmlPolicy);
      if (imported.kind === 'fn') {
        return this.resolve(file, info, substituteParams(imported.returns, argVals), depth + 1, budget, domain, htmlPolicy);
      }
      if (imported.kind === 'helper') {
        return this.resolve(file, info, substituteParams(imported.result, argVals), depth + 1, budget, domain, htmlPolicy);
      }
      if (imported.kind === 'identity') return argVals[0] || SAFE;
      if (imported.kind === 'sanitized') return imported;
      return UNKNOWN;
    }
    if (value.kind === 'sanitize') {
      const lib = info.bindings?.get(value.name);
      return lib?.kind === 'import' && ['dompurify', 'isomorphic-dompurify'].includes(lib.from) &&
        (!domain || domain === 'html') ? SANITIZED('html') : UNKNOWN;
    }
    if (value.kind === 'import') {
      if (value.from === 'sanitize-html' && (!domain || domain === 'html')) return value;
      const paths = targets(file, value.from, this.modules).filter(key => this.modules.has(key));
      const matches = paths.filter(p => this.modules.get(p).exports.has(value.name));
      if (matches.length !== 1) return UNKNOWN;
      const target = this.modules.get(matches[0]);
      return this.resolve(matches[0], target, target.bindings.get(value.name), depth + 1, budget, domain, htmlPolicy);
    }
    if (value.kind === 'helper') {
      return { kind: 'helper', result: this.resolve(file, info, value.value, depth + 1, budget, domain, htmlPolicy) };
    }
    if (value.kind === 'fn') {
      const resolvedRet = value.returns.kind === 'param'
        ? value.returns
        : this.resolve(file, info, value.returns, depth + 1, budget, domain, htmlPolicy);
      return {
        kind: 'fn',
        params: value.params,
        returns: resolvedRet
      };
    }
    if (value.kind === 'ref' || value.kind === 'call') {
      const bound = info.bindings?.get(value.name);
      if (!bound) {
        if (value.kind === 'call' && !value.shadowed && htmlPolicy?.functions?.includes(value.name) && (!domain || domain === 'html')) {
          return SANITIZED('html');
        }
        return UNKNOWN;
      }
      const binding = this.resolve(file, info, bound, depth + 1, budget, domain, htmlPolicy);
      if (value.kind === 'ref') return binding;
      if (binding.kind === 'import' && binding.from === 'sanitize-html' &&
          binding.name === 'default' && value.singleArgument && (!domain || domain === 'html')) {
        return SANITIZED('html');
      }
      const argVals = (value.args || (value.arg ? [value.arg] : [])).map(a =>
        this.resolve(file, info, a, depth + 1, budget, domain, htmlPolicy));
      if (binding.kind === 'identity') return argVals[0] || SAFE;
      if (binding.kind === 'fn') {
        return this.resolve(file, info, substituteParams(binding.returns, argVals), depth + 1, budget, domain, htmlPolicy);
      }
      if (binding.kind === 'helper') {
        return this.resolve(file, info, substituteParams(binding.result, argVals), depth + 1, budget, domain, htmlPolicy);
      }
      if (binding.kind === 'sanitized') return binding;
      return UNKNOWN;
    }
    return value;
  }
}

import { UNKNOWN, SAFE, SANITIZED, field, joinValues, makeEvaluator } from './flow.mjs';

const SAFE_REGEX_GUARD_RE = /^\/\^(?:\\d\+|\\w\+|\[(?:[a-zA-Z0-9_-]|0-9|a-z|A-Z|\\w)+\][+*])\$\/[iu]?$/;
const PY_SAFE_REGEX_GUARD_RE = /^r?['"]\^(?:\\d\+|\\w\+|\[(?:[a-zA-Z0-9_-]|0-9|a-z|A-Z|\\w)+\][+*])\$['"]$/;

function intersectGuards(a, b) {
  const out = new Map();
  if (!a || !b) return out;
  for (const [key, valA] of a) {
    if (!b.has(key)) continue;
    const valB = b.get(key);
    if (valA.kind === valB.kind && valA.domain === valB.domain) out.set(key, valA);
    else if (valA.kind === 'literal' || valB.kind === 'literal') {
      out.set(key, valA.kind === 'literal' ? valB : valA);
    }
  }
  return out;
}

function unionGuards(a, b) {
  const out = new Map(a || []);
  for (const [key, val] of b || []) {
    if (!out.has(key) || out.get(key).kind !== 'literal') out.set(key, val);
  }
  return out;
}

function unwrapParens(node) {
  let cur = node;
  while (cur && ['parenthesized_expression'].includes(cur.type)) cur = cur.namedChild(0);
  return cur;
}

function isSimplePathSafeBase(node) {
  if (!node) return false;
  const text = node.text;
  if (/(?:path\.sep|os\.sep|filepath\.Separator|['"]\/['"])/.test(text)) return true;
  return /\/['"]$/.test(text);
}

/**
 * Extract abstract value narrowing guards from boolean condition expressions across JS, Python, and Go.
 * Returns { whenTrue: Map<var, val>, whenFalse: Map<var, val> }.
 */
export function extractGuards(condNode, lang, inert, relativeOf = new Map()) {
  const node = unwrapParens(condNode);
  const empty = { whenTrue: new Map(), whenFalse: new Map() };
  if (!node) return empty;

  if ((lang !== 'python' && node.type === 'unary_expression' && node.firstChild?.text === '!') ||
      (lang === 'python' && node.type === 'not_operator')) {
    const inner = extractGuards(lang === 'python' ? node.namedChild(0) : field(node, 'argument') || node.namedChild(0), lang, inert, relativeOf);
    return { whenTrue: inner.whenFalse, whenFalse: inner.whenTrue };
  }

  if ((lang === 'js' || lang === 'go') && node.type === 'binary_expression') {
    const op = field(node, 'operator')?.text;
    const left = unwrapParens(field(node, 'left'));
    const right = unwrapParens(field(node, 'right'));
    if (op === '&&') {
      const a = extractGuards(left, lang, inert, relativeOf);
      const b = extractGuards(right, lang, inert, relativeOf);
      return { whenTrue: unionGuards(a.whenTrue, b.whenTrue), whenFalse: intersectGuards(a.whenFalse, b.whenFalse) };
    }
    if (op === '||') {
      const a = extractGuards(left, lang, inert, relativeOf);
      const b = extractGuards(right, lang, inert, relativeOf);
      return { whenTrue: intersectGuards(a.whenTrue, b.whenTrue), whenFalse: unionGuards(a.whenFalse, b.whenFalse) };
    }
      if (op === '===' || op === '==' || op === '!==' || op === '!=') {
      const isEq = op === '===' || op === '==';
      const assign = (targetMap, k, v) => targetMap.set(k, v);
      const target = isEq ? 'whenTrue' : 'whenFalse';
      const result = { whenTrue: new Map(), whenFalse: new Map() };
      const checkIndexOf = (sideA, sideB) => {
        if (sideA?.type === 'call_expression' && sideB?.text === '0') {
          const fn = field(sideA, 'function');
          if (fn?.type === 'member_expression' && field(fn, 'property')?.text === 'indexOf' &&
              field(fn, 'object')?.type === 'identifier') {
            const arg = field(sideA, 'arguments')?.namedChild(0);
            if (arg && (isSimplePathSafeBase(arg) || /\b(?:dir|root|base|path)\b/i.test(arg.text))) {
              assign(result[target], field(fn, 'object').text, SANITIZED('paths'));
              return true;
            }
          }
        }
        return false;
      };
      if (checkIndexOf(left, right) || checkIndexOf(right, left)) return result;
      const checkTypeof = (sideA, sideB) => {
        if (sideA?.type === 'unary_expression' && sideA.firstChild?.text === 'typeof' &&
            sideA.namedChild(0)?.type === 'identifier' &&
            /^['"](?:number|boolean)['"]$/.test(sideB?.text)) {
          assign(result[target], sideA.namedChild(0).text, SAFE);
          return true;
        }
        return false;
      };
      if (checkTypeof(left, right) || checkTypeof(right, left)) return result;
      if (left?.type === 'identifier' && (inert(right) || ['number', 'true', 'false', 'null', 'undefined', 'int_literal'].includes(right?.type))) {
        assign(result[target], left.text, SAFE);
        return result;
      }
      if (right?.type === 'identifier' && (inert(left) || ['number', 'true', 'false', 'null', 'undefined', 'int_literal'].includes(left?.type))) {
        assign(result[target], right.text, SAFE);
        return result;
      }
    }
  }

  if (lang === 'python' && node.type === 'boolean_operator') {
    const op = node.children.find(c => !c.isNamed())?.text;
    const a = extractGuards(field(node, 'left'), lang, inert, relativeOf);
    const b = extractGuards(field(node, 'right'), lang, inert, relativeOf);
    if (op === 'and') return { whenTrue: unionGuards(a.whenTrue, b.whenTrue), whenFalse: intersectGuards(a.whenFalse, b.whenFalse) };
    if (op === 'or') return { whenTrue: intersectGuards(a.whenTrue, b.whenTrue), whenFalse: unionGuards(a.whenFalse, b.whenFalse) };
  }

  if (lang === 'python' && node.type === 'comparison_operator') {
    const parts = node.namedChildren;
    const ops = node.children.filter(c => !c.isNamed()).map(c => c.text).join(' ');
    if (parts.length === 2 && parts[0]?.type === 'identifier') {
      const target = ['==', 'in', 'is'].includes(ops) ? 'whenTrue' : ['!=', 'not in', 'is not'].includes(ops) ? 'whenFalse' : null;
      if (target && (parts[1].type === 'string' || parts[1].type === 'integer' || parts[1].type === 'tuple' || parts[1].type === 'list')) {
        const res = { whenTrue: new Map(), whenFalse: new Map() };
        res[target].set(parts[0].text, SAFE);
        return res;
      }
    }
  }

  // Call-based validation predicates across languages
  if ((lang === 'js' || lang === 'go') && node.type === 'call_expression') {
    const fn = field(node, 'function');
    const args = field(node, 'arguments')?.namedChildren || [];
    if (lang === 'js' && fn?.type === 'member_expression') {
      const obj = field(fn, 'object');
      const prop = field(fn, 'property')?.text;
      if (['Number.isFinite', 'Number.isInteger'].includes(fn.text) && args[0]?.type === 'identifier') {
        return { whenTrue: new Map([[args[0].text, SAFE]]), whenFalse: new Map() };
      }
      if (prop === 'test' && args[0]?.type === 'identifier' && SAFE_REGEX_GUARD_RE.test(obj?.text || '')) {
        return { whenTrue: new Map([[args[0].text, SAFE]]), whenFalse: new Map() };
      }
      if (prop === 'includes' && args[0]?.type === 'identifier' && obj?.type === 'array' &&
          obj.namedChildren.every(c => inert(c) || c.type === 'number')) {
        return { whenTrue: new Map([[args[0].text, SAFE]]), whenFalse: new Map() };
      }
      if (prop === 'startsWith' && obj?.type === 'identifier' && args[0]) {
        if (isSimplePathSafeBase(args[0])) {
          return { whenTrue: new Map([[obj.text, SANITIZED('paths')]]), whenFalse: new Map() };
        }
        // Checking `!rel.startsWith('..')` when `rel = path.relative(base, target)`
        if (/^['"]\.\./.test(args[0].text) && relativeOf.has(obj.text)) {
          return { whenTrue: new Map(), whenFalse: new Map([[relativeOf.get(obj.text), SANITIZED('paths')]]) };
        }
      }
      if (fn.text === 'path.isAbsolute' && args[0]?.type === 'identifier' && relativeOf.has(args[0].text)) {
        return { whenTrue: new Map(), whenFalse: new Map([[relativeOf.get(args[0].text), SANITIZED('paths')]]) };
      }
    }
    if (lang === 'go' && fn?.type === 'selector_expression') {
      const fnText = fn.text;
      if (fnText === 'strings.HasPrefix' && args[0]?.type === 'identifier' && isSimplePathSafeBase(args[1])) {
        return { whenTrue: new Map([[args[0].text, SANITIZED('paths')]]), whenFalse: new Map() };
      }
      if (fnText === 'strings.HasPrefix' && args[0]?.type === 'identifier' && /^"\.\./.test(args[1]?.text || '') && relativeOf.has(args[0].text)) {
        return { whenTrue: new Map(), whenFalse: new Map([[relativeOf.get(args[0].text), SANITIZED('paths')]]) };
      }
    }
  }

  if (lang === 'python' && node.type === 'call') {
    const fn = field(node, 'function');
    const args = field(node, 'arguments')?.namedChildren || [];
    if (fn?.text === 'isinstance' && args[0]?.type === 'identifier' && /^(?:int|float|bool|\((?:\s*(?:int|float|bool)\s*,?)+\))$/.test(args[1]?.text || '')) {
      return { whenTrue: new Map([[args[0].text, SAFE]]), whenFalse: new Map() };
    }
    if (fn?.type === 'attribute') {
      const obj = field(fn, 'object');
      const attr = field(fn, 'attribute')?.text;
      if (attr === 'is_relative_to' && obj?.type === 'identifier') {
        return { whenTrue: new Map([[obj.text, SANITIZED('paths')]]), whenFalse: new Map() };
      }
      if (attr === 'startswith' && obj && isSimplePathSafeBase(args[0])) {
        const targetVar = obj.type === 'call' && field(obj, 'function')?.text === 'str' ? obj.childForFieldName('arguments')?.namedChild(0) : obj;
        if (targetVar?.type === 'identifier') {
          return { whenTrue: new Map([[targetVar.text, SANITIZED('paths')]]), whenFalse: new Map() };
        }
      }
      if (fn.text === 're.fullmatch' && args.length >= 2 && args[1]?.type === 'identifier' && PY_SAFE_REGEX_GUARD_RE.test(args[0]?.text || '')) {
        return { whenTrue: new Map([[args[1].text, SAFE]]), whenFalse: new Map() };
      }
    }
  }

  return empty;
}

function applyGuardMap(env, guards) {
  if (!guards?.size) return env;
  const next = new Map(env);
  for (const [k, v] of guards) next.set(k, v);
  return next;
}

function joinEnvs(envA, envB) {
  const keys = new Set([...envA.keys(), ...envB.keys()]);
  const merged = new Map();
  for (const k of keys) {
    if (envA.has(k) && envB.has(k)) merged.set(k, joinValues(envA.get(k), envB.get(k)));
    else if (envA.has(k)) merged.set(k, joinValues(envA.get(k), SAFE));
    else merged.set(k, joinValues(SAFE, envB.get(k)));
  }
  return merged;
}

function alwaysExits(stmt, lang) {
  if (!stmt) return false;
  if (['return_statement', 'throw_statement', 'raise_statement'].includes(stmt.type)) return true;
  if (stmt.type === 'expression_statement') {
    const inner = stmt.namedChild(0);
    if (inner?.type === 'call_expression' && /^(?:process\.exit|panic|os\.Exit)$/.test(field(inner, 'function')?.text || '')) return true;
    if (inner?.type === 'call' && field(inner, 'function')?.text === 'sys.exit') return true;
  }
  if (stmt.type === 'statement_block' || stmt.type === 'block') {
    for (const child of stmt.namedChildren) {
      if (alwaysExits(child, lang)) return true;
    }
  }
  if (stmt.type === 'if_statement') {
    const con = field(stmt, 'consequence');
    const alt = lang === 'js' ? field(stmt, 'alternative')?.namedChild(0) : field(stmt, 'alternative');
    return Boolean(alt && alwaysExits(con, lang) && alwaysExits(alt, lang));
  }
  return false;
}

function bindDestructure(pattern, value, env) {
  if (!pattern) return;
  if (pattern.type === 'identifier') {
    env.set(pattern.text, value);
    return;
  }
  if (pattern.type === 'object_pattern') {
    for (const part of pattern.namedChildren) {
      if (part.type === 'shorthand_property_identifier_pattern') {
        const val = value?.kind === 'object' && value.fields?.has(part.text)
          ? value.fields.get(part.text)
          : value?.kind === 'namespace' ? { kind: 'import', from: value.from, name: part.text }
          : value?.kind === 'input' ? value : UNKNOWN;
        env.set(part.text, val);
      } else if (part.type === 'pair_pattern') {
        const key = field(part, 'key')?.text?.replace(/^['"]|['"]$/g, '');
        const local = field(part, 'value');
        if (local?.type === 'identifier') {
          const val = key && value?.kind === 'object' && value.fields?.has(key)
            ? value.fields.get(key)
            : value?.kind === 'namespace' && key ? { kind: 'import', from: value.from, name: key }
            : value?.kind === 'input' ? value : UNKNOWN;
          env.set(local.text, val);
        } else if (local) {
          const val = key && value?.kind === 'object' && value.fields?.has(key)
            ? value.fields.get(key)
            : value?.kind === 'namespace' && key ? { kind: 'import', from: value.from, name: key }
            : value?.kind === 'input' ? value : UNKNOWN;
          bindDestructure(local, val, env);
        }
      } else if (part.type === 'object_assignment_pattern') {
        const left = field(part, 'left');
        if (left?.type === 'identifier') {
          const val = value?.kind === 'object' && value.fields?.has(left.text)
            ? value.fields.get(left.text)
            : value?.kind === 'input' ? value : UNKNOWN;
          env.set(left.text, val);
        }
      }
    }
  } else if (pattern.type === 'array_pattern' || pattern.type === 'pattern_list' || pattern.type === 'tuple_pattern') {
    pattern.namedChildren.forEach((child, idx) => {
      if (child.type === 'identifier') {
        const val = value?.kind === 'array' ? (value.items[idx] || UNKNOWN)
          : value?.kind === 'input' ? value : UNKNOWN;
        env.set(child.text, val);
      }
    });
  }
}

/**
 * Walk a parsed syntax tree in lexical/control-flow order, supplying exact reaching scope state
 * at every node visited via `onNode(node, ctx)`.
 */
export function runScopedFlow({ lang, root, info, inert, htmlPolicy = {}, onNode }) {
  const evalExpr = makeEvaluator(lang, inert, htmlPolicy);
  const initialEnv = new Map(info.moduleBindings || info.bindings || []);
  const relativeOf = new Map();

  function trackRelativeAlias(varName, rhsNode) {
    if (!rhsNode) return;
    if (lang === 'js' && rhsNode.type === 'call_expression' &&
        field(rhsNode, 'function')?.text === 'path.relative') {
      const targetArg = field(rhsNode, 'arguments')?.namedChild(1);
      if (targetArg?.type === 'identifier') relativeOf.set(varName, targetArg.text);
    } else if (lang === 'go' && rhsNode.type === 'call_expression' &&
        field(rhsNode, 'function')?.text === 'filepath.Rel') {
      const targetArg = field(rhsNode, 'arguments')?.namedChild(1);
      if (targetArg?.type === 'identifier') relativeOf.set(varName, targetArg.text);
    } else {
      relativeOf.delete(varName);
    }
  }

  function enterCallable(fnNode, outerEnv, visitFn, presetArgs = []) {
    const innerEnv = new Map(outerEnv);
    const localNames = new Set();
    const pyParams = lang === 'python' ? (field(fnNode, 'parameters')?.namedChildren || []) : [];
    const pyParamNames = pyParams.map(p => (p.type === 'typed_parameter' || p.type === 'default_parameter' ? p.namedChild(0)?.text : p.text));
    const isPyRoute = lang === 'python' && (
      (fnNode.parent?.type === 'decorated_definition' &&
        /@(?:app|bp|blueprint|router|api)\.(?:route|get|post|put|delete|patch)\b/.test(fnNode.parent.text)) ||
      pyParamNames[0] === 'request' ||
      ((pyParamNames[0] === 'self' || pyParamNames[0] === 'cls') && pyParamNames[1] === 'request')
    );
    const params = lang === 'js'
      ? (field(fnNode, 'parameters')?.namedChildren || [field(fnNode, 'parameter')].filter(Boolean))
      : (field(fnNode, 'parameters')?.namedChildren || []);
    const NON_TAINT_PARAM_RE = /^(?:req|res|request|response|next|ctx|context|self|cls|err|error|w|r|c|opts|options|cfg|config|app|db|conn|tx)$/;
    params.forEach((p, idx) => {
      if (!p) return;
      const pDefault = lang === 'python' && p.type === 'default_parameter' ? field(p, 'value') : null;
      const paramDefaultVal = pDefault ? evalExpr(pDefault, outerEnv) : null;
      const defaultForName = name => presetArgs[idx] ||
        (paramDefaultVal && paramDefaultVal.kind === 'literal' ? paramDefaultVal : null) ||
        (isPyRoute && !/^(?:request|req|self|cls)$/.test(name)
          ? { kind: 'input', line: p.startPosition.row + 1 }
          : (NON_TAINT_PARAM_RE.test(name) ? UNKNOWN : { kind: 'unknown', fromParam: true, line: p.startPosition.row + 1 }));
      if (p.type === 'identifier') {
        innerEnv.set(p.text, defaultForName(p.text));
        localNames.add(p.text);
      } else {
        const targetNode = lang === 'python' && p.type === 'default_parameter' ? field(p, 'name') : p;
        for (const id of targetNode.descendantsOfType('identifier')) {
          if (id.parent?.type !== 'type_annotation' && id.parent?.type !== 'qualified_type' && id.parent?.type !== 'type_identifier') {
            innerEnv.set(id.text, defaultForName(id.text));
            localNames.add(id.text);
          }
        }
      }
    });
    const body = field(fnNode, 'body');
    if (body) {
      if (lang === 'js') {
        for (const decl of body.descendantsOfType('variable_declarator')) {
          const n = field(decl, 'name');
          if (n?.type === 'identifier') localNames.add(n.text);
        }
      } else if (lang === 'go') {
        for (const decl of body.descendantsOfType(['short_var_declaration', 'var_spec'])) {
          const left = decl.type === 'short_var_declaration' ? field(decl, 'left')?.namedChildren || [] : [field(decl, 'name')];
          for (const n of left) if (n?.type === 'identifier') localNames.add(n.text);
        }
      }
      walkStmt(body, innerEnv, visitFn);
      // Propagate mutations to captured outer variables (JS closures, Go package/captured vars, Python global/nonlocal).
      if (lang === 'python') {
        const shared = new Set();
        for (const g of body.descendantsOfType(['global_statement', 'nonlocal_statement'])) {
          for (const id of g.descendantsOfType('identifier')) shared.add(id.text);
        }
        for (const name of shared) {
          if (outerEnv.has(name)) outerEnv.set(name, UNKNOWN);
        }
      } else {
        for (const assign of body.descendantsOfType(
          lang === 'go' ? ['assignment_statement'] : ['assignment_expression', 'augmented_assignment_expression']
        )) {
          const left = field(assign, 'left')?.type === 'expression_list'
            ? field(assign, 'left').namedChild(0)
            : field(assign, 'left');
          if (left?.type === 'identifier' && outerEnv.has(left.text) && !localNames.has(left.text)) {
            const rhs = field(assign, 'right');
            const rhsVal = rhs ? evalExpr(rhs, innerEnv) : UNKNOWN;
            outerEnv.set(left.text, joinValues(outerEnv.get(left.text), rhsVal.kind === 'input' ? rhsVal : UNKNOWN));
          }
        }
      }
    }
  }

  function invalidateEscapedContainers(expr, env) {
    if (lang !== 'js') return;
    if (expr.type === 'call_expression') {
      const fn = field(expr, 'function');
      if (fn?.text === 'Object.freeze') return;
      for (const arg of field(expr, 'arguments')?.namedChildren || []) {
        if (arg.type === 'identifier') {
          const v = env.get(arg.text);
          if (v && (v.kind === 'object' || v.kind === 'array')) env.set(arg.text, UNKNOWN);
        }
      }
    } else if (expr.type === 'assignment_expression' || expr.type === 'augmented_assignment_expression') {
      const left = field(expr, 'left');
      if (left?.type === 'member_expression' || left?.type === 'subscript_expression') {
        const rootObj = field(left, 'object');
        if (rootObj?.type === 'identifier') {
          const v = env.get(rootObj.text);
          if (v && (v.kind === 'object' || v.kind === 'array')) env.set(rootObj.text, UNKNOWN);
        }
      }
    }
  }

  function iterElemVal(seqVal) {
    if (!seqVal) return UNKNOWN;
    if (seqVal.kind === 'input' || (seqVal.kind === 'unknown' && seqVal.fromParam)) return seqVal;
    if (seqVal.kind === 'array' && seqVal.items?.length && seqVal.items.every(it => it.kind === 'literal')) return SAFE;
    if (seqVal.kind === 'array') {
      const inp = seqVal.items.find(it => it.kind === 'input' || (it.kind === 'unknown' && it.fromParam));
      if (inp) return inp;
    }
    return UNKNOWN;
  }

  function scanExprClosuresAndNodes(expr, env, visitFn, presetArgs = []) {
    if (!expr) return;
    if (['arrow_function', 'function_expression', 'function_declaration', 'function_definition', 'method_definition', 'method_declaration', 'func_literal'].includes(expr.type)) {
      enterCallable(expr, env, visitFn, presetArgs);
      return;
    }
    visitFn(expr, env);
    let cbPreset = null;
    if (lang === 'js' && expr.type === 'call_expression') {
      const fn = field(expr, 'function');
      if (fn?.type === 'member_expression' && ['forEach', 'map', 'filter', 'flatMap', 'some', 'every', 'find'].includes(field(fn, 'property')?.text || '')) {
        cbPreset = [iterElemVal(evalExpr(field(fn, 'object'), env))];
      }
    }
    for (const child of expr.namedChildren) {
      const passPreset = cbPreset && child.type === 'arguments' ? cbPreset : [];
      if (cbPreset && child.type === 'arguments') {
        for (const arg of child.namedChildren) scanExprClosuresAndNodes(arg, env, visitFn, cbPreset);
      } else {
        scanExprClosuresAndNodes(child, env, visitFn, passPreset);
      }
    }
    invalidateEscapedContainers(expr, env);
  }

  function walkBlock(nodes, env, visitFn) {
    let cur = env;
    for (const stmt of nodes) cur = walkStmt(stmt, cur, visitFn);
    return cur;
  }

  function walkStmt(stmt, env, visitFn) {
    if (!stmt) return env;
    if (stmt.type === 'statement_block' || stmt.type === 'block' || stmt.type === 'program' ||
        stmt.type === 'module' || stmt.type === 'source_file') {
      return walkBlock(stmt.namedChildren, new Map(env), visitFn);
    }

    if (stmt.type === 'export_statement') {
      const decl = field(stmt, 'declaration') || field(stmt, 'value');
      return decl ? walkStmt(decl, env, visitFn) : env;
    }

    if (lang === 'python' && ['import_statement', 'import_from_statement'].includes(stmt.type)) {
      const next = new Map(env);
      const mod = field(stmt, 'module_name');
      for (const item of stmt.namedChildren) {
        if (item.id === mod?.id || !['aliased_import', 'dotted_name'].includes(item.type)) continue;
        const name = field(item, 'name')?.text || item.text;
        const alias = field(item, 'alias')?.text || name;
        const from = mod?.text || name;
        next.set(alias, { kind: mod ? 'import' : 'namespace', name, from });
      }
      return next;
    }

    if (['function_declaration', 'function_definition', 'method_definition', 'method_declaration'].includes(stmt.type)) {
      enterCallable(stmt, env, visitFn);
      return env;
    }

    if (lang === 'js' && (stmt.type === 'lexical_declaration' || stmt.type === 'variable_declaration')) {
      const next = new Map(env);
      const topGlobalVar = stmt.type === 'variable_declaration' && stmt.parent?.type === 'program';
      for (const item of stmt.namedChildren.filter(n => n.type === 'variable_declarator')) {
        const nameNode = field(item, 'name');
        const valNode = field(item, 'value');
        if (valNode) scanExprClosuresAndNodes(valNode, next, visitFn);
        if (!valNode) {
          if (nameNode?.type === 'identifier') next.set(nameNode.text, topGlobalVar ? UNKNOWN : SAFE);
        } else {
          let val = evalExpr(valNode, next);
          if (nameNode?.type === 'object_pattern' && /^(?:req|request|ctx\.request)$/.test(valNode.text)) {
            const inp = { kind: 'input', line: valNode.startPosition.row + 1 };
            const fields = new Map(['query', 'body', 'params', 'headers', 'cookies', 'files'].map(k => [k, inp]));
            val = { kind: 'object', fields };
          }
          if (nameNode?.type === 'identifier') trackRelativeAlias(nameNode.text, valNode);
          bindDestructure(
            nameNode,
            topGlobalVar && !['input', 'namespace', 'import'].includes(val.kind) ? UNKNOWN : val,
            next
          );
        }
      }
      return next;
    }

    if (stmt.type === 'expression_statement') {
      const inner = stmt.namedChild(0);
      if (!inner) return env;
      if (lang === 'js' && ['assignment_expression', 'augmented_assignment_expression'].includes(inner.type)) {
        const left = field(inner, 'left');
        const right = field(inner, 'right');
        scanExprClosuresAndNodes(inner, env, visitFn);
        if (left?.type === 'identifier') {
          const next = new Map(env);
          const rhsVal = evalExpr(right, env);
          if (inner.type === 'augmented_assignment_expression') {
            next.set(left.text, { kind: 'parts', values: [env.get(left.text) || UNKNOWN, rhsVal] });
          } else {
            trackRelativeAlias(left.text, right);
            next.set(left.text, rhsVal);
          }
          return next;
        }
        return env;
      }
      if (lang === 'python' && ['assignment', 'augmented_assignment'].includes(inner.type)) {
        const left = field(inner, 'left');
        const right = field(inner, 'right');
        scanExprClosuresAndNodes(inner, env, visitFn);
        if (left?.type === 'identifier') {
          const next = new Map(env);
          const rhsVal = evalExpr(right, env);
          next.set(left.text, inner.type === 'augmented_assignment'
            ? { kind: 'parts', values: [env.get(left.text) || UNKNOWN, rhsVal] }
            : rhsVal);
          return next;
        }
        const next = new Map(env);
        bindDestructure(left, evalExpr(right, env), next);
        return next;
      }
      scanExprClosuresAndNodes(inner, env, visitFn);
      return env;
    }

    if (lang === 'go' && ['short_var_declaration', 'assignment_statement', 'var_declaration', 'const_declaration'].includes(stmt.type)) {
      scanExprClosuresAndNodes(stmt, env, visitFn);
      const next = new Map(env);
      if (stmt.type === 'short_var_declaration' || stmt.type === 'assignment_statement') {
        const left = field(stmt, 'left')?.namedChildren || [];
        const right = field(stmt, 'right')?.namedChildren || [];
        const isPlusEq = stmt.type === 'assignment_statement' && stmt.children.some(c => !c.isNamed() && c.text === '+=');
        left.forEach((l, i) => {
          if (l.type === 'identifier' && l.text !== '_') {
            const rhs = right[i] || right[0];
            if (rhs) trackRelativeAlias(l.text, rhs);
            const rhsVal = rhs ? evalExpr(rhs, env) : UNKNOWN;
            next.set(l.text, isPlusEq ? { kind: 'parts', values: [env.get(l.text) || UNKNOWN, rhsVal] } : rhsVal);
          }
        });
      } else {
        for (const spec of stmt.namedChildren) {
          const name = field(spec, 'name')?.text;
          const val = field(spec, 'value')?.namedChild(0);
          if (name && name !== '_') next.set(name, val ? evalExpr(val, env) : SAFE);
        }
      }
      return next;
    }

    if (stmt.type === 'if_statement') {
      const init = lang === 'go' ? field(stmt, 'initializer') : null;
      const baseEnv = init ? walkStmt(init, new Map(env), visitFn) : env;
      const cond = field(stmt, 'condition');
      if (cond) scanExprClosuresAndNodes(cond, baseEnv, visitFn);
      const guards = extractGuards(cond, lang, inert, relativeOf);
      const con = field(stmt, 'consequence');
      const conExits = alwaysExits(con, lang);
      const thenStart = applyGuardMap(baseEnv, guards.whenTrue);
      const thenEnd = con ? walkStmt(con, thenStart, visitFn) : thenStart;

      // Support Python elif/else chain as well as JS/Go single alternative
      const alts = lang === 'python'
        ? stmt.namedChildren.filter(n => ['elif_clause', 'else_clause'].includes(n.type))
        : (field(stmt, 'alternative') ? [field(stmt, 'alternative')] : []);
      if (!alts.length) {
        const fallthrough = applyGuardMap(baseEnv, guards.whenFalse);
        return conExits ? fallthrough : joinEnvs(thenEnd, fallthrough);
      }

      let remaining = applyGuardMap(baseEnv, guards.whenFalse);
      const branchEnds = [];
      if (!conExits) branchEnds.push(thenEnd);
      let handledFinalElse = false;

      for (const altNode of alts) {
        if (altNode.type === 'elif_clause') {
          const eCond = field(altNode, 'condition');
          if (eCond) scanExprClosuresAndNodes(eCond, remaining, visitFn);
          const eGuards = extractGuards(eCond, lang, inert, relativeOf);
          const eCon = field(altNode, 'consequence');
          const eEnd = eCon ? walkStmt(eCon, applyGuardMap(remaining, eGuards.whenTrue), visitFn) : remaining;
          if (!alwaysExits(eCon, lang)) branchEnds.push(eEnd);
          remaining = applyGuardMap(remaining, eGuards.whenFalse);
        } else {
          const body = lang === 'python'
            ? (field(altNode, 'body') || altNode.namedChild(0))
            : (altNode.type === 'else_clause' ? altNode.namedChild(0) : altNode);
          const altExits = alwaysExits(body, lang);
          const altEnd = body ? walkStmt(body, remaining, visitFn) : remaining;
          if (!altExits) branchEnds.push(altEnd);
          handledFinalElse = true;
        }
      }
      if (!handledFinalElse) branchEnds.push(remaining);
      if (!branchEnds.length) return baseEnv;
      return branchEnds.reduce((acc, nextEnv) => joinEnvs(acc, nextEnv));
    }

    if (['for_statement', 'for_in_statement', 'while_statement'].includes(stmt.type)) {
      const body = field(stmt, 'body');
      if (!body) return env;
      let startEnv = new Map(env);
      if ((lang === 'js' && stmt.type === 'for_in_statement') || (lang === 'python' && stmt.type === 'for_statement')) {
        const left = field(stmt, 'left');
        const right = field(stmt, 'right');
        if (right) {
          scanExprClosuresAndNodes(right, env, visitFn);
          const elem = iterElemVal(evalExpr(right, env));
          if (left?.type === 'identifier') startEnv.set(left.text, elem);
          else if (left) bindDestructure(left, elem, startEnv);
        }
      }
      const pass1 = walkStmt(body, startEnv, () => {});
      const loopEnv = joinEnvs(startEnv, pass1);
      return walkStmt(body, loopEnv, visitFn);
    }

    if (lang === 'python' && stmt.type === 'with_statement') {
      const next = new Map(env);
      for (const item of stmt.descendantsOfType('with_item')) scanExprClosuresAndNodes(item, env, visitFn);
      const body = field(stmt, 'body');
      return body ? walkStmt(body, next, visitFn) : next;
    }

    if (stmt.type === 'try_statement') {
      const body = field(stmt, 'body');
      const endTry = body ? walkStmt(body, env, visitFn) : env;
      for (const handler of stmt.namedChildren.filter(n => ['catch_clause', 'except_clause', 'finally_clause'].includes(n.type))) {
        walkStmt(handler, endTry, visitFn);
      }
      return endTry;
    }

    if (['jsx_element', 'jsx_self_closing_element', 'class_declaration', 'class_definition', 'return_statement'].includes(stmt.type)) {
      scanExprClosuresAndNodes(stmt, env, visitFn);
      return env;
    }

    scanExprClosuresAndNodes(stmt, env, visitFn);
    return env;
  }

  walkBlock(root.namedChildren, initialEnv, (node, env) => {
    onNode(node, { env, eval: (n, e = env) => evalExpr(n, e) });
  });
}

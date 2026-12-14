import { UNKNOWN, SAFE, SANITIZED, field, joinValues, makeEvaluator } from './flow.mjs';

const SAFE_REGEX_GUARD_RE = /^\/\^(?:\\d\+|\\w\+|\[(?:[a-zA-Z0-9_-]|0-9|a-z|A-Z|\\w)+\][+*])\$\/[iu]?$/;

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
 * Extract abstract value narrowing guards from boolean condition expressions in JavaScript and TypeScript.
 * Returns { whenTrue: Map<var, val>, whenFalse: Map<var, val> }.
 */
export function extractGuards(condNode, lang, inert, relativeOf = new Map()) {
  const node = unwrapParens(condNode);
  const empty = { whenTrue: new Map(), whenFalse: new Map() };
  if (!node) return empty;

  if ((node.type === 'unary_expression' && node.firstChild?.text === '!')) {
    const inner = extractGuards(field(node, 'argument') || node.namedChild(0), lang, inert, relativeOf);
    return { whenTrue: inner.whenFalse, whenFalse: inner.whenTrue };
  }

  if ((lang === 'js') && node.type === 'binary_expression') {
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

  // Call-based validation predicates across languages
  if ((lang === 'js') && node.type === 'call_expression') {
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
    } else {
      relativeOf.delete(varName);
    }
  }

  function enterCallable(fnNode, outerEnv, visitFn, presetArgs = []) {
    const innerEnv = new Map(outerEnv);
    const localNames = new Set();

    const params = lang === 'js'
      ? (field(fnNode, 'parameters')?.namedChildren || [field(fnNode, 'parameter')].filter(Boolean))
      : (field(fnNode, 'parameters')?.namedChildren || []);
    const NON_TAINT_PARAM_RE = /^(?:req|res|request|response|next|ctx|context|self|cls|err|error|w|r|c|opts|options|cfg|config|app|db|conn|tx)$/;
    params.forEach((p, idx) => {
      if (!p) return;
      const pDefault = null;
      const paramDefaultVal = pDefault ? evalExpr(pDefault, outerEnv) : null;
      const defaultForName = name => presetArgs[idx] ||
        (paramDefaultVal && paramDefaultVal.kind === 'literal' ? paramDefaultVal : null) ||
        ((NON_TAINT_PARAM_RE.test(name) ? UNKNOWN : { kind: 'unknown', fromParam: true, line: p.startPosition.row + 1 }));
      if (p.type === 'identifier') {
        innerEnv.set(p.text, defaultForName(p.text));
        localNames.add(p.text);
      } else {
        if (['assignment_pattern', 'required_parameter', 'optional_parameter'].includes(p.type)) {
          scanExprClosuresAndNodes(p, innerEnv, visitFn);
        }
        const targetNode = p;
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
      }
      walkStmt(body, innerEnv, visitFn);
      // Propagate mutations to captured outer variables.
      {
        for (const assign of body.descendantsOfType(
          ['assignment_expression', 'augmented_assignment_expression']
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
        visitFn(item, next);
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

      scanExprClosuresAndNodes(inner, env, visitFn);
      return env;
    }

    if (stmt.type === 'if_statement') {
      const init = null;
      const baseEnv = init ? walkStmt(init, new Map(env), visitFn) : env;
      const cond = field(stmt, 'condition');
      if (cond) scanExprClosuresAndNodes(cond, baseEnv, visitFn);
      const guards = extractGuards(cond, lang, inert, relativeOf);
      const con = field(stmt, 'consequence');
      const conExits = alwaysExits(con, lang);
      const thenStart = applyGuardMap(baseEnv, guards.whenTrue);
      const thenEnd = con ? walkStmt(con, thenStart, visitFn) : thenStart;

      const alts = (field(stmt, 'alternative') ? [field(stmt, 'alternative')] : []);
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
          const body = (altNode.type === 'else_clause' ? altNode.namedChild(0) : altNode);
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
      if ((lang === 'js' && stmt.type === 'for_in_statement')) {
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

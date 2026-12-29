const fs = require('fs');
const source = fs.readFileSync(0, 'utf8');
const facts = [];
const add = (kind, line, symbol, detail) => facts.push({kind, line, symbol: symbol || '', detail});
const tokens = [];
let line = 1;
const re = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|[A-Za-z_$][\w$]*|\d+|=>|===|!==|&&|\|\||./g;
for (const match of source.matchAll(re)) {
  const value = match[0];
  line += (value.match(/\n/g) || []).length;
  if (!/^\s+$/.test(value) && !value.startsWith('//') && !value.startsWith('/*')) tokens.push({value, line});
}
const codeForHeuristics = source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g, ' ');
const text = codeForHeuristics.toLowerCase();
const tokenValues = tokens.map(t => t.value);
const firstLine = (needle) => { const i = text.indexOf(needle.toLowerCase()); return i < 0 ? 1 : text.slice(0, i).split('\n').length; };
const hasUseClientDirective = /^\s*(?:\/\*[\s\S]*?\*\/\s*|\/\/[^\n]*\n\s*)*['"]use client['"]\s*;?/.test(source);
if (hasUseClientDirective) {
  if (/from\s+['"][^'"]*(server|backend|\/api\/internal)/i.test(source)) add('typescript-boundary-client-imports-server', firstLine('import'), 'module', 'client module imports a server-only boundary');
  if (/\b(Date|Map|Set|BigInt|Function)\b/.test(codeForHeuristics) && /props/i.test(codeForHeuristics)) add('typescript-boundary-server-value-to-client', firstLine('props'), 'module', 'client boundary carries a non-serializable server value');
  if (/^\s*(const|let)\s+\w+\s*=\s*(create|init|connect)\w*\(/m.test(codeForHeuristics)) add('typescript-module-runtime-init-cycle', firstLine('const'), 'module', 'client module performs top-level runtime initialization');
}
for (const tok of tokens.filter(t => t.value === 'useEffect')) {
  const start = source.split('\n').slice(0, tok.line - 1).join('\n').length + (tok.line > 1 ? 1 : 0);
  const body = source.slice(start, Math.min(source.length, start + 1800));
  const l = source.slice(0, start).split('\n').length;
  if (/(addEventListener|setInterval\s*\(|subscribe\s*\(|new\s+WebSocket)/i.test(body) && !/return\s*\(\s*\)|return\s*=>|removeEventListener|clearInterval|unsubscribe/i.test(body)) add('typescript-resource-missing-cleanup', l, 'useEffect', 'effect allocates an external resource without cleanup');
  if (/fetch\s*\(/i.test(body) && !/AbortController|cancelled|canceled/i.test(body)) {
    add('typescript-async-stale-commit', l, 'useEffect', 'async effect can commit after a newer render');
    add('typescript-async-lost-cancellation', l, 'useEffect', 'fetch in effect has no AbortController cancellation');
  }
}
if (/(dangerouslySetInnerHTML|innerHTML\s*=)/.test(codeForHeuristics) && !/sanitize|DOMPurify|escapeHtml/i.test(codeForHeuristics)) add('typescript-security-raw-html-xss', firstLine('innerHTML'), 'module', 'raw HTML sink lacks a visible sanitizer');
if (/\bas\s+(any|unknown\s+as\s+[A-Za-z_$])/.test(codeForHeuristics)) add('typescript-boundary-unchecked-as-cast', firstLine(' as '), 'boundary', 'unchecked TypeScript assertion at a boundary');
if (/\b(consume|handle|process|receive)\b/i.test(codeForHeuristics) && /\b(publish|send|produce|outbox)\b/i.test(codeForHeuristics) && !/idempot|dedup|unique/i.test(codeForHeuristics)) add('distributed-consumer-idempotency-scope-gap', 1, 'distributed', 'consumer side effect has no visible idempotency scope');
if ((text.match(/\b(publish|send|save|insert|update)\b/g) || []).length >= 2 && !/compensat|saga|rollback|transaction|retry/i.test(text)) add('distributed-compensation-partial-failure-gap', 1, 'distributed', 'multiple side effects have no compensation path');
if (/(writeFileSync|fs\.writeFile|writeString)\s*\(/.test(codeForHeuristics) && !/fsync|atomic.?rename|journal/i.test(codeForHeuristics)) add('persistence-local-crash-consistency-gap', firstLine('write'), 'persistence', 'local write has no durability boundary');
function architectureFacts(path) {
  const acorn = require('internal/deps/acorn/acorn/dist/acorn');
  const extension = path.split('.').pop().toLowerCase();
  const code = ['ts', 'mts', 'cts', 'tsx'].includes(extension)
    ? require('node:module').stripTypeScriptTypes(source, {mode: 'strip'}) : source;
  const options = {ecmaVersion: 'latest', locations: true, allowHashBang: true};
  let tree;
  try { tree = acorn.parse(code, {...options, sourceType: 'module'}); }
  catch { tree = acorn.parse(code, {...options, sourceType: 'script'}); }
  const output = [];
  const parents = new Map();
  const nodes = [];
  const children = node => Object.values(node).flatMap(value => Array.isArray(value) ? value : [value])
    .filter(value => value && typeof value.type === 'string');
  const visit = (node, parent) => {
    parents.set(node, parent);
    nodes.push(node);
    for (const child of children(node)) visit(child, node);
  };
  visit(tree, null);
  const isFunction = n => n && ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(n.type);
  const owner = (node, predicate) => {
    for (let p = parents.get(node); p; p = parents.get(p)) if (predicate(p)) return p;
    return tree;
  };
  const fnFor = node => owner(node, isFunction);
  const local = node => {
    const result = [];
    const walk = n => {
      result.push(n);
      for (const c of children(n)) if (!isFunction(c) && c.type !== 'ClassDeclaration' && c.type !== 'ClassExpression') walk(c);
    };
    walk(node);
    return result;
  };
  const property = node => !node ? '' : node.type === 'Identifier' ? node.name : node.type === 'Literal' ? String(node.value) : '';
  const expr = node => {
    if (!node) return '';
    if (node.type === 'ChainExpression') return expr(node.expression);
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'ThisExpression') return 'this';
    if (node.type === 'Literal') return JSON.stringify(node.value);
    if (node.type === 'MemberExpression') {
      const root = expr(node.object);
      const key = node.computed ? expr(node.property) : JSON.stringify(property(node.property));
      return root && key ? root + '[' + key + ']' : '';
    }
    return '';
  };
  const symbol = node => {
    const fn = isFunction(node) ? node : fnFor(node);
    const parent = parents.get(fn);
    return fn.id?.name || (parent?.type === 'VariableDeclarator' ? expr(parent.id) : '')
      || (parent?.type === 'MethodDefinition' || parent?.type === 'Property' ? property(parent.key) : '') || 'module';
  };
  const addFact = (kind, node, detail) => output.push({kind: 'architecture-' + kind, file: path,
    line: node.loc.start.line, symbol: symbol(node), detail: detail.slice(0, 900)});
  const stateKey = key => ['state', 'status', 'phase', 'stage', 'lifecycle'].some(suffix => key.toLowerCase().replaceAll('_', '').endsWith(suffix));
  const state = node => node && (node.type === 'Identifier' && stateKey(node.name)
    || node.type === 'MemberExpression' && stateKey(property(node.property)));
  const constants = new Set(nodes.filter(n => n.type === 'VariableDeclaration' && n.kind === 'const')
    .flatMap(n => n.declarations).filter(n => n.id.type === 'Identifier' && n.id.name === n.id.name.toUpperCase() && n.init?.type === 'Literal')
    .map(n => n.init.value));
  const raw = node => node?.type === 'Literal' && ['string', 'number'].includes(typeof node.value)
    && !constants.has(node.value) && !(typeof node.value === 'number' && node.value >= 100 && node.value <= 599);
  const equality = node => {
    if (node?.type !== 'BinaryExpression' || !['==', '==='].includes(node.operator)) return null;
    for (const [key, value] of [[node.left, node.right], [node.right, node.left]]) {
      if (value.type === 'Literal' && typeof value.value === 'string' && expr(key) && key.type !== 'Literal') return [expr(key), value.value];
    }
    return null;
  };

  // 用词法绑定区分同名局部状态对象；不同函数参数不视为同一个对象。
  const binds = (pattern, name) => {
    if (!pattern) return false;
    if (pattern.type === 'Identifier') return pattern.name === name;
    if (pattern.type === 'RestElement') return binds(pattern.argument, name);
    if (pattern.type === 'AssignmentPattern') return binds(pattern.left, name);
    if (pattern.type === 'ArrayPattern') return pattern.elements.some(p => binds(p, name));
    if (pattern.type === 'ObjectPattern') return pattern.properties.some(p => binds(p.type === 'RestElement' ? p.argument : p.value, name));
    return false;
  };
  const binding = (node, name) => {
    for (let scope = node; scope; scope = parents.get(scope)) {
      if (isFunction(scope) && (scope.params.some(p => binds(p, name))
        || scope.type === 'FunctionExpression' && scope.id?.name === name
        || local(scope).some(n => n.type === 'VariableDeclaration' && n.kind === 'var' && n.declarations.some(d => binds(d.id, name))))) return scope.start;
      if (scope.type === 'CatchClause' && binds(scope.param, name)) return scope.start;
      const loop = scope.type === 'ForStatement' ? scope.init : ['ForInStatement', 'ForOfStatement'].includes(scope.type) ? scope.left : null;
      if (loop?.type === 'VariableDeclaration' && loop.kind !== 'var' && loop.declarations.some(d => binds(d.id, name))) return scope.start;
      if (scope.type === 'BlockStatement' || scope.type === 'Program') {
        for (const item of scope.body) {
          const statement = item.type === 'ExportNamedDeclaration' || item.type === 'ExportDefaultDeclaration' ? item.declaration : item;
          if (!statement) continue;
          if (statement.type === 'VariableDeclaration' && (statement.kind !== 'var' || scope.type === 'Program') && statement.declarations.some(d => binds(d.id, name))) return scope.start;
          if (['FunctionDeclaration', 'ClassDeclaration'].includes(statement.type) && statement.id?.name === name) return scope.start;
          if (statement.type === 'ImportDeclaration' && statement.specifiers.some(s => s.local.name === name)) return scope.start;
        }
        if (scope.type === 'Program' && local(scope).some(n => n.type === 'VariableDeclaration' && n.kind === 'var' && n.declarations.some(d => binds(d.id, name)))) return scope.start;
      }
    }
    return -1;
  };
  const stateIdentity = (node, at) => {
    let root = node;
    while (root?.type === 'MemberExpression') root = root.object;
    if (root?.type === 'ThisExpression') {
      const cls = owner(at, n => n.type === 'ClassDeclaration' || n.type === 'ClassExpression');
      if (cls === tree) return '';
      for (let scope = at; scope && scope !== cls; scope = parents.get(scope)) {
        if (isFunction(scope) && scope.type !== 'ArrowFunctionExpression' && parents.get(scope)?.type !== 'MethodDefinition') return '';
        if (['MethodDefinition', 'PropertyDefinition', 'StaticBlock'].includes(scope.type)) {
          return cls.start + ':' + (scope.static || scope.type === 'StaticBlock' ? 'static' : 'instance') + ':' + expr(node);
        }
      }
      return '';
    }
    const bound = root?.type === 'Identifier' ? binding(at, root.name) : -1;
    return bound < 0 ? '' : bound + ':' + expr(node);
  };
  for (const node of nodes) {
    if (node.type === 'BinaryExpression' && ['==', '===', '!=', '!=='].includes(node.operator)) {
      for (const [field, value] of [[node.left, node.right], [node.right, node.left]]) {
        if (state(field) && raw(value)) addFact('state-magic', value, `state comparison ${expr(field)} uses raw ${expr(value)}`);
      }
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=' && state(node.left) && raw(node.right)) {
      addFact('state-magic', node.right, `state write ${expr(node.left)} uses raw ${expr(node.right)}`);
    }
    if (node.type === 'SwitchStatement' && state(node.discriminant)) {
      for (const branch of node.cases) if (raw(branch.test)) addFact('state-magic', branch.test, `state switch ${expr(node.discriminant)} uses raw ${expr(branch.test)}`);
    }
  }

  const tableKeys = node => {
    if (node?.type === 'ObjectExpression') {
      const entries = node.properties.filter(p => p.type === 'Property' && !p.computed
        && (['Identifier', 'MemberExpression'].includes(p.value.type) || isFunction(p.value)));
      return new Set(entries.map(p => property(p.key)));
    }
    if (node?.type === 'NewExpression' && expr(node.callee) === 'Map') {
      if (!node.arguments.length) return new Set();
      if (node.arguments[0]?.type !== 'ArrayExpression') return null;
      return new Set(node.arguments[0].elements.filter(e => e?.type === 'ArrayExpression'
        && e.elements[0]?.type === 'Literal' && (isFunction(e.elements[1]) || ['Identifier', 'MemberExpression'].includes(e.elements[1]?.type)))
        .map(e => String(e.elements[0].value)));
    }
    return null;
  };
  const hasRegistry = (key, values, site) => {
    const scope = fnFor(site);
    const scoped = local(scope);
    const tables = new Map();
    const cls = owner(site, n => ['ClassDeclaration', 'ClassExpression'].includes(n.type));
    const classNodes = cls === tree ? [] : cls.body.body.flatMap(n => n.type === 'MethodDefinition' && n.kind === 'constructor' ? local(n.value) : n.type === 'PropertyDefinition' && !n.static ? [n] : []);
    const declarations = [...local(tree), ...classNodes, ...scoped];
    for (const n of declarations) {
      if (n.type === 'VariableDeclarator') {
        const keys = tableKeys(n.init);
        if (keys) tables.set(expr(n.id), {keys, at: n});
      }
      if (n.type === 'PropertyDefinition' && property(n.key)) {
        const keys = tableKeys(n.value);
        if (keys) tables.set('this[' + JSON.stringify(property(n.key)) + ']', {keys, at: n});
      }
      if (n.type === 'AssignmentExpression' && n.operator === '=') {
        const keys = tableKeys(n.right);
        if (keys) tables.set(expr(n.left), {keys, at: n});
      }
    }
    for (const n of declarations) {
      if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression' || property(n.callee.property) !== 'set') continue;
      const entry = tables.get(expr(n.callee.object));
      if (entry && stateIdentity(n.callee.object, n) === stateIdentity(n.callee.object, entry.at)
        && n.arguments[0]?.type === 'Literal' && (isFunction(n.arguments[1]) || ['Identifier', 'MemberExpression'].includes(n.arguments[1]?.type))) entry.keys.add(String(n.arguments[0].value));
    }
    const selected = n => {
      if (n?.type === 'MemberExpression' && n.computed && expr(n.property) === key) return n.object;
      if (n?.type === 'CallExpression' && n.callee.type === 'MemberExpression' && property(n.callee.property) === 'get' && expr(n.arguments[0]) === key) return n.callee.object;
      if (n?.type === 'MemberExpression' && !n.computed) return selected(n.object);
      if (n?.type === 'ChainExpression') return selected(n.expression);
      return null;
    };
    const used = table => {
      const entry = tables.get(expr(table));
      if (!entry || !values.every(v => entry.keys.has(v))) return false;
      const identity = stateIdentity(table, site);
      return identity && identity === stateIdentity(table, entry.at);
    };
    for (const n of scoped) {
      if (n.type !== 'CallExpression') continue;
      const table = selected(n.callee);
      if (table && used(table)) return true;
      if (n.callee.type === 'Identifier') {
        const decl = scoped.find(d => d.type === 'VariableDeclarator' && expr(d.id) === expr(n.callee));
        const from = selected(decl?.init);
        if (from && used(from)) return true;
      }
    }
    return false;
  };
  const groups = new Map();
  for (const node of nodes) {
    let key = '', values = [];
    if (node.type === 'SwitchStatement') {
      key = expr(node.discriminant);
      values = node.cases.filter(c => c.test?.type === 'Literal' && typeof c.test.value === 'string').map(c => c.test.value);
    } else if (node.type === 'IfStatement') {
      if (parents.get(node)?.type === 'IfStatement' && parents.get(node).alternate === node) continue;
      const pairs = [];
      for (let branch = node; branch?.type === 'IfStatement'; branch = branch.alternate) {
        const pair = equality(branch.test);
        if (!pair) { pairs.length = 0; break; }
        pairs.push(pair);
      }
      if (pairs.length && pairs.every(p => p[0] === pairs[0][0])) {
        key = pairs[0][0]; values = pairs.map(p => p[1]);
      }
    }
    values = [...new Set(values)].sort();
    if (!key || values.length < 2 || hasRegistry(key, values, node)) continue;
    const groupKey = JSON.stringify([key, values]);
    if (!groups.has(groupKey)) groups.set(groupKey, {key, values, sites: []});
    groups.get(groupKey).sites.push(node);
  }
  for (const {key, values, sites} of groups.values()) {
    if (sites.length >= 3) addFact('factory-registry-gap', sites[0], `${sites.length} independent dispatch sites on ${key} with cases ${JSON.stringify(values.slice(0, 8))}; lines ${sites.map(n => n.loc.start.line).slice(0, 12)}`);
  }

  const paths = [];
  const role = label => ['retry', 'live', 'replay', 'redrive', 'resubmit'].includes(String(label).toLowerCase()) ? String(label).toLowerCase() : '';
  const record = (selector, label, anchor, body, namedFunction = null, precondition = null) => {
    if (!role(label)) return;
    const statements = body?.type === 'BlockStatement' ? body.body : Array.isArray(body) ? body : [body];
    const writes = new Map();
    for (const statement of statements.filter(Boolean)) {
      const n = statement.type === 'ExpressionStatement' ? statement.expression : null;
      if (n?.type === 'AssignmentExpression' && n.operator === '=' && state(n.left) && expr(n.right)) {
        const target = stateIdentity(n.left, n);
        if (target && (!precondition || target === precondition.target)) {
          if (!writes.has(target)) writes.set(target, []);
          writes.get(target).push(expr(n.right));
        }
      }
      if (['ReturnStatement', 'ThrowStatement', 'BreakStatement', 'ContinueStatement'].includes(statement.type)) break;
    }
    const guards = new Set();
    if (precondition) {
      guards.add(precondition.target + ':===:' + precondition.value);
    } else if (namedFunction) {
      for (const n of namedFunction.body.body) {
        if (n.type === 'ExpressionStatement' && n.expression.type === 'AssignmentExpression' && state(n.expression.left)) break;
        if (n.type !== 'IfStatement' || n.test.type !== 'BinaryExpression' || !['==', '===', '!=', '!=='].includes(n.test.operator)) continue;
        const guarded = n.consequent.type === 'BlockStatement' ? n.consequent.body : [n.consequent];
        if (!['ReturnStatement', 'ThrowStatement'].includes(guarded.at(-1)?.type)) continue;
        // 只有显式状态前置检查可以把两个命名函数放进同一比较上下文。
        for (const [field, value] of [[n.test.left, n.test.right], [n.test.right, n.test.left]]) {
          const target = stateIdentity(field, n);
          if (state(field) && target && expr(value)) guards.add(target + ':' + n.test.operator + ':' + expr(value));
        }
      }
    }
    paths.push({selector, role: role(label), anchor, writes, fn: namedFunction || fnFor(anchor), guards, named: Boolean(namedFunction)});
  };
  for (const node of nodes) {
    if (node.type === 'IfStatement') {
      const pair = equality(node.test);
      if (pair) record(pair[0], pair[1], node, node.consequent);
    }
    if (node.type === 'SwitchStatement') {
      for (const branch of node.cases) {
        // 不把 fallthrough 或条件内的写入当作确定转换序列。
        const last = branch.consequent.at(-1);
        if (branch.test?.type === 'Literal' && ['BreakStatement', 'ReturnStatement', 'ThrowStatement'].includes(last?.type)) record(expr(node.discriminant), branch.test.value, branch, branch.consequent);
      }
    }
    if (isFunction(node) && node.body.type === 'BlockStatement') {
      const parent = parents.get(node);
      const name = (node.id?.name || (parent?.type === 'VariableDeclarator' ? expr(parent.id) : property(parent?.key))).toLowerCase();
      const label = ['replay', 'redrive', 'resubmit', 'retry', 'live'].find(word => name.includes(word));
      if (label) {
        record('shared state precondition', label, node, node.body, node);
        const positive = node.body.body.filter(n => n.type === 'IfStatement' && n.consequent.type === 'BlockStatement'
          && equality(n.test) && [n.test.left, n.test.right].some(state));
        if (positive.length === 1) {
          const guard = positive[0];
          for (const [field, value] of [[guard.test.left, guard.test.right], [guard.test.right, guard.test.left]]) {
            const target = stateIdentity(field, guard);
            if (state(field) && target && (field.type !== 'MemberExpression' || !field.computed || field.property.type === 'Literal')
              && value.type === 'Literal' && typeof value.value === 'string') {
              record('shared positive state precondition', label, guard, guard.consequent, node, {target, value: expr(value)});
            }
          }
        }
      }
    }
  }
  for (let i = 0; i < paths.length; i++) for (const b of paths.slice(i + 1)) {
    const a = paths[i];
    if (a.selector !== b.selector || ['retry', 'live'].includes(a.role) === ['retry', 'live'].includes(b.role)) continue;
    if (a.named || b.named) {
      if (!a.named || !b.named || a.fn === b.fn) continue;
    } else if (a.fn !== b.fn) continue;
    for (const [target, left] of a.writes) {
      const right = b.writes.get(target);
      if (!right?.length || left.at(-1) !== right.at(-1)) continue;
      if (a.named || b.named) {
        const leftGuards = [...a.guards].filter(guard => guard.startsWith(target + ':'));
        const rightGuards = [...b.guards].filter(guard => guard.startsWith(target + ':'));
        if (!leftGuards.length || leftGuards.length !== rightGuards.length || !leftGuards.every(guard => b.guards.has(guard))) continue;
        const required = new Set(), excluded = new Set();
        for (const guard of leftGuards) {
          const [operator, ...value] = guard.slice(target.length + 1).split(':');
          const equal = a.selector === 'shared positive state precondition' || ['!=', '!=='].includes(operator);
          (equal ? required : excluded).add(value.join(':'));
        }
        if (required.size > 1 || [...required].some(value => excluded.has(value))) continue;
      }
      if ((left.length > 1 && right.length === 1 && left.some(value => value !== left.at(-1)))
        || (right.length > 1 && left.length === 1 && right.some(value => value !== right.at(-1)))) {
        const missing = left.length > right.length ? b : a;
        addFact('transition-asymmetry', missing.anchor, `${a.selector} paths ${a.role}/${b.role} write the same ${target.split(':').slice(1).join(':')} terminal state but omit intermediate writes: ${JSON.stringify(left)} versus ${JSON.stringify(right)}`);
      }
    }
  }

  const corePath = path.toLowerCase().replaceAll('\\', '/').split('/').some(p => ['domain', 'core', 'ui', 'webui', 'controllers', 'components', 'views', 'pages', 'frontend'].includes(p))
    || tree.body.some(n => n.type === 'ExpressionStatement' && n.directive === 'use client');
  const imports = new Map();
  for (const n of nodes) {
    if (n.type === 'ImportDeclaration') for (const spec of n.specifiers) imports.set(spec.local.name, {module: String(n.source.value), at: n});
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init?.type === 'CallExpression' && expr(n.init.callee) === 'require' && n.init.arguments[0]?.type === 'Literal') imports.set(n.id.name, {module: String(n.init.arguments[0].value), at: n});
  }
  const infrastructure = module => ['axios', 'http', 'https', 'node:http', 'node:https', 'fs', 'node:fs', 'pg', 'mysql', 'mysql2', 'better-sqlite3', 'undici'].includes(module)
    || module.split('/').some(part => ['infrastructure', 'infra', 'adapters', 'storage', 'persistence'].includes(part));
  for (const n of nodes) {
    if (n.type !== 'VariableDeclarator' || n.id.type !== 'Identifier' || !['CallExpression', 'NewExpression'].includes(n.init?.type)) continue;
    let root = n.init.callee;
    while (root?.type === 'MemberExpression') root = root.object;
    const imported = root?.type === 'Identifier' ? imports.get(root.name) : null;
    if (imported && binding(n, root.name) === binding(imported.at, root.name)) imports.set(n.id.name, {module: imported.module, at: n});
  }
  for (const n of nodes) {
    if (!['CallExpression', 'NewExpression'].includes(n.type)) continue;
    const cls = owner(n, node => ['ClassDeclaration', 'ClassExpression'].includes(node.type));
    const className = cls.id?.name?.toLowerCase() || '';
    if (!corePath && !['domain', 'controller'].some(word => className.includes(word))) continue;
    let root = n.callee;
    const members = [];
    while (root?.type === 'MemberExpression') { members.unshift(property(root.property)); root = root.object; }
    const target = root?.type === 'Identifier' ? root.name : '';
    const imported = imports.get(target);
    const native = ['fetch', 'XMLHttpRequest', 'localStorage', 'indexedDB'];
    if ((native.includes(target) && binding(n, target) === -1)
      || (['window', 'globalThis'].includes(target) && binding(n, target) === -1 && native.includes(members[0]))
      || (imported && binding(n, target) === binding(imported.at, target) && infrastructure(imported.module))) {
      addFact('native-cross-layer', n, `core declaration directly uses concrete HTTP/storage dependency ${expr(n.callee)}${imported ? ' from ' + imported.module : ''}`);
    }
  }
  return output;
}

if (process.argv[1]) {
  try { facts.push(...architectureFacts(process.argv[1])); }
  catch (error) { process.stderr.write('architecture AST unavailable: ' + error.message + '\n'); }
}
console.log(JSON.stringify({runtime: 'node-' + process.version, facts}));

import ast
import json
import sys


def has_any_type_annotation(tree):
    def contains_any(ann):
        if ann is None:
            return False
        return any(isinstance(n, ast.Name) and n.id == "Any" for n in ast.walk(ann))

    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and contains_any(node.annotation):
            return True
        if isinstance(node, ast.arg) and contains_any(node.annotation):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and contains_any(node.returns):
            return True
    return False


def architecture_facts(tree, path, parents):
    facts = []
    functions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)

    def name(node):
        return ast.unparse(node) if node is not None else ""

    def owner(node, kinds):
        node = parents.get(node)
        while node is not None and not isinstance(node, kinds):
            node = parents.get(node)
        return node

    def local_nodes(node):
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, functions + (ast.ClassDef,)):
                yield from local_nodes(child)

    def add(kind, node, detail, methods=None):
        fn = node if isinstance(node, functions) else owner(node, functions)
        cls = node if isinstance(node, ast.ClassDef) else owner(node, (ast.ClassDef,))
        symbol = ".".join(x.name for x in (cls, fn) if x is not None and hasattr(x, "name"))
        fact = {"kind": "architecture-" + kind, "file": path, "line": node.lineno,
                "symbol": symbol or getattr(node, "name", "module"), "detail": detail[:900]}
        if methods is not None:
            fact["methods"] = methods
        facts.append(fact)

    def state_key(value):
        text = value.lower().replace("_", "")
        return any(text.endswith(x) for x in ("state", "status", "phase", "stage", "lifecycle"))

    def state(node):
        if isinstance(node, ast.Attribute):
            return state_key(node.attr)
        if isinstance(node, ast.Name):
            return state_key(node.id)
        return (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str) and state_key(node.slice.value))

    constants = {n.value.value for n in ast.walk(tree) if isinstance(n, (ast.Assign, ast.AnnAssign))
                 and isinstance(n.value, ast.Constant) and isinstance(n.value.value, (str, int))
                 and any(isinstance(t, ast.Name) and t.id.isupper()
                         for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))}

    def raw(node):
        return (isinstance(node, ast.Constant) and type(node.value) in (str, int)
                and node.value not in constants
                and not (type(node.value) is int and 100 <= node.value <= 599))

    norm_path = "/" + path.lower().replace("\\", "/")
    boundary_path = any(x in norm_path for x in ("/adapter", "/repository", "/repositories"))
    core_path = any(x in norm_path for x in ("/domain/", "/core/", "/controller", "/ui/"))
    imports = {}
    scopes = functions + (ast.ClassDef, ast.Module)
    for node in ast.walk(tree):
        scope = owner(node, scopes)
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.setdefault(scope, {})[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports.setdefault(scope, {})[alias.asname or alias.name] = (node.module or "") + "." + alias.name

    local_names = {}
    for fn in (n for n in ast.walk(tree) if isinstance(n, functions)):
        names = {arg.arg for arg in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
        names.update(arg.arg for arg in (fn.args.vararg, fn.args.kwarg) if arg is not None)
        for node in local_nodes(fn):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)
        local_names[fn] = names

    def resolved(node):
        if isinstance(node, ast.Name):
            scope = owner(node, scopes)
            while scope is not None:
                if node.id in imports.get(scope, {}):
                    return imports[scope][node.id]
                if node.id in local_names.get(scope, set()):
                    return ""
                scope = owner(scope, scopes)
            return ""
        if isinstance(node, ast.Attribute):
            root = resolved(node.value)
            return root + "." + node.attr if root else ""
        return ""

    concrete = ("requests", "httpx", "urllib.request", "sqlite3", "psycopg", "pymysql", "sqlalchemy")
    for node in ast.walk(tree):
        cls = owner(node, (ast.ClassDef,))
        context = cls.name.lower() if cls is not None else ""
        boundary = boundary_path or any(x in context for x in ("adapter", "repository"))
        if isinstance(node, ast.ClassDef):
            bases = {resolved(b.value if isinstance(b, ast.Subscript) else b).split(".")[-1] for b in node.bases}
            if bases & {"Protocol", "ABC"}:
                methods = []
                for method in node.body:
                    if not isinstance(method, functions[:2]):
                        continue
                    explicit = any(resolved(d).split(".")[-1] == "abstractmethod" for d in method.decorator_list)
                    body = [statement for statement in method.body if not (isinstance(statement, ast.Expr)
                            and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str))]
                    stub = bool(body) and all(isinstance(statement, ast.Pass) or (isinstance(statement, ast.Expr)
                                             and isinstance(statement.value, ast.Constant) and statement.value.value is Ellipsis)
                                             for statement in body)
                    if explicit or "Protocol" in bases and stub:
                        methods.append(method)
                if methods:
                    add("native-interface-bloat", node, f"explicit abstract contract {node.name} declares {len(methods)} methods", len(methods))
        if boundary and isinstance(node, ast.Compare):
            for left, op, right in zip([node.left] + node.comparators, node.ops, node.comparators):
                if isinstance(op, (ast.Eq, ast.NotEq)):
                    for field, value in ((left, right), (right, left)):
                        if state(field) and raw(value):
                            add("state-magic", value, f"state comparison {name(field)} uses raw {name(value)}")
        if boundary and isinstance(node, (ast.Assign, ast.AnnAssign)) and raw(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if state(target):
                    add("state-magic", node.value, f"state write {name(target)} uses raw {name(node.value)}")
        if boundary and isinstance(node, ast.Match) and state(node.subject):
            for case in node.cases:
                for pattern in ast.walk(case.pattern):
                    if isinstance(pattern, ast.MatchValue) and raw(pattern.value):
                        add("state-magic", pattern.value, f"state match {name(node.subject)} uses raw {name(pattern.value)}")
        if isinstance(node, ast.Call) and (core_path or any(x in context for x in ("domain", "controller"))):
            target = resolved(node.func)
            if any(target == x or target.startswith(x + ".") for x in concrete) or any(x in target.split(".") for x in ("infrastructure", "adapters")):
                add("native-cross-layer", node, f"core declaration directly calls concrete dependency {target}")

    # 同一函数返回同一业务状态键的多个裸值，覆盖无类的边界适配器。
    if boundary_path:
        for fn in (n for n in ast.walk(tree) if isinstance(n, functions[:2])):
            returned = {}
            for node in local_nodes(fn):
                if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
                    for key, value in zip(node.value.keys, node.value.values):
                        if isinstance(key, ast.Constant) and isinstance(key.value, str) and state_key(key.value) and raw(value):
                            returned.setdefault(key.value, []).append(value)
            for key, values in returned.items():
                if len({v.value for v in values}) >= 2:
                    add("state-magic", values[0], f"function {fn.name} returns raw states for {key}: " + ", ".join(sorted({repr(v.value) for v in values})[:8]))

    def equality(test):
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
            for key, value in ((test.left, test.comparators[0]), (test.comparators[0], test.left)):
                if isinstance(value, ast.Constant) and isinstance(value.value, str) and isinstance(key, (ast.Name, ast.Attribute, ast.Subscript)):
                    return name(key), value.value
        return None

    sites = []
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            parent = parents.get(node)
            if isinstance(parent, ast.If) and parent.orelse == [node]:
                continue
            pairs = []
            current = node
            while isinstance(current, ast.If):
                pair = equality(current.test)
                if not pair:
                    pairs = []
                    break
                pairs.append(pair)
                current = current.orelse[0] if len(current.orelse) == 1 else None
            if pairs and len({p[0] for p in pairs}) == 1:
                sites.append((pairs[0][0], frozenset(p[1] for p in pairs), node))
        elif isinstance(node, ast.Match):
            values = [p.value.value for c in node.cases for p in ast.walk(c.pattern)
                      if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant) and isinstance(p.value.value, str)]
            if values:
                sites.append((name(node.subject), frozenset(values), node))

    def has_registry(key, values, site):
        fn = owner(site, functions)
        scope = list(local_nodes(fn)) if fn is not None else list(local_nodes(tree))
        cls = owner(site, (ast.ClassDef,))
        constructors = [m for m in cls.body if isinstance(m, functions[:2]) and m.name == "__init__"] if cls else []
        declarations = list(tree.body) + [n for constructor in constructors for n in local_nodes(constructor)
                                          if isinstance(n, ast.Assign) and all(isinstance(t, ast.Attribute) for t in n.targets)] + scope
        tables = {}
        for decl in declarations:
            if isinstance(decl, ast.Assign):
                for target in decl.targets:
                    tables.pop(name(target), None)
            if isinstance(decl, ast.Assign) and isinstance(decl.value, ast.Dict):
                keys = {k.value for k in decl.value.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
                if values <= keys and all(isinstance(v, (ast.Name, ast.Attribute, ast.Lambda)) for v in decl.value.values):
                    for target in decl.targets:
                        tables[name(target)] = True
        def selected_table(selected):
            if isinstance(selected, ast.Attribute):
                return selected_table(selected.value)
            if isinstance(selected, ast.Subscript) and name(selected.value) in tables and name(selected.slice) == key:
                return True
            return (isinstance(selected, ast.Call) and isinstance(selected.func, ast.Attribute)
                    and selected.func.attr == "get" and name(selected.func.value) in tables
                    and bool(selected.args) and name(selected.args[0]) == key)

        selected_names = {name(t) for n in scope if isinstance(n, ast.Assign) and selected_table(n.value) for t in n.targets}
        for call in (n for n in scope if isinstance(n, ast.Call)):
            selected = call.func
            if selected_table(selected) or name(selected) in selected_names:
                return True
        return False

    groups = {}
    for key, values, node in sites:
        if len(values) >= 2 and not has_registry(key, values, node):
            groups.setdefault((key, values), []).append(node)
    for (key, values), nodes in groups.items():
        if len(nodes) >= 3:
            nodes.sort(key=lambda n: n.lineno)
            add("factory-registry-gap", nodes[0], f"{len(nodes)} independent dispatch sites on {key} with cases {sorted(values)[:8]}; lines {[n.lineno for n in nodes][:12]}")

    # 只比较同一函数内、同一选择器的两条显式路径和有序状态写入。
    for fn in (n for n in ast.walk(tree) if isinstance(n, functions[:2])):
        paths = []
        for node in local_nodes(fn):
            if isinstance(node, ast.If):
                pair = equality(node.test)
                if pair:
                    paths.append((pair, node, node.body))
            elif isinstance(node, ast.Match):
                for case in node.cases:
                    if isinstance(case.pattern, ast.MatchValue) and isinstance(case.pattern.value, ast.Constant):
                        paths.append(((name(node.subject), case.pattern.value.value), case.pattern, case.body))
        records = []
        for (key, label), anchor, body in paths:
            role = str(label).lower()
            if role not in {"retry", "live", "replay", "redrive", "resubmit"}:
                continue
            writes = {}
            for statement in body:
                if isinstance(statement, (ast.Assign, ast.AnnAssign)) and isinstance(statement.value, (ast.Constant, ast.Name, ast.Attribute)):
                    for target in (statement.targets if isinstance(statement, ast.Assign) else [statement.target]):
                        if state(target):
                            writes.setdefault(name(target), []).append(name(statement.value))
                if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                    break
            records.append((key, role, anchor, writes))
        for i, (key, role, anchor, writes) in enumerate(records):
            for other_key, other_role, other_anchor, other_writes in records[i + 1:]:
                if key != other_key or (role in {"retry", "live"}) == (other_role in {"retry", "live"}):
                    continue
                for target in writes.keys() & other_writes.keys():
                    a, b = writes[target], other_writes[target]
                    if a and b and a[-1] == b[-1] and (len(set(a)) > 1 and b == [a[-1]] or len(set(b)) > 1 and a == [b[-1]]):
                        missing = other_anchor if len(a) > len(b) else anchor
                        add("transition-asymmetry", missing, f"{key} paths {role}/{other_role} write {target} to the same terminal state but omit intermediate writes: {a} versus {b}")
    return facts


MAX_SOURCE_BYTES = 16 * 1024 * 1024


def main():
    source = sys.stdin.read(MAX_SOURCE_BYTES + 1)
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"stdin exceeds max source limit of {MAX_SOURCE_BYTES} bytes")
    tree = ast.parse(source)
    async_names = {n.name for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)}
    facts = []

    def add(kind, node, symbol="", detail="AST fact"):
        facts.append({"kind": kind, "symbol": symbol, "line": getattr(node, "lineno", 1), "detail": detail})

    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            parent = parents.get(node)
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add("python-module-runtime-import-cycle", node, parent.name, "import nested inside a function")
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        body_nodes = list(ast.walk(node))
        names = {n.id for n in body_nodes if isinstance(n, ast.Name)}
        calls = [n for n in body_nodes if isinstance(n, ast.Call)]
        blocking = False
        for call in calls:
            if isinstance(call.func, ast.Attribute):
                owner = call.func.value.id if isinstance(call.func.value, ast.Name) else ""
                if (owner, call.func.attr) in {("time", "sleep"), ("subprocess", "run"), ("subprocess", "Popen"), ("requests", "get"), ("requests", "post"), ("httpx", "get"), ("httpx", "post")}:
                    blocking = True
            elif isinstance(call.func, ast.Name) and call.func.id == "open":
                blocking = True
        if blocking and not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in {"to_thread", "run_in_executor"} for n in body_nodes):
            add("python-event-loop-blocking-call", node, node.name, "async function contains synchronous blocking I/O")
        if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in async_names and not isinstance(parents.get(n), ast.Await) for n in body_nodes):
            add("python-event-loop-unawaited-coroutine", node, node.name, "coroutine call is not awaited")
        for handler in (n for n in body_nodes if isinstance(n, ast.ExceptHandler)):
            typ = ast.unparse(handler.type).lower() if handler.type else ""
            if "cancellederror" in typ and not any(isinstance(n, ast.Raise) for n in ast.walk(handler)):
                add("python-event-loop-cancel-swallowed", handler, node.name, "CancelledError is swallowed without re-raising")
        awaits = [n.lineno for n in body_nodes if isinstance(n, ast.Await)]
        if awaits:
            for name in {n.id for n in body_nodes if isinstance(n, ast.Name)}:
                writes = [n.lineno for n in body_nodes if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
                if any(line < min(awaits) for line in writes) and any(line > min(awaits) for line in writes):
                    add("python-shared-state-cross-await-race", node, name, "state is written on both sides of await")

    text = source.lower()
    resource_names = {"Pool", "Client", "Session"}

    def is_resource_call(value):
        if not isinstance(value, ast.Call):
            return False
        if isinstance(value.func, ast.Name):
            if value.func.id == "Pool":
                return False
            return value.func.id in resource_names
        if isinstance(value.func, ast.Attribute):
            owner = value.func.value.id.lower() if isinstance(value.func.value, ast.Name) else ""
            if value.func.attr == "Pool" and owner in {"mp", "multiprocessing"}:
                return False
            return value.func.attr in {"Pool", "ClientSession", "AsyncClient", "Session"}
        return False

    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            value = getattr(node, "value", None)
            if is_resource_call(value) and not any(x in text for x in ("lifespan", "startup", "shutdown")):
                add("python-resource-unowned-global", node, "module", "module-level pool/client has no visible lifecycle owner")
    for node in ast.walk(tree):
        if is_resource_call(node):
            parent = parents.get(node)
            while parent and not isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                parent = parents.get(parent)
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                add("python-resource-per-request-pool", node, parent.name, "request path constructs a pool/client")
    if "multiprocessing" in text and any(is_resource_call(n) for n in ast.walk(tree)):
        add("python-resource-fork-unsafe-pool", tree, "module", "global pool/client is combined with multiprocessing")
    if "asyncio.run(" in text and (any(is_resource_call(n) for n in ast.walk(tree)) or any(isinstance(n, ast.Name) and n.id == "Lock" for n in ast.walk(tree))):
        add("python-resource-cross-loop-reuse", tree, "module", "async resource is reused across asyncio.run loops")
    if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "cast" and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id == "Any" for n in ast.walk(tree)) or has_any_type_annotation(tree):
        add("python-boundary-unvalidated-cast-any", tree, "boundary", "boundary uses Any/cast without validation")
    if any(word in text for word in ("consume", "handle", "process", "receive")) and any(word in text for word in ("publish", "send", "produce", "outbox")) and not any(word in text for word in ("idempot", "dedup", "unique")):
        add("distributed-consumer-idempotency-scope-gap", tree, "distributed", "consumer side effect has no visible idempotency scope")
    if text.count("publish") + text.count("send") + text.count("save") >= 2 and not any(word in text for word in ("compensat", "saga", "rollback", "transaction", "retry")):
        add("distributed-compensation-partial-failure-gap", tree, "distributed", "multiple side effects have no compensation path")
    if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in {"write", "write_text"} for n in ast.walk(tree)) and not any(word in text for word in ("fsync", "atomic", "journal")):
        add("persistence-local-crash-consistency-gap", tree, "persistence", "local write has no durability boundary")
    if len(sys.argv) > 1:
        try:
            facts.extend(architecture_facts(tree, sys.argv[1], parents))
        except (ValueError, TypeError, AttributeError, RecursionError) as error:
            print("architecture AST unavailable: " + str(error), file=sys.stderr)
    runtime = "python3.11-ast" if sys.version_info[:2] == (3, 11) else "python3-fallback-ast-" + sys.version.split()[0]
    print(json.dumps({"runtime": runtime, "facts": facts}))


if __name__ == "__main__":
    main()

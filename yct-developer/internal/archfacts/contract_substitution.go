package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

// ContractSubstitution records one assembly path in the selected production view.
type ContractSubstitution struct {
	Entry, Port, Implementation BoundaryEntity
	Injection                   FieldInjection
	Anchors                     []Anchor
	Invocation, Panic           Anchor
	Writer                      *WriterPostcondition
	Reason                      string
}

type fieldForward struct {
	use    InterfaceConsumerCall
	field  *types.Var
	method *types.Func
}

type contractAssembly struct {
	call    callSource
	ctor    functionSource
	field   *types.Var
	binding FieldInjection
}

func productionMain(src functionSource) bool {
	return src.pkg.Name == "main" && src.fn.Name() == "main" && src.fn.Signature().Recv() == nil
}

func contractSubstitutions(root string, calls []callSource, functions map[string]functionSource, forwards map[*ast.CallExpr]fieldForward, assemblies []contractAssembly) []ContractSubstitution {
	if len(assemblies) == 0 {
		return nil
	}
	direct := directCallIndex(calls)
	out := make([]ContractSubstitution, len(assemblies))
	byEntry := make(map[*types.Func]map[*ast.CallExpr][]int)
	for i, assembly := range assemblies {
		src := assembly.call.source
		if byEntry[src.fn] == nil {
			byEntry[src.fn] = make(map[*ast.CallExpr][]int)
		}
		index := byEntry[src.fn]
		index[assembly.call.expr] = append(index[assembly.call.expr], i)
		out[i] = ContractSubstitution{
			Entry: boundaryFunction(src), Injection: assembly.binding,
			Anchors: assembly.binding.Anchors, Reason: "unproven_production_instance_call",
		}
	}
	for _, src := range orderedFunctions(functions) {
		index := byEntry[src.fn]
		if len(index) == 0 || !linearEntry(src) {
			continue
		}
		entry := contractEntry{root, src, direct, functions, forwards}
		entry.trace(index, assemblies, out)
	}
	return out
}

type contractEntry struct {
	root      string
	src       functionSource
	direct    map[*ast.CallExpr]callSource
	functions map[string]functionSource
	forwards  map[*ast.CallExpr]fieldForward
}

type contractTraceRun struct {
	entry      contractEntry
	uses       map[*types.Var]int
	index      map[*ast.CallExpr][]int
	assemblies []contractAssembly
	out        []ContractSubstitution
	producers  map[*types.Var][]Anchor
	instances  map[*types.Var][]int
}

func (e contractEntry) trace(index map[*ast.CallExpr][]int, assemblies []contractAssembly, out []ContractSubstitution) {
	run := &contractTraceRun{
		entry:      e,
		uses:       countFuncVarUses(e.src),
		index:      index,
		assemblies: assemblies,
		out:        out,
		producers:  make(map[*types.Var][]Anchor),
		instances:  make(map[*types.Var][]int),
	}
	for _, stmt := range e.src.decl.Body.List {
		if !run.traceStatement(stmt) {
			return
		}
	}
}

func countFuncVarUses(src functionSource) map[*types.Var]int {
	info := src.pkg.TypesInfo
	uses := make(map[*types.Var]int)
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok {
			if variable, ok := info.Uses[id].(*types.Var); ok {
				uses[variable]++
			}
		}
		return true
	})
	return uses
}

func (r *contractTraceRun) traceStatement(stmt ast.Stmt) bool {
	local, expr := mainStatement(r.entry.src, stmt)
	if expr == nil {
		return false
	}
	if produced := r.entry.producer(expr); len(produced) != 0 {
		if local != nil {
			r.producers[local] = produced
		}
		return true
	}
	if r.entry.src.pkg.TypesInfo.Types[expr].Value != nil || identObject(r.entry.src, expr) != nil {
		return true
	}
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	return r.traceCallExpr(call, local)
}

func (r *contractTraceRun) traceCallExpr(call *ast.CallExpr, local *types.Var) bool {
	if indices := r.index[call]; len(indices) != 0 {
		if !r.entry.assemble(indices, r.assemblies, r.out, r.producers) {
			return false
		}
		if local != nil && r.uses[local] == 1 {
			r.instances[local] = indices
		}
		return true
	}
	selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	receiver, _ := identObject(r.entry.src, selector.X).(*types.Var)
	return r.entry.invoke(call, r.instances[receiver], r.assemblies, r.out)
}

func mainStatement(src functionSource, stmt ast.Stmt) (*types.Var, ast.Expr) {
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		return nil, s.X
	case *ast.DeclStmt:
		return declMainStatement(src, s)
	case *ast.AssignStmt:
		return assignMainStatement(src, s)
	}
	return nil, nil
}

func declMainStatement(src functionSource, s *ast.DeclStmt) (*types.Var, ast.Expr) {
	group, ok := s.Decl.(*ast.GenDecl)
	if !ok || group.Tok != token.VAR || len(group.Specs) != 1 {
		return nil, nil
	}
	spec, okSpec := group.Specs[0].(*ast.ValueSpec)
	if !okSpec || len(spec.Names) != 1 || len(spec.Values) != 1 {
		return nil, nil
	}
	local, _ := src.pkg.TypesInfo.Defs[spec.Names[0]].(*types.Var)
	return local, spec.Values[0]
}

func assignMainStatement(src functionSource, s *ast.AssignStmt) (*types.Var, ast.Expr) {
	if len(s.Lhs) != 1 || len(s.Rhs) != 1 {
		return nil, nil
	}
	lhs, ok := s.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, nil
	}
	if lhs.Name == "_" {
		return nil, s.Rhs[0]
	}
	if s.Tok == token.DEFINE {
		local, _ := src.pkg.TypesInfo.Defs[lhs].(*types.Var)
		return local, s.Rhs[0]
	}
	return nil, nil
}

func (e contractEntry) assemble(indices []int, assemblies []contractAssembly, out []ContractSubstitution, locals map[*types.Var][]Anchor) bool {
	for _, i := range indices {
		assembly := assemblies[i]
		arg := assembly.binding.argument
		produced := e.producer(arg)
		if v, ok := identObject(e.src, arg).(*types.Var); ok && stableVariable(e.src, v) {
			produced = locals[v]
		}
		if len(produced) == 0 {
			out[i].Reason = "unproven_concrete_producer"
			return false
		}
		// 只跨过一个实参和一个字段初始化。两者之外的求值路径仍然未知。
		results := expressionResults(e.src.pkg.TypesInfo.TypeOf(assembly.call.expr))
		if len(results) != 1 || len(assembly.call.expr.Args) != 1 {
			return false
		}
		literal := returnedStructLiteral(assembly.ctor, 0, results[0], objectType(results[0]))
		if literal == nil || len(literal.Elts) != 1 {
			return false
		}
		out[i].Anchors = append(append([]Anchor{}, out[i].Anchors...), produced...)
		out[i].Anchors = append(out[i].Anchors, assembly.ctor.at)
	}
	return true
}

func (e contractEntry) producer(expr ast.Expr) []Anchor {
	at := exprAnchor(e.root, e.src, expr)
	switch value := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		return e.producerCallAnchors(value, at)
	case *ast.UnaryExpr:
		if value.Op == token.AND && len(e.producer(value.X)) != 0 {
			return []Anchor{at}
		}
	case *ast.CompositeLit:
		if typ := e.src.pkg.TypesInfo.TypeOf(value); typ != nil {
			if _, ok := typ.Underlying().(*types.Struct); ok && len(value.Elts) == 0 {
				return []Anchor{at}
			}
		}
	}
	return nil
}

func (e contractEntry) producerCallAnchors(value *ast.CallExpr, at Anchor) []Anchor {
	call := e.direct[value]
	decl := e.functions[call.To]
	if call.Kind != "direct" || decl.fn == nil || decl.fn != call.fn.Origin() || len(value.Args) != 0 {
		return nil
	}
	result := e.src.pkg.TypesInfo.TypeOf(value)
	owner := objectType(result)
	if owner == nil {
		return nil
	}
	if literal := returnedStructLiteral(decl, 0, result, owner); literal != nil && len(literal.Elts) == 0 {
		return []Anchor{at, decl.at, exprAnchor(e.root, decl, literal)}
	}
	return nil
}

func (e contractEntry) invoke(expr *ast.CallExpr, indices []int, assemblies []contractAssembly, out []ContractSubstitution) bool {
	call, impl, forwardExpr, forward, writer, ok := e.resolveInvokeWrapper(expr, indices)
	if !ok {
		return false
	}
	resolved := false
	for _, i := range indices {
		assembly := assemblies[i]
		if forward.field != assembly.field {
			continue
		}
		if resolveSingleInvokeSubstitution(e, invokeSubInput{
			expr: expr, impl: impl, call: call, forwardExpr: forwardExpr,
			forward: forward, writer: writer, assembly: assembly, fact: &out[i],
		}) {
			resolved = true
		} else if out[i].Panic.File != "" {
			return false
		}
	}
	return resolved
}

func (e contractEntry) resolveInvokeWrapper(expr *ast.CallExpr, indices []int) (callSource, functionSource, *ast.CallExpr, fieldForward, bool, bool) {
	if len(indices) == 0 {
		return callSource{}, functionSource{}, nil, fieldForward{}, false, false
	}
	call := e.direct[expr]
	impl := e.functions[call.To]
	if call.Kind != "direct" || impl.fn == nil || impl.fn != call.fn.Origin() || len(impl.decl.Body.List) != 1 {
		return callSource{}, functionSource{}, nil, fieldForward{}, false, false
	}
	forwardExpr := outerDispatchCall(impl.decl.Body.List[0])
	forward := e.forwards[forwardExpr]
	if forward.field == nil {
		return callSource{}, functionSource{}, nil, fieldForward{}, false, false
	}
	writer := standardWriterMethod(impl, forward)
	if !contractDispatchArguments(e.src, expr.Args, writer) || !contractDispatchArguments(impl, forwardExpr.Args, writer) {
		return callSource{}, functionSource{}, nil, fieldForward{}, false, false
	}
	if !verifyInvokeForwardAndSelection(e.src, impl, expr, forwardExpr) {
		return callSource{}, functionSource{}, nil, fieldForward{}, false, false
	}
	return call, impl, forwardExpr, forward, writer, true
}

func verifyInvokeForwardAndSelection(src, impl functionSource, expr, forwardExpr *ast.CallExpr) bool {
	selector, okSel := ast.Unparen(forwardExpr.Fun).(*ast.SelectorExpr)
	outerSel, okOuter := ast.Unparen(expr.Fun).(*ast.SelectorExpr)
	if !okSel || !okOuter {
		return false
	}
	field, okField := ast.Unparen(selector.X).(*ast.SelectorExpr)
	recv := impl.fn.Signature().Recv()
	if !okField || recv == nil || identObject(impl, field.X) != recv {
		return false
	}
	selection := src.pkg.TypesInfo.Selections[outerSel]
	return selection != nil && selection.Kind() == types.MethodVal && len(selection.Index()) == 1
}

type invokeSubInput struct {
	expr        *ast.CallExpr
	impl        functionSource
	call        callSource
	forwardExpr *ast.CallExpr
	forward     fieldForward
	writer      bool
	assembly    contractAssembly
	fact        *ContractSubstitution
}

func resolveSingleInvokeSubstitution(e contractEntry, in invokeSubInput) bool {
	use := in.forward.use
	in.fact.Invocation = in.call.At
	in.fact.Port = BoundaryEntity{"Method", use.Interface + "." + use.MethodID, use.InterfaceModule}
	in.fact.Anchors = append(in.fact.Anchors, in.call.At, in.impl.at, use.At)
	target, ok := e.resolveConcreteTargetMethod(in.impl, in.forward, in.writer, in.assembly, in.fact)
	if !ok {
		return false
	}
	in.fact.Reason = ""
	in.fact.Implementation = boundaryFunction(target)
	in.fact.Anchors = append(in.fact.Anchors, target.at, exprAnchor(e.root, target, target.decl.Body))
	if in.writer {
		argSource, arg := writerInputArgument(e.src, in.expr, in.impl, in.forwardExpr)
		post := writerPostcondition(e.root, target, writerArgumentLength(argSource, arg))
		post.Use, post.Method = use.At, target.at
		in.fact.Writer = &post
		if post.Return.File != "" {
			in.fact.Anchors = append(in.fact.Anchors, exprAnchor(e.root, argSource, arg), post.Guard, post.Return)
		}
		return false
	}
	in.fact.Panic = unconditionalBuiltinPanic(e.root, target)
	if in.fact.Panic.File != "" {
		in.fact.Anchors = append(in.fact.Anchors, in.fact.Panic)
		return false
	}
	return straightLineReturn(target)
}

func (e contractEntry) resolveConcreteTargetMethod(
	impl functionSource,
	forward fieldForward,
	writer bool,
	assembly contractAssembly,
	fact *ContractSubstitution,
) (functionSource, bool) {
	portAt := anchor(e.root, impl.pkg.Fset, forward.method.Pos())
	concrete := e.src.pkg.TypesInfo.TypeOf(assembly.binding.argument)
	method := types.NewMethodSet(concrete).Lookup(forward.method.Pkg(), forward.method.Name())
	if (!writer && portAt.File == "") || method == nil || len(method.Index()) != 1 {
		fact.Reason = "unproven_concrete_method_selection"
		return functionSource{}, false
	}
	if portAt.File != "" {
		fact.Anchors = append(fact.Anchors, portAt)
	}
	methodFn, okFn := method.Obj().(*types.Func)
	if !okFn {
		fact.Reason = "unproven_concrete_method_selection"
		return functionSource{}, false
	}
	fn := methodFn.Origin()
	target := e.functions[fn.FullName()]
	if target.fn != fn {
		fact.Reason = "unavailable_concrete_method_body"
		return functionSource{}, false
	}
	return target, true
}

// 仅在已知前一调用可顺序返回时，继续追踪 main 的下一条语句。
func straightLineReturn(src functionSource) bool {
	for i, stmt := range src.decl.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if !isStraightLineFieldAppend(src, s) {
				return false
			}
		case *ast.ReturnStmt:
			return i == len(src.decl.Body.List)-1 && plainContractArguments(src, s.Results)
		default:
			return false
		}
	}
	return true
}

func isStraightLineFieldAppend(src functionSource, s *ast.AssignStmt) bool {
	if len(s.Lhs) != 1 || len(s.Rhs) != 1 || !directReceiverField(src, s.Lhs[0]) {
		return false
	}
	call, ok := ast.Unparen(s.Rhs[0]).(*ast.CallExpr)
	return ok && !call.Ellipsis.IsValid() && identObject(src, call.Fun) == types.Universe.Lookup("append") &&
		len(call.Args) >= 1 && directReceiverField(src, call.Args[0]) && plainContractArguments(src, call.Args[1:])
}

func directReceiverField(src functionSource, expr ast.Expr) bool {
	field, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || identObject(src, field.X) != src.fn.Signature().Recv() {
		return false
	}
	selection := src.pkg.TypesInfo.Selections[field]
	return selection != nil && selection.Kind() == types.FieldVal && len(selection.Index()) == 1
}

func plainContractArguments(src functionSource, args []ast.Expr) bool {
	for _, arg := range args {
		if src.pkg.TypesInfo.Types[arg].Value == nil {
			if _, ok := ast.Unparen(arg).(*ast.Ident); !ok {
				return false
			}
		}
	}
	return true
}

func contractDispatchArguments(src functionSource, args []ast.Expr, writer bool) bool {
	if !writer {
		return plainContractArguments(src, args)
	}
	for i, arg := range args {
		if !plainContractArguments(src, args[i:i+1]) && writerArgumentLength(src, arg) == 0 {
			return false
		}
	}
	return true
}

func unconditionalBuiltinPanic(root string, src functionSource) Anchor {
	if len(src.decl.Body.List) != 1 {
		return Anchor{}
	}
	stmt, ok := src.decl.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return Anchor{}
	}
	call, ok := ast.Unparen(stmt.X).(*ast.CallExpr)
	if !ok || identObject(src, call.Fun) != types.Universe.Lookup("panic") || !plainContractArguments(src, call.Args) {
		return Anchor{}
	}
	return exprAnchor(root, src, call)
}

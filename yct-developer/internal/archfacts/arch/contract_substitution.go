package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type fieldForward struct {
	use    model.InterfaceConsumerCall
	field  *types.Var
	method *types.Func
}

type contractAssembly struct {
	call    model.CallSource
	ctor    model.FunctionSource
	field   *types.Var
	binding model.FieldInjection
}

func productionMain(src model.FunctionSource) bool {
	return src.Pkg.Name == "main" && src.Fn.Name() == "main" && src.Fn.Signature().Recv() == nil
}

func contractSubstitutions(root string, calls []model.CallSource, functions map[string]model.FunctionSource, forwards map[*ast.CallExpr]fieldForward, assemblies []contractAssembly) []model.ContractSubstitution {
	if len(assemblies) == 0 {
		return nil
	}
	direct := model.DirectCallIndex(calls)
	out := make([]model.ContractSubstitution, len(assemblies))
	byEntry := make(map[*types.Func]map[*ast.CallExpr][]int)
	for i, assembly := range assemblies {
		src := assembly.call.Source
		if byEntry[src.Fn] == nil {
			byEntry[src.Fn] = make(map[*ast.CallExpr][]int)
		}
		index := byEntry[src.Fn]
		index[assembly.call.Expr] = append(index[assembly.call.Expr], i)
		out[i] = model.ContractSubstitution{
			Entry: model.BoundaryFunction(src), Injection: assembly.binding,
			Anchors: assembly.binding.Anchors, Reason: "unproven_production_instance_call",
		}
	}
	for _, src := range model.OrderedFunctions(functions) {
		index := byEntry[src.Fn]
		if len(index) == 0 || !model.LinearEntry(src) {
			continue
		}
		entry := contractEntry{root, src, direct, functions, forwards}
		entry.trace(index, assemblies, out)
	}
	return out
}

type contractEntry struct {
	root      string
	src       model.FunctionSource
	direct    map[*ast.CallExpr]model.CallSource
	functions map[string]model.FunctionSource
	forwards  map[*ast.CallExpr]fieldForward
}

type contractTraceRun struct {
	entry      contractEntry
	uses       map[*types.Var]int
	index      map[*ast.CallExpr][]int
	assemblies []contractAssembly
	out        []model.ContractSubstitution
	producers  map[*types.Var][]model.Anchor
	instances  map[*types.Var][]int
}

func (e contractEntry) trace(index map[*ast.CallExpr][]int, assemblies []contractAssembly, out []model.ContractSubstitution) {
	run := &contractTraceRun{
		entry:      e,
		uses:       countFuncVarUses(e.src),
		index:      index,
		assemblies: assemblies,
		out:        out,
		producers:  make(map[*types.Var][]model.Anchor),
		instances:  make(map[*types.Var][]int),
	}
	for _, stmt := range e.src.Decl.Body.List {
		if !run.traceStatement(stmt) {
			return
		}
	}
}

func countFuncVarUses(src model.FunctionSource) map[*types.Var]int {
	info := src.Pkg.TypesInfo
	uses := make(map[*types.Var]int)
	ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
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
	if r.entry.src.Pkg.TypesInfo.Types[expr].Value != nil || model.IdentObject(r.entry.src, expr) != nil {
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
	receiver, _ := model.IdentObject(r.entry.src, selector.X).(*types.Var)
	return r.entry.invoke(call, r.instances[receiver], r.assemblies, r.out)
}

func mainStatement(src model.FunctionSource, stmt ast.Stmt) (*types.Var, ast.Expr) {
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

func declMainStatement(src model.FunctionSource, s *ast.DeclStmt) (*types.Var, ast.Expr) {
	group, ok := s.Decl.(*ast.GenDecl)
	if !ok || group.Tok != token.VAR || len(group.Specs) != 1 {
		return nil, nil
	}
	spec, okSpec := group.Specs[0].(*ast.ValueSpec)
	if !okSpec || len(spec.Names) != 1 || len(spec.Values) != 1 {
		return nil, nil
	}
	local, _ := src.Pkg.TypesInfo.Defs[spec.Names[0]].(*types.Var)
	return local, spec.Values[0]
}

func assignMainStatement(src model.FunctionSource, s *ast.AssignStmt) (*types.Var, ast.Expr) {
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
		local, _ := src.Pkg.TypesInfo.Defs[lhs].(*types.Var)
		return local, s.Rhs[0]
	}
	return nil, nil
}

func (e contractEntry) assemble(indices []int, assemblies []contractAssembly, out []model.ContractSubstitution, locals map[*types.Var][]model.Anchor) bool {
	for _, i := range indices {
		assembly := assemblies[i]
		arg := assembly.binding.Argument()
		produced := e.producer(arg)
		if v, ok := model.IdentObject(e.src, arg).(*types.Var); ok && model.StableVariable(e.src, v) {
			produced = locals[v]
		}
		if len(produced) == 0 {
			out[i].Reason = "unproven_concrete_producer"
			return false
		}
		// 只跨过一个实参和一个字段初始化。两者之外的求值路径仍然未知。
		results := expressionResults(e.src.Pkg.TypesInfo.TypeOf(assembly.call.Expr))
		if len(results) != 1 || len(assembly.call.Expr.Args) != 1 {
			return false
		}
		literal := returnedStructLiteral(assembly.ctor, 0, results[0], model.ObjectType(results[0]))
		if literal == nil || len(literal.Elts) != 1 {
			return false
		}
		out[i].Anchors = append(append([]model.Anchor{}, out[i].Anchors...), produced...)
		out[i].Anchors = append(out[i].Anchors, assembly.ctor.At)
	}
	return true
}

func (e contractEntry) producer(expr ast.Expr) []model.Anchor {
	at := model.ExprAnchor(e.root, e.src, expr)
	switch value := ast.Unparen(expr).(type) {
	case *ast.CallExpr:
		return e.producerCallAnchors(value, at)
	case *ast.UnaryExpr:
		if value.Op == token.AND && len(e.producer(value.X)) != 0 {
			return []model.Anchor{at}
		}
	case *ast.CompositeLit:
		if typ := e.src.Pkg.TypesInfo.TypeOf(value); typ != nil {
			if _, ok := typ.Underlying().(*types.Struct); ok && len(value.Elts) == 0 {
				return []model.Anchor{at}
			}
		}
	}
	return nil
}

func (e contractEntry) producerCallAnchors(value *ast.CallExpr, at model.Anchor) []model.Anchor {
	call := e.direct[value]
	decl := e.functions[call.To]
	if call.Kind != "direct" || decl.Fn == nil || decl.Fn != call.Fn.Origin() || len(value.Args) != 0 {
		return nil
	}
	result := e.src.Pkg.TypesInfo.TypeOf(value)
	owner := model.ObjectType(result)
	if owner == nil {
		return nil
	}
	if literal := returnedStructLiteral(decl, 0, result, owner); literal != nil && len(literal.Elts) == 0 {
		return []model.Anchor{at, decl.At, model.ExprAnchor(e.root, decl, literal)}
	}
	return nil
}

func (e contractEntry) invoke(expr *ast.CallExpr, indices []int, assemblies []contractAssembly, out []model.ContractSubstitution) bool {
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

func (e contractEntry) resolveInvokeWrapper(expr *ast.CallExpr, indices []int) (model.CallSource, model.FunctionSource, *ast.CallExpr, fieldForward, bool, bool) {
	if len(indices) == 0 {
		return model.CallSource{}, model.FunctionSource{}, nil, fieldForward{}, false, false
	}
	call := e.direct[expr]
	impl := e.functions[call.To]
	if call.Kind != "direct" || impl.Fn == nil || impl.Fn != call.Fn.Origin() || len(impl.Decl.Body.List) != 1 {
		return model.CallSource{}, model.FunctionSource{}, nil, fieldForward{}, false, false
	}
	forwardExpr := outerDispatchCall(impl.Decl.Body.List[0])
	forward := e.forwards[forwardExpr]
	if forward.field == nil {
		return model.CallSource{}, model.FunctionSource{}, nil, fieldForward{}, false, false
	}
	writer := standardWriterMethod(impl, forward)
	if !contractDispatchArguments(e.src, expr.Args, writer) || !contractDispatchArguments(impl, forwardExpr.Args, writer) {
		return model.CallSource{}, model.FunctionSource{}, nil, fieldForward{}, false, false
	}
	if !verifyInvokeForwardAndSelection(e.src, impl, expr, forwardExpr) {
		return model.CallSource{}, model.FunctionSource{}, nil, fieldForward{}, false, false
	}
	return call, impl, forwardExpr, forward, writer, true
}

func verifyInvokeForwardAndSelection(src, impl model.FunctionSource, expr, forwardExpr *ast.CallExpr) bool {
	selector, okSel := ast.Unparen(forwardExpr.Fun).(*ast.SelectorExpr)
	outerSel, okOuter := ast.Unparen(expr.Fun).(*ast.SelectorExpr)
	if !okSel || !okOuter {
		return false
	}
	field, okField := ast.Unparen(selector.X).(*ast.SelectorExpr)
	recv := impl.Fn.Signature().Recv()
	if !okField || recv == nil || model.IdentObject(impl, field.X) != recv {
		return false
	}
	selection := src.Pkg.TypesInfo.Selections[outerSel]
	return selection != nil && selection.Kind() == types.MethodVal && len(selection.Index()) == 1
}

type invokeSubInput struct {
	expr        *ast.CallExpr
	impl        model.FunctionSource
	call        model.CallSource
	forwardExpr *ast.CallExpr
	forward     fieldForward
	writer      bool
	assembly    contractAssembly
	fact        *model.ContractSubstitution
}

func resolveSingleInvokeSubstitution(e contractEntry, in invokeSubInput) bool {
	use := in.forward.use
	in.fact.Invocation = in.call.At
	in.fact.Port = model.BoundaryEntity{Kind: "Method", Name: use.Interface + "." + use.MethodID, Package: use.InterfaceModule}
	in.fact.Anchors = append(in.fact.Anchors, in.call.At, in.impl.At, use.At)
	target, ok := e.resolveConcreteTargetMethod(in.impl, in.forward, in.writer, in.assembly, in.fact)
	if !ok {
		return false
	}
	in.fact.Reason = ""
	in.fact.Implementation = model.BoundaryFunction(target)
	in.fact.Anchors = append(in.fact.Anchors, target.At, model.ExprAnchor(e.root, target, target.Decl.Body))
	if in.writer {
		argSource, arg := writerInputArgument(e.src, in.expr, in.impl, in.forwardExpr)
		post := writerPostcondition(e.root, target, writerArgumentLength(argSource, arg))
		post.Use, post.Method = use.At, target.At
		in.fact.Writer = &post
		if post.Return.File != "" {
			in.fact.Anchors = append(in.fact.Anchors, model.ExprAnchor(e.root, argSource, arg), post.Guard, post.Return)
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
	impl model.FunctionSource,
	forward fieldForward,
	writer bool,
	assembly contractAssembly,
	fact *model.ContractSubstitution,
) (model.FunctionSource, bool) {
	portAt := model.AnchorAt(e.root, impl.Pkg.Fset, forward.method.Pos())
	concrete := e.src.Pkg.TypesInfo.TypeOf(assembly.binding.Argument())
	method := types.NewMethodSet(concrete).Lookup(forward.method.Pkg(), forward.method.Name())
	if (!writer && portAt.File == "") || method == nil || len(method.Index()) != 1 {
		fact.Reason = "unproven_concrete_method_selection"
		return model.FunctionSource{}, false
	}
	if portAt.File != "" {
		fact.Anchors = append(fact.Anchors, portAt)
	}
	methodFn, okFn := method.Obj().(*types.Func)
	if !okFn {
		fact.Reason = "unproven_concrete_method_selection"
		return model.FunctionSource{}, false
	}
	fn := methodFn.Origin()
	target := e.functions[fn.FullName()]
	if target.Fn != fn {
		fact.Reason = "unavailable_concrete_method_body"
		return model.FunctionSource{}, false
	}
	return target, true
}

// 仅在已知前一调用可顺序返回时，继续追踪 main 的下一条语句。
func straightLineReturn(src model.FunctionSource) bool {
	for i, stmt := range src.Decl.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if !isStraightLineFieldAppend(src, s) {
				return false
			}
		case *ast.ReturnStmt:
			return i == len(src.Decl.Body.List)-1 && plainContractArguments(src, s.Results)
		default:
			return false
		}
	}
	return true
}

func isStraightLineFieldAppend(src model.FunctionSource, s *ast.AssignStmt) bool {
	if len(s.Lhs) != 1 || len(s.Rhs) != 1 || !directReceiverField(src, s.Lhs[0]) {
		return false
	}
	call, ok := ast.Unparen(s.Rhs[0]).(*ast.CallExpr)
	return ok && !call.Ellipsis.IsValid() && model.IdentObject(src, call.Fun) == types.Universe.Lookup("append") &&
		len(call.Args) >= 1 && directReceiverField(src, call.Args[0]) && plainContractArguments(src, call.Args[1:])
}

func directReceiverField(src model.FunctionSource, expr ast.Expr) bool {
	field, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || model.IdentObject(src, field.X) != src.Fn.Signature().Recv() {
		return false
	}
	selection := src.Pkg.TypesInfo.Selections[field]
	return selection != nil && selection.Kind() == types.FieldVal && len(selection.Index()) == 1
}

func plainContractArguments(src model.FunctionSource, args []ast.Expr) bool {
	for _, arg := range args {
		if src.Pkg.TypesInfo.Types[arg].Value == nil {
			if _, ok := ast.Unparen(arg).(*ast.Ident); !ok {
				return false
			}
		}
	}
	return true
}

func contractDispatchArguments(src model.FunctionSource, args []ast.Expr, writer bool) bool {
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

func unconditionalBuiltinPanic(root string, src model.FunctionSource) model.Anchor {
	if len(src.Decl.Body.List) != 1 {
		return model.Anchor{}
	}
	stmt, ok := src.Decl.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return model.Anchor{}
	}
	call, ok := ast.Unparen(stmt.X).(*ast.CallExpr)
	if !ok || model.IdentObject(src, call.Fun) != types.Universe.Lookup("panic") || !plainContractArguments(src, call.Args) {
		return model.Anchor{}
	}
	return model.ExprAnchor(root, src, call)
}

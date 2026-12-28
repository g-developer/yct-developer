package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

type InterfaceConsumerCall struct {
	ConsumerType    string
	ConsumerModule  string
	Interface       string
	InterfaceModule string
	Method          string
	MethodID        string
	Caller          string
	At              Anchor
	Field           InterfaceField
	UnknownReason   string
	UnknownReceiver bool
}

type InterfaceField struct {
	Owner  string `json:"owner"`
	Module string `json:"module"`
	Name   string `json:"name"`
	At     Anchor `json:"declaration"`
}

type FieldInjection struct {
	Field        InterfaceField
	Constructor  string
	Concrete     string
	Module       string
	Anchors      []Anchor
	AssemblyAt   *Anchor
	Reason       string
	concreteType *types.Named
	argument     ast.Expr
}

type consumedField struct {
	InterfaceField
	owner    *types.Named
	variable *types.Var
}

func namedType(t types.Type) *types.Named {
	named, _ := types.Unalias(t).(*types.Named)
	return named
}

func objectType(t types.Type) *types.Named {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	return namedType(t)
}

func collectInterfaceConsumers(root string, calls []callSource, functions map[string]functionSource, coverage map[string]CoverageState) ([]InterfaceConsumerCall, []FieldInjection, []ContractSubstitution) {
	uses, fields, fieldOrder, forwards := collectConsumerFieldUses(root, calls, coverage)
	injections, assemblies := collectConstructorFieldInjections(root, calls, functions, fields, fieldOrder, coverage)
	return uses, injections, contractSubstitutions(root, calls, functions, forwards, assemblies)
}

func collectConsumerFieldUses(root string, calls []callSource, coverage map[string]CoverageState) ([]InterfaceConsumerCall, map[*types.TypeName][]consumedField, []consumedField, map[*ast.CallExpr]fieldForward) {
	var uses []InterfaceConsumerCall
	fields := make(map[*types.TypeName][]consumedField)
	seen := make(map[consumedField]bool)
	var fieldOrder []consumedField
	forwards := make(map[*ast.CallExpr]fieldForward)
	for _, call := range calls {
		use, field, ok := interfaceConsumerCall(root, call, coverage)
		if !ok {
			continue
		}
		uses = append(uses, use)
		if field.variable == nil || use.UnknownReason != "" {
			continue
		}
		forwards[call.expr] = fieldForward{use, field.variable, call.fn}
		if !seen[field] {
			seen[field] = true
			decl := field.owner.Obj()
			fields[decl] = append(fields[decl], field)
			fieldOrder = append(fieldOrder, field)
		}
	}
	return uses, fields, fieldOrder, forwards
}

func collectConstructorFieldInjections(root string, calls []callSource, functions map[string]functionSource, fields map[*types.TypeName][]consumedField, fieldOrder []consumedField, coverage map[string]CoverageState) ([]FieldInjection, []contractAssembly) {
	var injections []FieldInjection
	var assemblies []contractAssembly
	walkCtx := callInjectionWalkCtx{
		root:       root,
		functions:  functions,
		fields:     fields,
		coverage:   coverage,
		seenFields: make(map[consumedField]bool),
		injections: &injections,
		assemblies: &assemblies,
	}
	for _, call := range calls {
		results := expressionResults(call.source.pkg.TypesInfo.TypeOf(call.expr))
		appendCallResultInjections(walkCtx, call, results)
	}
	for _, field := range fieldOrder {
		if !walkCtx.seenFields[field] {
			injections = append(injections, FieldInjection{
				Field: field.InterfaceField, Anchors: []Anchor{field.At}, Reason: "no_observed_constructor_call",
			})
		}
	}
	return injections, assemblies
}

type callInjectionWalkCtx struct {
	root       string
	functions  map[string]functionSource
	fields     map[*types.TypeName][]consumedField
	coverage   map[string]CoverageState
	seenFields map[consumedField]bool
	injections *[]FieldInjection
	assemblies *[]contractAssembly
}

func appendCallResultInjections(walkCtx callInjectionWalkCtx, call callSource, results []types.Type) {
	for index, result := range results {
		owner := objectType(result)
		if owner == nil {
			continue
		}
		consumed := walkCtx.fields[owner.Obj()]
		if len(consumed) == 0 {
			continue
		}
		ctor := walkCtx.functions[call.To]
		if call.fn == nil || ctor.fn != call.fn.Origin() {
			ctor = functionSource{}
		}
		literal := returnedStructLiteral(ctor, index, result, owner)
		appendConsumedFieldBindings(walkCtx, call, ctor, literal, owner, consumed)
	}
}

func appendConsumedFieldBindings(walkCtx callInjectionWalkCtx, call callSource, ctor functionSource, literal *ast.CompositeLit, owner *types.Named, consumed []consumedField) {
	for _, field := range consumed {
		if !types.Identical(owner, field.owner) {
			continue
		}
		binding := fieldInjection(walkCtx.root, call, ctor, literal, field, walkCtx.coverage)
		*walkCtx.injections = append(*walkCtx.injections, binding)
		if productionMain(call.source) && binding.Reason == "" {
			*walkCtx.assemblies = append(*walkCtx.assemblies, contractAssembly{call, ctor, field.variable, binding})
		}
		walkCtx.seenFields[field] = true
	}
}

func interfaceConsumerCall(root string, call callSource, coverage map[string]CoverageState) (InterfaceConsumerCall, consumedField, bool) {
	info := call.source.pkg.TypesInfo
	selector, selection, iface, method, ok := resolveInterfaceSelection(info, call.expr)
	if !ok {
		return InterfaceConsumerCall{}, consumedField{}, false
	}
	use := InterfaceConsumerCall{
		ConsumerModule: call.source.pkg.PkgPath, Interface: semanticTypeID(root, call.source.pkg.Fset, iface),
		InterfaceModule: iface.Obj().Pkg().Path(), Method: method.Name(),
		MethodID: method.Id(), Caller: call.From, At: call.At,
	}
	if call.fn == nil || coverage[use.InterfaceModule] == Partial {
		use.UnknownReason = "unresolved_interface_package"
	}
	if recv := call.source.fn.Signature().Recv(); recv != nil {
		if consumer := objectType(recv.Type()); consumer != nil {
			use.ConsumerType = semanticTypeID(root, call.source.pkg.Fset, consumer)
		}
	}
	var field consumedField
	if fieldExpr, ok := ast.Unparen(selector.X).(*ast.SelectorExpr); ok && selection.Kind() == types.MethodVal {
		field = selectedInterfaceField(root, call.source, info.Selections[fieldExpr], coverage)
		use.Field = field.InterfaceField
	}
	use.UnknownReceiver = use.Field.Name == "" && call.param < 0
	return use, field, true
}

func resolveInterfaceSelection(info *types.Info, expr *ast.CallExpr) (*ast.SelectorExpr, *types.Selection, *types.Named, *types.Func, bool) {
	selector, ok := ast.Unparen(expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, nil, nil, nil, false
	}
	selection := info.Selections[selector]
	if selection == nil || selection.Kind() == types.FieldVal || !types.IsInterface(selection.Recv()) {
		return nil, nil, nil, nil, false
	}
	iface := namedType(selection.Recv())
	method, ok := selection.Obj().(*types.Func)
	if iface == nil || iface.Obj().Pkg() == nil || !ok {
		return nil, nil, nil, nil, false
	}
	return selector, selection, iface, method, true
}

func selectedInterfaceField(root string, src functionSource, selection *types.Selection, coverage map[string]CoverageState) consumedField {
	if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
		return consumedField{}
	}
	owner := objectType(selection.Recv())
	if owner == nil || owner.Obj().Pkg() == nil || coverage[owner.Obj().Pkg().Path()] == Partial {
		return consumedField{}
	}
	field := selection.Obj().(*types.Var)
	at := anchor(root, src.pkg.Fset, field.Pos())
	if at.File == "" {
		return consumedField{}
	}
	return consumedField{
		InterfaceField: InterfaceField{
			Owner: semanticTypeID(root, src.pkg.Fset, owner), Module: owner.Obj().Pkg().Path(), Name: field.Name(), At: at,
		},
		owner: owner, variable: field.Origin(),
	}
}

func expressionResults(t types.Type) []types.Type {
	if t == nil {
		return nil
	}
	if tuple, ok := t.(*types.Tuple); ok {
		results := make([]types.Type, tuple.Len())
		for i := range results {
			results[i] = tuple.At(i).Type()
		}
		return results
	}
	return []types.Type{t}
}

func returnedStructLiteral(ctor functionSource, index int, result types.Type, owner *types.Named) *ast.CompositeLit {
	if ctor.fn == nil || ctor.fn.Signature().Recv() != nil || len(ctor.decl.Body.List) != 1 {
		return nil
	}
	ret, ok := ctor.decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || index >= len(ret.Results) {
		return nil
	}
	expr := ast.Unparen(ret.Results[index])
	if !types.Identical(ctor.pkg.TypesInfo.TypeOf(expr), result) {
		return nil
	}
	if addr, ok := expr.(*ast.UnaryExpr); ok && addr.Op == token.AND {
		expr = ast.Unparen(addr.X)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok || !types.Identical(ctor.pkg.TypesInfo.TypeOf(literal), owner) {
		return nil
	}
	return literal
}

func fieldInjection(root string, call callSource, ctor functionSource, literal *ast.CompositeLit, field consumedField, coverage map[string]CoverageState) FieldInjection {
	out := FieldInjection{Field: field.InterfaceField, Anchors: []Anchor{field.At, call.At}, AssemblyAt: &call.At, Reason: "unresolved_constructor"}
	if call.Kind != "direct" || ctor.fn == nil || ctor.fn.Signature().Recv() != nil {
		return out
	}
	out.Constructor = ctor.fn.FullName()
	if literal == nil {
		out.Reason = "unproven_constructor_return"
		return out
	}
	out.Reason = "unresolved_field_source"
	params := ctor.fn.Signature().Params()
	if ctor.fn.Signature().Variadic() || len(call.expr.Args) != params.Len() {
		return out
	}
	info := ctor.pkg.TypesInfo
	kv, fieldVar, id := injectedFieldAssignment(info, literal, field.variable)
	if kv == nil || !types.IsInterface(fieldVar.Type()) {
		return out
	}
	if idx, ok := matchingInterfaceParam(info, id, params); ok {
		if ifaceType, okIface := fieldVar.Type().Underlying().(*types.Interface); okIface {
			out.Anchors = append(out.Anchors, anchor(root, ctor.pkg.Fset, kv.Pos()))
			resolveFieldArgument(root, call, idx, ifaceType, coverage, &out)
		}
	}
	return out
}

func injectedFieldAssignment(info *types.Info, literal *ast.CompositeLit, target *types.Var) (*ast.KeyValueExpr, *types.Var, *ast.Ident) {
	for _, el := range literal.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		fieldVar, ok := info.Uses[key].(*types.Var)
		if !ok || fieldVar.Origin() != target {
			continue
		}
		id, ok := ast.Unparen(kv.Value).(*ast.Ident)
		if !ok {
			return nil, nil, nil
		}
		return kv, fieldVar, id
	}
	return nil, nil, nil
}

func matchingInterfaceParam(info *types.Info, id *ast.Ident, params *types.Tuple) (int, bool) {
	for i := 0; i < params.Len(); i++ {
		if param := params.At(i); info.Uses[id] == param && types.IsInterface(param.Type()) {
			return i, true
		}
	}
	return -1, false
}

func resolveFieldArgument(root string, call callSource, index int, iface *types.Interface, coverage map[string]CoverageState, out *FieldInjection) {
	arg := call.expr.Args[index]
	out.Anchors = append(out.Anchors, anchor(root, call.source.pkg.Fset, arg.Pos()))
	out.Reason = "unresolved_concrete_argument"
	concrete := call.source.pkg.TypesInfo.TypeOf(arg)
	if concrete == nil || types.IsInterface(concrete) || !types.Implements(concrete, iface) {
		return
	}
	if obj := objectType(concrete); obj != nil && obj.Obj().Pkg() != nil {
		out.concreteType = obj
		out.Module = obj.Obj().Pkg().Path()
		if coverage[out.Module] == Partial {
			return
		}
	}
	out.Concrete = semanticTypeID(root, call.source.pkg.Fset, concrete)
	out.argument = arg
	out.Reason = ""
}

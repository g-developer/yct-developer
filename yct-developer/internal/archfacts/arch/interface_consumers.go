package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type consumedField struct {
	model.InterfaceField
	owner    *types.Named
	variable *types.Var
}

func CollectInterfaceConsumers(root string, calls []model.CallSource, functions map[string]model.FunctionSource, coverage map[string]model.CoverageState) ([]model.InterfaceConsumerCall, []model.FieldInjection, []model.ContractSubstitution) {
	uses, fields, fieldOrder, forwards := collectConsumerFieldUses(root, calls, coverage)
	injections, assemblies := collectConstructorFieldInjections(root, calls, functions, fields, fieldOrder, coverage)
	return uses, injections, contractSubstitutions(root, calls, functions, forwards, assemblies)
}

func collectConsumerFieldUses(root string, calls []model.CallSource, coverage map[string]model.CoverageState) ([]model.InterfaceConsumerCall, map[*types.TypeName][]consumedField, []consumedField, map[*ast.CallExpr]fieldForward) {
	var uses []model.InterfaceConsumerCall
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
		forwards[call.Expr] = fieldForward{use, field.variable, call.Fn}
		if !seen[field] {
			seen[field] = true
			decl := field.owner.Obj()
			fields[decl] = append(fields[decl], field)
			fieldOrder = append(fieldOrder, field)
		}
	}
	return uses, fields, fieldOrder, forwards
}

func collectConstructorFieldInjections(root string, calls []model.CallSource, functions map[string]model.FunctionSource, fields map[*types.TypeName][]consumedField, fieldOrder []consumedField, coverage map[string]model.CoverageState) ([]model.FieldInjection, []contractAssembly) {
	var injections []model.FieldInjection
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
		results := expressionResults(call.Source.Pkg.TypesInfo.TypeOf(call.Expr))
		appendCallResultInjections(walkCtx, call, results)
	}
	for _, field := range fieldOrder {
		if !walkCtx.seenFields[field] {
			injections = append(injections, model.FieldInjection{
				Field: field.InterfaceField, Anchors: []model.Anchor{field.At}, Reason: "no_observed_constructor_call",
			})
		}
	}
	return injections, assemblies
}

type callInjectionWalkCtx struct {
	root       string
	functions  map[string]model.FunctionSource
	fields     map[*types.TypeName][]consumedField
	coverage   map[string]model.CoverageState
	seenFields map[consumedField]bool
	injections *[]model.FieldInjection
	assemblies *[]contractAssembly
}

func appendCallResultInjections(walkCtx callInjectionWalkCtx, call model.CallSource, results []types.Type) {
	for index, result := range results {
		owner := model.ObjectType(result)
		if owner == nil {
			continue
		}
		consumed := walkCtx.fields[owner.Obj()]
		if len(consumed) == 0 {
			continue
		}
		ctor := walkCtx.functions[call.To]
		if call.Fn == nil || ctor.Fn != call.Fn.Origin() {
			ctor = model.FunctionSource{}
		}
		literal := returnedStructLiteral(ctor, index, result, owner)
		appendConsumedFieldBindings(walkCtx, call, ctor, literal, owner, consumed)
	}
}

func appendConsumedFieldBindings(walkCtx callInjectionWalkCtx, call model.CallSource, ctor model.FunctionSource, literal *ast.CompositeLit, owner *types.Named, consumed []consumedField) {
	for _, field := range consumed {
		if !types.Identical(owner, field.owner) {
			continue
		}
		binding := fieldInjection(walkCtx.root, call, ctor, literal, field, walkCtx.coverage)
		*walkCtx.injections = append(*walkCtx.injections, binding)
		if productionMain(call.Source) && binding.Reason == "" {
			*walkCtx.assemblies = append(*walkCtx.assemblies, contractAssembly{call, ctor, field.variable, binding})
		}
		walkCtx.seenFields[field] = true
	}
}

func interfaceConsumerCall(root string, call model.CallSource, coverage map[string]model.CoverageState) (model.InterfaceConsumerCall, consumedField, bool) {
	info := call.Source.Pkg.TypesInfo
	selector, selection, iface, method, ok := resolveInterfaceSelection(info, call.Expr)
	if !ok {
		return model.InterfaceConsumerCall{}, consumedField{}, false
	}
	use := model.InterfaceConsumerCall{
		ConsumerModule: call.Source.Pkg.PkgPath, Interface: model.SemanticTypeID(root, call.Source.Pkg.Fset, iface),
		InterfaceModule: iface.Obj().Pkg().Path(), Method: method.Name(),
		MethodID: method.Id(), Caller: call.From, At: call.At,
	}
	if call.Fn == nil || coverage[use.InterfaceModule] == model.Partial {
		use.UnknownReason = "unresolved_interface_package"
	}
	if recv := call.Source.Fn.Signature().Recv(); recv != nil {
		if consumer := model.ObjectType(recv.Type()); consumer != nil {
			use.ConsumerType = model.SemanticTypeID(root, call.Source.Pkg.Fset, consumer)
		}
	}
	var field consumedField
	if fieldExpr, ok := ast.Unparen(selector.X).(*ast.SelectorExpr); ok && selection.Kind() == types.MethodVal {
		field = selectedInterfaceField(root, call.Source, info.Selections[fieldExpr], coverage)
		use.Field = field.InterfaceField
	}
	use.UnknownReceiver = use.Field.Name == "" && call.Param < 0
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
	iface := model.NamedType(selection.Recv())
	method, ok := selection.Obj().(*types.Func)
	if iface == nil || iface.Obj().Pkg() == nil || !ok {
		return nil, nil, nil, nil, false
	}
	return selector, selection, iface, method, true
}

func selectedInterfaceField(root string, src model.FunctionSource, selection *types.Selection, coverage map[string]model.CoverageState) consumedField {
	if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
		return consumedField{}
	}
	owner := model.ObjectType(selection.Recv())
	if owner == nil || owner.Obj().Pkg() == nil || coverage[owner.Obj().Pkg().Path()] == model.Partial {
		return consumedField{}
	}
	field := selection.Obj().(*types.Var)
	at := model.AnchorAt(root, src.Pkg.Fset, field.Pos())
	if at.File == "" {
		return consumedField{}
	}
	return consumedField{
		InterfaceField: model.InterfaceField{
			Owner: model.SemanticTypeID(root, src.Pkg.Fset, owner), Module: owner.Obj().Pkg().Path(), Name: field.Name(), At: at,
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

func returnedStructLiteral(ctor model.FunctionSource, index int, result types.Type, owner *types.Named) *ast.CompositeLit {
	if ctor.Fn == nil || ctor.Fn.Signature().Recv() != nil || len(ctor.Decl.Body.List) != 1 {
		return nil
	}
	ret, ok := ctor.Decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || index >= len(ret.Results) {
		return nil
	}
	expr := ast.Unparen(ret.Results[index])
	if !types.Identical(ctor.Pkg.TypesInfo.TypeOf(expr), result) {
		return nil
	}
	if addr, ok := expr.(*ast.UnaryExpr); ok && addr.Op == token.AND {
		expr = ast.Unparen(addr.X)
	}
	literal, ok := expr.(*ast.CompositeLit)
	if !ok || !types.Identical(ctor.Pkg.TypesInfo.TypeOf(literal), owner) {
		return nil
	}
	return literal
}

func fieldInjection(root string, call model.CallSource, ctor model.FunctionSource, literal *ast.CompositeLit, field consumedField, coverage map[string]model.CoverageState) model.FieldInjection {
	out := model.FieldInjection{Field: field.InterfaceField, Anchors: []model.Anchor{field.At, call.At}, AssemblyAt: &call.At, Reason: "unresolved_constructor"}
	if call.Kind != "direct" || ctor.Fn == nil || ctor.Fn.Signature().Recv() != nil {
		return out
	}
	out.Constructor = ctor.Fn.FullName()
	if literal == nil {
		out.Reason = "unproven_constructor_return"
		return out
	}
	out.Reason = "unresolved_field_source"
	params := ctor.Fn.Signature().Params()
	if ctor.Fn.Signature().Variadic() || len(call.Expr.Args) != params.Len() {
		return out
	}
	info := ctor.Pkg.TypesInfo
	kv, fieldVar, id := injectedFieldAssignment(info, literal, field.variable)
	if kv == nil || !types.IsInterface(fieldVar.Type()) {
		return out
	}
	if idx, ok := matchingInterfaceParam(info, id, params); ok {
		if ifaceType, okIface := fieldVar.Type().Underlying().(*types.Interface); okIface {
			out.Anchors = append(out.Anchors, model.AnchorAt(root, ctor.Pkg.Fset, kv.Pos()))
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

func resolveFieldArgument(root string, call model.CallSource, index int, iface *types.Interface, coverage map[string]model.CoverageState, out *model.FieldInjection) {
	arg := call.Expr.Args[index]
	out.Anchors = append(out.Anchors, model.AnchorAt(root, call.Source.Pkg.Fset, arg.Pos()))
	out.Reason = "unresolved_concrete_argument"
	concrete := call.Source.Pkg.TypesInfo.TypeOf(arg)
	if concrete == nil || types.IsInterface(concrete) || !types.Implements(concrete, iface) {
		return
	}
	if obj := model.ObjectType(concrete); obj != nil && obj.Obj().Pkg() != nil {
		out.SetConcreteType(obj)
		out.Module = obj.Obj().Pkg().Path()
		if coverage[out.Module] == model.Partial {
			return
		}
	}
	out.Concrete = model.SemanticTypeID(root, call.Source.Pkg.Fset, concrete)
	out.SetArgument(arg)
	out.Reason = ""
}

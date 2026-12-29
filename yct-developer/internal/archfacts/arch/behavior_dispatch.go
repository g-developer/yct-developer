package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type dispatchSource struct {
	root        string
	src         model.FunctionSource
	facts       *model.Go
	types       map[*types.TypeName]model.Anchor
	calls       map[*ast.CallExpr]model.CallSource
	local       func(ast.Expr) types.Object
	uses        map[types.Object]int
	incremented map[types.Object]bool
	inits       map[types.Object]ast.Expr
}

func CollectBehavioralDispatch(root string, calls []model.CallSource, functions map[string]model.FunctionSource, declarations map[*types.TypeName]model.Anchor, facts *model.Go) {
	byCall := make(map[*ast.CallExpr]model.CallSource, len(calls))
	for _, call := range calls {
		byCall[call.Expr] = call
	}
	for _, src := range model.OrderedFunctions(functions) {
		if !model.LinearEntry(src) {
			continue
		}
		d := dispatchSource{
			root: root, src: src, facts: facts, types: declarations, calls: byCall,
			local: model.UnescapedLocals(src, nil), uses: make(map[types.Object]int),
			incremented: make(map[types.Object]bool), inits: make(map[types.Object]ast.Expr),
		}
		ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.Ident:
				if obj := src.Pkg.TypesInfo.Uses[n]; obj != nil {
					d.uses[obj]++
				}
			case *ast.IncDecStmt:
				d.incremented[model.IdentObject(src, n.X)] = true
			}
			return true
		})
		if site := d.dispatch(); site != nil {
			facts.BehavioralDispatches = append(facts.BehavioralDispatches, *site)
		}
	}
}

// 只扫描入口的顺序语句。遇到未证安全的前缀时，后续站点只能提供未知证据。
func (d dispatchSource) dispatch() *model.BehavioralDispatch {
	body := d.src.Decl.Body.List
	var prefix ast.Stmt
	var site *model.BehavioralDispatch
	for i, stmt := range body {
		resolved, done, abort := d.stepDispatchStmt(stmt, i, body, &prefix)
		if abort {
			return nil
		}
		if done {
			site = resolved
			break
		}
	}
	if site != nil && prefix != nil {
		if site.Reason == "" {
			site.Reason = "unproven_dispatch_prefix"
		}
		site.PrefixAt = model.ExprAnchor(d.root, d.src, prefix)
		site.Routes = nil
	}
	return site
}

func (d dispatchSource) stepDispatchStmt(stmt ast.Stmt, i int, body []ast.Stmt, prefix *ast.Stmt) (*model.BehavioralDispatch, bool, bool) {
	if s, ok := stmt.(*ast.SwitchStmt); ok {
		return switchDispatch(d, s), true, false
	}
	if s, ok := stmt.(*ast.IfStmt); ok {
		return stepDispatchIf(d, s, i, body), true, false
	}
	if s, ok := stmt.(*ast.AssignStmt); ok {
		return nil, false, !stepDispatchAssign(d, s, prefix)
	}
	if _, isRet := stmt.(*ast.ReturnStmt); isRet {
		return tableDispatch(d, outerDispatchCall(stmt)), true, false
	}
	if _, isExpr := stmt.(*ast.ExprStmt); isExpr {
		return tableDispatch(d, outerDispatchCall(stmt)), true, false
	}
	return nil, false, !model.EmptyLocalDeclaration(stmt)
}

func stepDispatchIf(d dispatchSource, s *ast.IfStmt, i int, body []ast.Stmt) *model.BehavioralDispatch {
	if handler := nilHandlerGuard(d, s); handler != nil && i+1 < len(body) {
		if call := outerDispatchCall(body[i+1]); call != nil && model.IdentObject(d.src, call.Fun) == handler {
			return tableDispatch(d, call)
		}
	}
	return ifDispatch(d, s)
}

func stepDispatchAssign(d dispatchSource, s *ast.AssignStmt, prefix *ast.Stmt) bool {
	if len(s.Lhs) != 1 || len(s.Rhs) != 1 || model.HasShortCircuit(s) {
		return false
	}
	if s.Tok != token.DEFINE {
		return stepDispatchReassign(d, s, prefix)
	}
	var calls bool
	model.VisitEvaluatedCalls(s.Rhs[0], func(*ast.CallExpr) { calls = true })
	if calls {
		return false
	}
	if *prefix == nil && !d.safeInitializer(s.Rhs[0]) {
		*prefix = s
	}
	if v := d.local(s.Lhs[0]); v != nil {
		d.inits[v] = ast.Unparen(s.Rhs[0])
	}
	return true
}

func stepDispatchReassign(d dispatchSource, s *ast.AssignStmt, prefix *ast.Stmt) bool {
	if s.Tok != token.ASSIGN || !d.tableAliasWrite(s.Lhs[0]) {
		return false
	}
	if *prefix == nil {
		*prefix = s
	}
	return true
}

func (d dispatchSource) tableAliasWrite(expr ast.Expr) bool {
	index, ok := ast.Unparen(expr).(*ast.IndexExpr)
	if !ok {
		return false
	}
	alias, ok := d.inits[d.stable(index.X)].(*ast.Ident)
	if !ok {
		return false
	}
	literal, ok := d.inits[d.stable(alias)].(*ast.CompositeLit)
	return ok && d.behaviorMap(literal) != nil
}

func (d dispatchSource) behaviorMap(expr ast.Expr) *types.Map {
	typ := d.src.Pkg.TypesInfo.TypeOf(expr)
	if typ == nil {
		return nil
	}
	m, ok := typ.Underlying().(*types.Map)
	if !ok || model.EnumType(m.Key()) == nil {
		return nil
	}
	if _, ok := m.Elem().Underlying().(*types.Signature); !ok {
		return nil
	}
	return m
}

func (d dispatchSource) safeInitializer(expr ast.Expr) bool {
	expr = ast.Unparen(expr)
	info := d.src.Pkg.TypesInfo
	if info.Types[expr].Value != nil {
		return true
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return info.Uses[e] != nil
	case *ast.CompositeLit:
		return d.safeBehaviorMapLit(e)
	case *ast.IndexExpr:
		m := d.behaviorMap(e.X)
		key := d.stable(e.Index)
		return m != nil && d.stable(e.X) != nil && key != nil && types.Identical(m.Key(), key.Type())
	}
	return false
}

func (d dispatchSource) safeBehaviorMapLit(e *ast.CompositeLit) bool {
	if d.behaviorMap(e) == nil {
		return false
	}
	for _, elt := range e.Elts {
		if !d.safeBehaviorMapEntry(elt) {
			return false
		}
	}
	return true
}

func (d dispatchSource) safeBehaviorMapEntry(elt ast.Expr) bool {
	pair, ok := elt.(*ast.KeyValueExpr)
	if !ok || d.src.Pkg.TypesInfo.Types[pair.Key].Value == nil {
		return false
	}
	switch value := ast.Unparen(pair.Value).(type) {
	case *ast.Ident:
		return true
	case *ast.SelectorExpr:
		_, ok := model.IdentObject(d.src, value.X).(*types.PkgName)
		return ok
	default:
		return false
	}
}

func outerDispatchCall(stmt ast.Stmt) *ast.CallExpr {
	if model.HasShortCircuit(stmt) {
		return nil
	}
	var expr ast.Expr
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		expr = s.X
	case *ast.ReturnStmt:
		if len(s.Results) == 1 {
			expr = s.Results[0]
		}
	}
	if expr == nil {
		return nil
	}
	call, _ := ast.Unparen(expr).(*ast.CallExpr)
	return call
}

func (d dispatchSource) stable(expr ast.Expr) *types.Var {
	v, _ := d.local(expr).(*types.Var)
	if v == nil || d.incremented[v] || !model.StableVariable(d.src, v) {
		return nil
	}
	return v
}

func (d dispatchSource) fieldDiscriminator(expr ast.Expr) *types.Var {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	base, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok {
		return nil
	}
	owner := d.stable(base)
	if owner == nil || !model.IsParameter(d.src.Fn, owner) {
		return nil
	}
	selection := d.src.Pkg.TypesInfo.Selections[sel]
	if selection == nil || selection.Kind() != types.FieldVal {
		return nil
	}
	field, _ := selection.Obj().(*types.Var)
	if field == nil || d.incremented[field] || model.EnumType(field.Type()) == nil {
		return nil
	}
	return field
}

func (d dispatchSource) site(key *types.Var, node ast.Node, form string, allowField bool) (*model.BehavioralDispatch, *types.Named) {
	if key == nil || (!allowField && !model.IsParameter(d.src.Fn, key)) {
		return nil, nil
	}
	typ := model.EnumType(key.Type())
	if typ == nil {
		return nil, nil
	}
	obj := typ.Obj()
	at := d.types[obj]
	if at.File == "" && obj.Pkg() == d.src.Pkg.Types {
		at = model.AnchorAt(d.root, d.src.Pkg.Fset, obj.Pos())
	}
	if at.File == "" || d.facts.TypeCoverage[obj.Pkg().Path()] != model.Complete {
		return nil, nil
	}
	discriminator := model.BoundaryEntity{Kind: "Type", Name: model.SemanticTypeID(d.root, d.src.Pkg.Fset, typ), Package: obj.Pkg().Path()}
	return &model.BehavioralDispatch{Source: model.BoundaryFunction(d.src), Discriminator: discriminator,
		At: model.ExprAnchor(d.root, d.src, node), TypeAt: at, Form: form}, typ
}

func (d dispatchSource) route(expr ast.Expr, typ *types.Named, fn *types.Func, callAt model.Anchor) (model.BehavioralRoute, bool) {
	c := model.EnumCaseValue(d.root, d.src, expr, typ)
	if c == nil || fn == nil || fn.Pkg() == nil || fn.Signature().TypeParams().Len() != 0 {
		return model.BehavioralRoute{}, false
	}
	id := fn.Origin().FullName()
	target := d.facts.Functions[id]
	if target.At.File == "" || d.facts.TypeCoverage[target.Package] != model.Complete {
		return model.BehavioralRoute{}, false
	}
	value := d.src.Pkg.TypesInfo.Types[expr].Value
	if value == nil {
		return model.BehavioralRoute{}, false
	}
	route := model.BehavioralRoute{Case: *c, Value: value.ExactString(), TargetAt: target.At, CallAt: callAt}
	if fn.Origin().Signature().RecvTypeParams().Len() != 0 {
		route.Reason = "unproven_generic_receiver_instance"
	} else {
		route.Target = model.BoundaryEntity{Kind: model.FunctionKind(fn), Name: id, Package: target.Package}
	}
	return route, true
}

func (d dispatchSource) addBranch(site *model.BehavioralDispatch, keys []ast.Expr, body []ast.Stmt, typ *types.Named) bool {
	call, ok := d.resolveBranchCall(body)
	if !ok {
		return false
	}
	seen := make(map[string]bool, len(site.Routes)+len(keys))
	for _, previous := range site.Routes {
		seen[previous.Value] = true
	}
	for _, key := range keys {
		route, ok := d.route(key, typ, call.Fn, call.At)
		if !ok || seen[route.Value] {
			return false
		}
		seen[route.Value] = true
		site.Routes = append(site.Routes, route)
	}
	return true
}

func (d dispatchSource) resolveBranchCall(body []ast.Stmt) (model.CallSource, bool) {
	if len(body) == 0 || len(body) > 5 {
		return model.CallSource{}, false
	}
	var call model.CallSource
	if len(body) == 1 {
		call = d.calls[outerDispatchCall(body[0])]
	} else {
		// Allow small pre-dispatch setup statements followed by a single terminal dispatch call.
		for _, stmt := range body {
			c := d.calls[outerDispatchCall(stmt)]
			if c.Kind != "direct" && c.Kind != "concrete_io" {
				continue
			}
			if call.Fn != nil {
				return model.CallSource{}, false
			}
			call = c
		}
	}
	if call.Kind != "direct" && call.Kind != "concrete_io" {
		return model.CallSource{}, false
	}
	return call, true
}

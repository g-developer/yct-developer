package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

func switchDispatchFact(root string, src functionSource, info *types.Info, n *ast.SwitchStmt) (Dispatch, bool) {
	named := enumType(info.TypeOf(n.Tag))
	if named == nil {
		return Dispatch{}, false
	}
	d := Dispatch{Type: typeID(named), Function: src.fn.FullName(), At: anchor(root, src.pkg.Fset, n.Switch), Form: "control_flow"}
	if valueMapping(info, n) {
		d.Form = "constant_value_mapping"
	}
	for _, stmt := range n.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, expr := range clause.List {
			if value := enumCase(root, src, expr, named); value != nil {
				d.Cases = append(d.Cases, *value)
			}
		}
	}
	return d, len(d.Cases) > 0
}

func assignStateTransitions(root string, src functionSource, info *types.Info, stack []ast.Node, n *ast.AssignStmt) []stateAssignment {
	if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
		return nil
	}
	var writes []stateAssignment
	for i, lhs := range n.Lhs {
		if write, ok := assignItemTransition(root, src, info, stack, lhs, n.Rhs[i]); ok {
			writes = append(writes, write)
		}
	}
	return writes
}

func assignItemTransition(root string, src functionSource, info *types.Info, stack []ast.Node, lhs, rhsExpr ast.Expr) (stateAssignment, bool) {
	field, object := directStateField(src, lhs)
	if field == nil {
		return stateAssignment{}, false
	}
	named := enumType(field.Type())
	if named == nil {
		return stateAssignment{}, false
	}
	rhsField, rhsObject := directStateField(src, rhsExpr)
	if rhsField == field && rhsObject == object {
		return stateAssignment{}, false
	}
	to := enumCase(root, src, rhsExpr, named)
	rhs := info.TypeOf(rhsExpr)
	if to == nil && (rhs == nil || !types.Identical(rhs, named)) {
		return stateAssignment{}, false
	}
	route := transitionAt(root, src, stack, field, object, named)
	route.To = to
	at := anchor(root, src.pkg.Fset, lhs.Pos())
	route.WriteAt = &at
	return stateAssignment{route, field, object}, true
}

func transitionAt(root string, src functionSource, stack []ast.Node, field, object *types.Var, state *types.Named) Transition {
	out := Transition{Function: src.fn.FullName(), ObjectType: typeID(object.Type()), Field: field.Name(), StateType: typeID(state)}
	gctx := transitionGuardCtx{
		root: root, src: src, field: field, object: object, state: state, out: &out,
	}
	for i, node := range stack {
		switch n := node.(type) {
		case *ast.IfStmt:
			recordIfTransitionGuard(gctx, n, i, stack)
		case *ast.SwitchStmt:
			recordSwitchTransitionGuard(gctx, n, i, stack)
		}
	}
	return out
}

func recordSwitchTransitionGuard(ctx transitionGuardCtx, n *ast.SwitchStmt, idx int, stack []ast.Node) {
	if idx+2 >= len(stack) || n.Tag == nil {
		return
	}
	clause, ok := stack[idx+2].(*ast.CaseClause)
	if !ok || len(clause.List) != 1 || mayFallthrough(n) {
		return
	}
	gotField, gotObject := directStateField(ctx.src, n.Tag)
	if gotField == ctx.field && gotObject == ctx.object {
		ctx.out.From = enumCase(ctx.root, ctx.src, clause.List[0], ctx.state)
		return
	}
	if event := eventValue(ctx.root, ctx.src, n.Tag, clause.List[0], ctx.state); event != nil {
		ctx.out.Event = event
	}
}

func valueMapping(info *types.Info, sw *ast.SwitchStmt) bool {
	if sw.Init != nil {
		return false
	}
	if _, ok := ast.Unparen(sw.Tag).(*ast.Ident); !ok || len(sw.Body.List) == 0 {
		return false
	}
	for _, stmt := range sw.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok || !isConstantValueClause(info, clause) {
			return false
		}
	}
	return true
}

func isConstantValueClause(info *types.Info, clause *ast.CaseClause) bool {
	if len(clause.Body) != 1 {
		return false
	}
	ret, ok := clause.Body[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 || info.Types[ret.Results[0]].Value == nil {
		return false
	}
	for _, value := range clause.List {
		if info.Types[value].Value == nil {
			return false
		}
	}
	return true
}

type transitionGuardCtx struct {
	root   string
	src    functionSource
	field  *types.Var
	object *types.Var
	state  *types.Named
	out    *Transition
}

func recordIfTransitionGuard(ctx transitionGuardCtx, n *ast.IfStmt, idx int, stack []ast.Node) {
	if idx+1 >= len(stack) || (stack[idx+1] != n.Body && stack[idx+1] != n.Else) {
		return
	}
	truth := stack[idx+1] == n.Body
	ctx.out.Guards = append(ctx.out.Guards, Guard{anchor(ctx.root, ctx.src.pkg.Fset, n.Cond.Pos()), truth})
	if !truth {
		return
	}
	if event := conditionEvent(ctx.root, ctx.src, n.Cond, ctx.state); event != nil {
		ctx.out.Event = event
	}
	binary, ok := ast.Unparen(n.Cond).(*ast.BinaryExpr)
	if !ok || binary.Op != token.EQL {
		return
	}
	recordEQLStateFrom(ctx, binary.X, binary.Y)
	recordEQLStateFrom(ctx, binary.Y, binary.X)
}

func recordEQLStateFrom(ctx transitionGuardCtx, fExpr, valExpr ast.Expr) {
	if gf, goObj := directStateField(ctx.src, fExpr); gf == ctx.field && goObj == ctx.object {
		if from := enumCase(ctx.root, ctx.src, valExpr, ctx.state); from != nil {
			ctx.out.From = from
		}
	}
}

func eventValue(root string, src functionSource, input, value ast.Expr, state *types.Named) *EnumCase {
	got, _ := identObject(src, input).(*types.Var)
	if got == nil || !isParameter(src.fn, got) || !stableVariable(src, got) {
		return nil
	}
	event := enumType(got.Type())
	if event == nil || types.Identical(event, state) {
		return nil
	}
	return enumCase(root, src, value, event)
}

func conditionEvent(root string, src functionSource, expr ast.Expr, state *types.Named) *EnumCase {
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return nil
	}
	switch binary.Op {
	case token.EQL:
		if value := eventValue(root, src, binary.X, binary.Y, state); value != nil {
			return value
		}
		return eventValue(root, src, binary.Y, binary.X, state)
	case token.LAND:
		left := conditionEvent(root, src, binary.X, state)
		right := conditionEvent(root, src, binary.Y, state)
		if left == nil {
			return right
		}
		if right == nil || left.Value == right.Value {
			return left
		}
	}
	return nil
}

func mayFallthrough(sw *ast.SwitchStmt) bool {
	for _, node := range sw.Body.List {
		if clause, ok := node.(*ast.CaseClause); ok && clauseHasFallthrough(clause) {
			return true
		}
	}
	return false
}

func clauseHasFallthrough(clause *ast.CaseClause) bool {
	for _, stmt := range clause.Body {
		if branch, ok := stmt.(*ast.BranchStmt); ok && branch.Tok == token.FALLTHROUGH {
			return true
		}
	}
	return false
}

func isParameter(fn *types.Func, v *types.Var) bool {
	for param := range fn.Signature().Params().Variables() {
		if v == param {
			return true
		}
	}
	return false
}

func stateRoutes(root string, calls []callSource) map[*ast.CallExpr][]stateAssignment {
	byFunction := indexCrossPackageStateCalls(calls)
	out := make(map[*ast.CallExpr][]stateAssignment)
	for _, call := range calls {
		targets := byFunction[call.From]
		if len(targets) == 0 {
			continue
		}
		delete(byFunction, call.From)
		collectFunctionStateRoutes(root, call.source, targets, out)
	}
	return out
}

func indexCrossPackageStateCalls(calls []callSource) map[string]map[*ast.CallExpr]bool {
	byFunction := make(map[string]map[*ast.CallExpr]bool)
	for _, call := range calls {
		if call.Kind == "direct" && call.Package != call.source.pkg.PkgPath && call.fn.Signature().Recv() == nil {
			if byFunction[call.From] == nil {
				byFunction[call.From] = make(map[*ast.CallExpr]bool)
			}
			byFunction[call.From][call.expr] = true
		}
	}
	return byFunction
}

func collectFunctionStateRoutes(root string, src functionSource, targets map[*ast.CallExpr]bool, out map[*ast.CallExpr][]stateAssignment) {
	ast.PreorderStack(src.decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		expr, ok := node.(*ast.CallExpr)
		if !ok || !targets[expr] {
			return true
		}
		recordCallStateRoutes(root, src, stack, expr, out)
		return true
	})
}

func recordCallStateRoutes(root string, src functionSource, stack []ast.Node, expr *ast.CallExpr, out map[*ast.CallExpr][]stateAssignment) {
	for _, ancestor := range stack {
		sw, ok := ancestor.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil {
			continue
		}
		field, object := directStateField(src, sw.Tag)
		if field == nil || !isParameter(src.fn, object) || !stableVariable(src, object) {
			continue
		}
		state := enumType(field.Type())
		if state == nil {
			continue
		}
		route := transitionAt(root, src, stack, field, object, state)
		if route.From != nil {
			out[expr] = append(out[expr], stateAssignment{route, field, object})
		}
	}
}

func crossPackageWrites(calls []callSource, writes map[string][]stateAssignment, routes map[*ast.CallExpr][]stateAssignment, functions map[string]functionSource) []StateWrite {
	var out []StateWrite
	for _, call := range calls {
		for _, route := range routes[call.expr] {
			out = appendMatchingCrossWrites(out, call, route, writes[call.To], functions[call.To])
		}
	}
	return out
}

func appendMatchingCrossWrites(out []StateWrite, call callSource, route stateAssignment, calleeWrites []stateAssignment, calleeSrc functionSource) []StateWrite {
	for _, write := range calleeWrites {
		if route.field != write.field || !types.Identical(route.object.Type(), write.object.Type()) {
			continue
		}
		if !stableVariable(calleeSrc, write.object) {
			continue
		}
		if callPassesStateVar(call, write.object, route.object) {
			out = append(out, StateWrite{route.Transition, call.Call, write.Transition})
		}
	}
	return out
}

func callPassesStateVar(call callSource, targetParam, routeObject *types.Var) bool {
	params := call.fn.Signature().Params()
	for i := 0; i < params.Len() && i < len(call.expr.Args); i++ {
		if params.At(i) == targetParam && identObject(call.source, call.expr.Args[i]) == routeObject {
			return true
		}
	}
	return false
}

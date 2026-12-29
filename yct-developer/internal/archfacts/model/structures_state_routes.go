package model

import (
	"go/ast"
	"go/token"
	"go/types"
)

func switchDispatchFact(root string, src FunctionSource, info *types.Info, n *ast.SwitchStmt) (Dispatch, bool) {
	named := EnumType(info.TypeOf(n.Tag))
	if named == nil {
		return Dispatch{}, false
	}
	d := Dispatch{Type: TypeID(named), Function: src.Fn.FullName(), At: AnchorAt(root, src.Pkg.Fset, n.Switch), Form: "control_flow"}
	if ValueMapping(info, n) {
		d.Form = "constant_value_mapping"
	}
	for _, stmt := range n.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, expr := range clause.List {
			if value := EnumCaseValue(root, src, expr, named); value != nil {
				d.Cases = append(d.Cases, *value)
			}
		}
	}
	return d, len(d.Cases) > 0
}

func assignStateTransitions(root string, src FunctionSource, info *types.Info, stack []ast.Node, n *ast.AssignStmt) []StateAssignment {
	if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
		return nil
	}
	var writes []StateAssignment
	for i, lhs := range n.Lhs {
		if write, ok := assignItemTransition(root, src, info, stack, lhs, n.Rhs[i]); ok {
			writes = append(writes, write)
		}
	}
	return writes
}

func assignItemTransition(root string, src FunctionSource, info *types.Info, stack []ast.Node, lhs, rhsExpr ast.Expr) (StateAssignment, bool) {
	field, object := DirectStateField(src, lhs)
	if field == nil {
		return StateAssignment{}, false
	}
	named := EnumType(field.Type())
	if named == nil {
		return StateAssignment{}, false
	}
	rhsField, rhsObject := DirectStateField(src, rhsExpr)
	if rhsField == field && rhsObject == object {
		return StateAssignment{}, false
	}
	to := EnumCaseValue(root, src, rhsExpr, named)
	rhs := info.TypeOf(rhsExpr)
	if to == nil && (rhs == nil || !types.Identical(rhs, named)) {
		return StateAssignment{}, false
	}
	route := transitionAt(root, src, stack, field, object, named)
	route.To = to
	at := AnchorAt(root, src.Pkg.Fset, lhs.Pos())
	route.WriteAt = &at
	return StateAssignment{route, field, object}, true
}

func transitionAt(root string, src FunctionSource, stack []ast.Node, field, object *types.Var, state *types.Named) Transition {
	out := Transition{Function: src.Fn.FullName(), ObjectType: TypeID(object.Type()), Field: field.Name(), StateType: TypeID(state)}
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
	if !ok || len(clause.List) != 1 || MayFallthrough(n) {
		return
	}
	gotField, gotObject := DirectStateField(ctx.src, n.Tag)
	if gotField == ctx.field && gotObject == ctx.object {
		ctx.out.From = EnumCaseValue(ctx.root, ctx.src, clause.List[0], ctx.state)
		return
	}
	if event := eventValue(ctx.root, ctx.src, n.Tag, clause.List[0], ctx.state); event != nil {
		ctx.out.Event = event
	}
}

func ValueMapping(info *types.Info, sw *ast.SwitchStmt) bool {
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
	src    FunctionSource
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
	ctx.out.Guards = append(ctx.out.Guards, Guard{AnchorAt(ctx.root, ctx.src.Pkg.Fset, n.Cond.Pos()), truth})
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
	if gf, goObj := DirectStateField(ctx.src, fExpr); gf == ctx.field && goObj == ctx.object {
		if from := EnumCaseValue(ctx.root, ctx.src, valExpr, ctx.state); from != nil {
			ctx.out.From = from
		}
	}
}

func eventValue(root string, src FunctionSource, input, value ast.Expr, state *types.Named) *EnumCase {
	got, _ := IdentObject(src, input).(*types.Var)
	if got == nil || !IsParameter(src.Fn, got) || !StableVariable(src, got) {
		return nil
	}
	event := EnumType(got.Type())
	if event == nil || types.Identical(event, state) {
		return nil
	}
	return EnumCaseValue(root, src, value, event)
}

func conditionEvent(root string, src FunctionSource, expr ast.Expr, state *types.Named) *EnumCase {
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

func MayFallthrough(sw *ast.SwitchStmt) bool {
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

func IsParameter(fn *types.Func, v *types.Var) bool {
	for param := range fn.Signature().Params().Variables() {
		if v == param {
			return true
		}
	}
	return false
}

func stateRoutes(root string, calls []CallSource) map[*ast.CallExpr][]StateAssignment {
	byFunction := indexCrossPackageStateCalls(calls)
	out := make(map[*ast.CallExpr][]StateAssignment)
	for _, call := range calls {
		targets := byFunction[call.From]
		if len(targets) == 0 {
			continue
		}
		delete(byFunction, call.From)
		collectFunctionStateRoutes(root, call.Source, targets, out)
	}
	return out
}

func indexCrossPackageStateCalls(calls []CallSource) map[string]map[*ast.CallExpr]bool {
	byFunction := make(map[string]map[*ast.CallExpr]bool)
	for _, call := range calls {
		if call.Kind == "direct" && call.Package != call.Source.Pkg.PkgPath && call.Fn.Signature().Recv() == nil {
			if byFunction[call.From] == nil {
				byFunction[call.From] = make(map[*ast.CallExpr]bool)
			}
			byFunction[call.From][call.Expr] = true
		}
	}
	return byFunction
}

func collectFunctionStateRoutes(root string, src FunctionSource, targets map[*ast.CallExpr]bool, out map[*ast.CallExpr][]StateAssignment) {
	ast.PreorderStack(src.Decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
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

func recordCallStateRoutes(root string, src FunctionSource, stack []ast.Node, expr *ast.CallExpr, out map[*ast.CallExpr][]StateAssignment) {
	for _, ancestor := range stack {
		sw, ok := ancestor.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil {
			continue
		}
		field, object := DirectStateField(src, sw.Tag)
		if field == nil || !IsParameter(src.Fn, object) || !StableVariable(src, object) {
			continue
		}
		state := EnumType(field.Type())
		if state == nil {
			continue
		}
		route := transitionAt(root, src, stack, field, object, state)
		if route.From != nil {
			out[expr] = append(out[expr], StateAssignment{route, field, object})
		}
	}
}

func crossPackageWrites(calls []CallSource, writes map[string][]StateAssignment, routes map[*ast.CallExpr][]StateAssignment, functions map[string]FunctionSource) []StateWrite {
	var out []StateWrite
	for _, call := range calls {
		for _, route := range routes[call.Expr] {
			out = appendMatchingCrossWrites(out, call, route, writes[call.To], functions[call.To])
		}
	}
	return out
}

func appendMatchingCrossWrites(out []StateWrite, call CallSource, route StateAssignment, calleeWrites []StateAssignment, calleeSrc FunctionSource) []StateWrite {
	for _, write := range calleeWrites {
		if route.FieldVar != write.FieldVar || !types.Identical(route.ObjectVar.Type(), write.ObjectVar.Type()) {
			continue
		}
		if !StableVariable(calleeSrc, write.ObjectVar) {
			continue
		}
		if callPassesStateVar(call, write.ObjectVar, route.ObjectVar) {
			out = append(out, StateWrite{route.Transition, call.Call, write.Transition})
		}
	}
	return out
}

func callPassesStateVar(call CallSource, targetParam, routeObject *types.Var) bool {
	params := call.Fn.Signature().Params()
	for i := 0; i < params.Len() && i < len(call.Expr.Args); i++ {
		if params.At(i) == targetParam && IdentObject(call.Source, call.Expr.Args[i]) == routeObject {
			return true
		}
	}
	return false
}

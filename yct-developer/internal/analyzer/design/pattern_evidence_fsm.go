package design

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func stateOperand(expr ast.Expr) bool {
	name := strings.ToLower(astcore.ExprName(expr))
	name = name[strings.LastIndex(name, ".")+1:]
	return name == "from" || name == "current" || strings.HasSuffix(name, "state") || strings.HasSuffix(name, "status")
}

func stateType(t types.Type) bool {
	named, ok := t.(*types.Named)
	return ok && strings.HasSuffix(strings.ToLower(named.Obj().Name()), "state")
}

func transitionLookup(index *ast.IndexExpr, info *types.Info) bool {
	if directTransitionMap(index, info) {
		return true
	}
	first, ok := index.X.(*ast.IndexExpr)
	if !ok || info.TypeOf(first.X) == nil || info.TypeOf(first) == nil {
		return false
	}
	outer, ok := info.TypeOf(first.X).Underlying().(*types.Map)
	inner, nested := info.TypeOf(first).Underlying().(*types.Map)
	if !ok || !nested || (!stateOperand(first.Index) && !strings.Contains(strings.ToLower(astcore.ExprName(first.X)), "transition")) {
		return false
	}
	return types.Identical(outer.Key(), inner.Elem()) || (types.Identical(outer.Key(), inner.Key()) && types.Identical(inner.Elem(), types.Typ[types.Bool]))
}

func directTransitionMap(index *ast.IndexExpr, info *types.Info) bool {
	t := info.TypeOf(index.X)
	if t == nil || !strings.Contains(strings.ToLower(astcore.ExprName(index.X)), "transition") {
		return false
	}
	m, ok := t.Underlying().(*types.Map)
	return ok && types.Identical(m.Key(), m.Elem()) && (stateType(m.Key()) || stateOperand(index.Index))
}

func transitionSwitch(sw *ast.SwitchStmt, fn *ast.FuncDecl, info *types.Info) bool {
	if sw.Tag == nil || !(stateOperand(sw.Tag) || stateType(info.TypeOf(sw.Tag))) {
		return false
	}
	returnsState := switchFuncReturnsState(sw.Tag, fn, info)
	tagStr := types.ExprString(sw.Tag)
	states := map[string]bool{}
	var destinations []string
	for _, stmt := range sw.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok || len(cc.List) == 0 {
			continue
		}
		recordCaseStates(cc.List, states)
		if inspectTransitionCaseBody(cc.Body, tagStr, returnsState, info, &destinations) {
			return true
		}
	}
	// 状态展示值和状态同为字符串时，要求目标回到状态集合，或由显式转换函数返回。
	return anyDestInStates(destinations, states) || (len(destinations) > 0 && isTransitionFuncName(fn.Name.Name))
}

func switchFuncReturnsState(tag ast.Expr, fn *ast.FuncDecl, info *types.Info) bool {
	stType := info.TypeOf(tag)
	return fn.Type.Results != nil && len(fn.Type.Results.List) > 0 && stType != nil &&
		types.Identical(stType, info.TypeOf(fn.Type.Results.List[0].Type))
}

func anyDestInStates(destinations []string, states map[string]bool) bool {
	for _, dest := range destinations {
		if states[dest] {
			return true
		}
	}
	return false
}

func isTransitionFuncName(rawName string) bool {
	name := strings.ToLower(rawName)
	return strings.Contains(name, "transition") || strings.HasPrefix(name, "advance") || strings.HasPrefix(name, "next")
}

func recordCaseStates(exprs []ast.Expr, states map[string]bool) {
	for _, src := range exprs {
		states[types.ExprString(src)] = true
	}
}

func inspectTransitionCaseBody(body []ast.Stmt, tagStr string, returnsState bool, info *types.Info, destinations *[]string) bool {
	for _, step := range body {
		if isTransitionTagAssign(step, tagStr) || isTransitionReturnStep(step, returnsState, info, destinations) {
			return true
		}
	}
	return false
}

func isTransitionTagAssign(step ast.Stmt, tagStr string) bool {
	action, ok := step.(*ast.AssignStmt)
	return ok && len(action.Lhs) == 1 && types.ExprString(action.Lhs[0]) == tagStr && types.ExprString(action.Rhs[0]) != tagStr
}

func isTransitionReturnStep(step ast.Stmt, returnsState bool, info *types.Info, destinations *[]string) bool {
	action, ok := step.(*ast.ReturnStmt)
	if !ok || len(action.Results) == 0 {
		return false
	}
	next := ast.Unparen(action.Results[0])
	if cmp, ok := next.(*ast.BinaryExpr); ok && cmp.Op == token.EQL && destinationOperand(cmp.X) {
		return true
	}
	if returnsState && info.Types[next].Value != nil {
		*destinations = append(*destinations, types.ExprString(next))
	}
	return false
}

func destinationOperand(expr ast.Expr) bool {
	name := strings.ToLower(astcore.ExprName(expr))
	switch name[strings.LastIndex(name, ".")+1:] {
	case "to", "next", "nextstate", "target", "tostate":
		return true
	}
	return false
}

func transitionGuard(expr *ast.BinaryExpr, fn *ast.FuncDecl) bool {
	if expr.Op != token.LAND && expr.Op != token.LOR {
		return false
	}
	a, ok := ast.Unparen(expr.X).(*ast.BinaryExpr)
	b, ok2 := ast.Unparen(expr.Y).(*ast.BinaryExpr)
	if !ok || !ok2 || (a.Op != token.EQL && a.Op != token.NEQ) || a.Op != b.Op {
		return false
	}
	return stateOperand(a.X) && destinationOperand(b.X) && fn.Type.Params.NumFields() >= 2
}

// DispatchStatement reports whether stmt dispatches a call or returns a call result.
func DispatchStatement(stmt ast.Stmt) bool {
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		_, ok := s.X.(*ast.CallExpr)
		return ok
	case *ast.ReturnStmt:
		for _, v := range s.Results {
			if _, ok := v.(*ast.CallExpr); ok {
				return true
			}
		}
	}
	return false
}

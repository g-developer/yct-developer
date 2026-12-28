package crosslang

import (
	"go/ast"
	"go/token"
	"strconv"
)

func unwrapAddrExpr(expr ast.Expr) ast.Expr {
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		return unary.X
	}
	return expr
}

func valueSpecIsErrgroup(x *ast.ValueSpec, groupObj *ast.Object, imports map[string]string) bool {
	if advancedMatchesRegisteredType(x.Type, imports, "errgroup") {
		for _, id := range x.Names {
			if id.Obj == groupObj {
				return true
			}
		}
	}
	for i, id := range x.Names {
		if id.Obj != groupObj || i >= len(x.Values) {
			continue
		}
		if literal, ok := unwrapAddrExpr(x.Values[i]).(*ast.CompositeLit); ok && advancedMatchesRegisteredType(literal.Type, imports, "errgroup") {
			return true
		}
	}
	return false
}

func isErrgroupRHS(rhs ast.Expr, imports map[string]string) bool {
	if c, ok := rhs.(*ast.CallExpr); ok && advancedImportedCall(c, imports, "golang.org/x/sync/errgroup", "WithContext") {
		return true
	}
	unwrapped := unwrapAddrExpr(rhs)
	if call, ok := unwrapped.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if fnID, ok := call.Fun.(*ast.Ident); ok && fnID.Name == "new" && fnID.Obj == nil && advancedMatchesRegisteredType(call.Args[0], imports, "errgroup") {
			return true
		}
	}
	literal, ok := unwrapped.(*ast.CompositeLit)
	return ok && advancedMatchesRegisteredType(literal.Type, imports, "errgroup")
}

func assignStmtIsErrgroup(x *ast.AssignStmt, groupObj *ast.Object, imports map[string]string) bool {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			continue
		}
		if id, ok := x.Lhs[i].(*ast.Ident); ok && id.Obj == groupObj && isErrgroupRHS(rhs, imports) {
			return true
		}
	}
	return false
}

func isErrgroupGroupIdent(group *ast.Ident, imports map[string]string) bool {
	if field, ok := group.Obj.Decl.(*ast.Field); ok {
		typ := field.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		return advancedMatchesRegisteredType(typ, imports, "errgroup")
	}
	declaration, ok := group.Obj.Decl.(ast.Node)
	if !ok {
		return false
	}
	found := false
	advancedWalkOwn(declaration, func(n ast.Node) {
		if x, ok := n.(*ast.ValueSpec); ok {
			found = found || valueSpecIsErrgroup(x, group.Obj, imports)
		} else if x, ok := n.(*ast.AssignStmt); ok {
			found = found || assignStmtIsErrgroup(x, group.Obj, imports)
		}
	})
	return found
}

func advancedErrgroupGo(call *ast.CallExpr, imports map[string]string) bool {
	name, method := advancedSelector(call.Fun)
	if method != "Go" || name == "" {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	group, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || group.Obj == nil {
		return false
	}
	return isErrgroupGroupIdent(group, imports)
}

func findEnclosingLoopForCall(body *ast.BlockStmt, call *ast.CallExpr) ast.Node {
	var loop ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil || call.Pos() < n.Pos() || call.End() > n.End() {
			return false
		}
		if _, ok := n.(*ast.ForStmt); ok && loop == nil {
			loop = n
		} else if _, ok := n.(*ast.RangeStmt); ok && loop == nil {
			loop = n
		}
		return true
	})
	return loop
}

func errgroupSafeInEnclosingLoop(fn *ast.FuncDecl, call *ast.CallExpr, group *ast.Ident) bool {
	loop := findEnclosingLoopForCall(fn.Body, call)
	if loop == nil {
		return true
	}
	if group.Obj == nil || group.Obj.Pos() >= loop.Pos() {
		return false
	}
	reassigned := false
	advancedWalkOwn(loop, func(n ast.Node) {
		if assign, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range assign.Lhs {
				if advancedSameReference(group, lhs) {
					reassigned = true
				}
			}
		}
	})
	return !reassigned
}

func blockSetLimitState(stmt ast.Stmt, group *ast.Ident) (matched bool, valid bool) {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false, false
	}
	c, ok := es.X.(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return false, false
	}
	s, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "SetLimit" {
		return false, false
	}
	id, ok := s.X.(*ast.Ident)
	if !ok || id.Obj != group.Obj || id.Name != group.Name {
		return false, false
	}
	limit, ok := c.Args[0].(*ast.BasicLit)
	if !ok {
		return true, false
	}
	v, err := strconv.Atoi(limit.Value)
	return true, err == nil && v >= 0
}

func advancedErrgroupLimited(fn *ast.FuncDecl, call *ast.CallExpr) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	group, _ := ast.Unparen(sel.X).(*ast.Ident)
	if !errgroupSafeInEnclosingLoop(fn, call, group) {
		return false
	}
	limited := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok || call.Pos() < block.Pos() || call.End() > block.End() {
			return true
		}
		for _, stmt := range block.List {
			if stmt.End() >= call.Pos() {
				break
			}
			if matched, valid := blockSetLimitState(stmt, group); matched {
				limited = valid
			}
		}
		return true
	})
	return limited
}

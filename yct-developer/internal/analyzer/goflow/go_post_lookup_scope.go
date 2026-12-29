package goflow

import (
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// SQL 来源保留触发字面量和执行守卫；未知控制流不构成证明。
type conflictSQLFact struct {
	text     string
	origins  map[token.Pos]bool
	guard    ast.Expr
	guardPos token.Pos
	known    bool
}

type conflictSQLScope map[*ast.Object]conflictSQLFact

func (scope conflictSQLScope) invalidate(obj *ast.Object) {
	if fact, ok := scope[obj]; ok {
		scope[obj] = conflictSQLFact{origins: fact.origins}
	}
}

func conflictGoConstant(e ast.Expr) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		if x.Obj == nil && (x.Name == "nil" || x.Name == "true" || x.Name == "false") {
			return true
		}
		return x.Obj != nil && x.Obj.Kind == ast.Con
	case *ast.UnaryExpr:
		return (x.Op == token.SUB || x.Op == token.ADD) && conflictGoConstant(x.X)
	}
	return false
}

func conflictSQLExpr(e ast.Expr, scope conflictSQLScope) conflictSQLFact {
	switch x := ast.Unparen(e).(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			return conflictSQLFact{text: astcore.UnquoteGoStringLit(x.Value), origins: map[token.Pos]bool{x.Pos(): true}, known: true}
		}
	case *ast.Ident:
		return scope[x.Obj]
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return conflictJoinSQL(conflictSQLExpr(x.X, scope), conflictSQLExpr(x.Y, scope))
		}
	}
	return conflictSQLFact{}
}

func conflictJoinSQL(a, b conflictSQLFact) conflictSQLFact {
	f := conflictSQLFact{}
	if len(a.origins)+len(b.origins) != 0 {
		f.origins = make(map[token.Pos]bool, len(a.origins)+len(b.origins))
		for p := range a.origins {
			f.origins[p] = true
		}
		for p := range b.origins {
			f.origins[p] = true
		}
	}
	// 未知的后缀不能充当证明，也不能掩盖同一冲突语句的另一次执行。
	if !a.known || !b.known || (a.guard != nil && b.guard != nil && !conflictSameExpr(a.guard, b.guard)) {
		return f
	}
	f.text, f.known = a.text+b.text, true
	f.guard, f.guardPos = a.guard, a.guardPos
	if f.guard == nil {
		f.guard, f.guardPos = b.guard, b.guardPos
	}
	return f
}

func conflictSameExpr(a, b ast.Expr) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if sameGuardValue(a, b) {
		return true
	}
	return conflictSameCompoundExpr(ast.Unparen(a), ast.Unparen(b))
}

func conflictSameCompoundExpr(ua, ub ast.Expr) bool {
	if xb, ok := ua.(*ast.BinaryExpr); ok {
		yb, ok := ub.(*ast.BinaryExpr)
		return ok && xb.Op == yb.Op && conflictSameExpr(xb.X, yb.X) && conflictSameExpr(xb.Y, yb.Y)
	}
	if xu, ok := ua.(*ast.UnaryExpr); ok {
		yu, ok := ub.(*ast.UnaryExpr)
		return ok && xu.Op == yu.Op && conflictSameExpr(xu.X, yu.X)
	}
	return false
}

func conflictRoot(e ast.Expr) *ast.Ident {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return x
	case *ast.SelectorExpr:
		return conflictRoot(x.X)
	case *ast.IndexExpr:
		return conflictRoot(x.X)
	case *ast.StarExpr:
		return conflictRoot(x.X)
	}
	return nil
}

func collectConflictRoots(expressions []ast.Expr) (map[*ast.Object]bool, map[string]bool) {
	roots := map[*ast.Object]bool{}
	names := map[string]bool{}
	for _, e := range expressions {
		if e == nil {
			continue
		}
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if id.Obj != nil {
					roots[id.Obj] = true
				} else {
					names[id.Name] = true
				}
			}
			return true
		})
	}
	return roots, names
}

func conflictNodeWriteExprs(n ast.Node) []ast.Expr {
	switch x := n.(type) {
	case *ast.AssignStmt:
		return x.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{x.X}
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return []ast.Expr{x.X}
		}
	}
	return nil
}

func conflictWritesHitRoot(n ast.Node, roots map[*ast.Object]bool, names map[string]bool) bool {
	for _, e := range conflictNodeWriteExprs(n) {
		id := conflictRoot(e)
		if id != nil && ((id.Obj != nil && roots[id.Obj]) || (id.Obj == nil && names[id.Name])) {
			return true
		}
	}
	return false
}

// 根变量被写入后，其选择器和守卫均不再构成原值证据。
func conflictUnchanged(node ast.Node, from, to token.Pos, expressions ...ast.Expr) bool {
	roots, names := collectConflictRoots(expressions)
	valid := true
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil || !valid {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok || n.End() <= from || n.Pos() >= to {
			return false
		}
		if n.Pos() > from && conflictWritesHitRoot(n, roots, names) {
			valid = false
		}
		return valid
	})
	return valid
}

func conflictUpdateSQL(stmt ast.Stmt, scope conflictSQLScope) {
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		conflictUpdateAssignSQL(x, scope)
	case *ast.DeclStmt:
		conflictUpdateDeclSQL(x, scope)
	}
}

func conflictUpdateAssignSQL(x *ast.AssignStmt, scope conflictSQLScope) {
	values := make([]conflictSQLFact, len(x.Lhs))
	for i := range x.Lhs {
		if i < len(x.Rhs) {
			values[i] = conflictSQLExpr(x.Rhs[i], scope)
		}
	}
	for i, lhs := range x.Lhs {
		applyAssignSQLUpdate(x.Tok, lhs, values[i], scope)
	}
}

func applyAssignSQLUpdate(tok token.Token, lhs ast.Expr, value conflictSQLFact, scope conflictSQLScope) {
	id, ok := lhs.(*ast.Ident)
	if !ok || id.Obj == nil {
		return
	}
	if tok != token.ADD_ASSIGN && tok != token.ASSIGN && tok != token.DEFINE {
		scope.invalidate(id.Obj)
		return
	}
	if tok == token.ADD_ASSIGN || !value.known {
		value = conflictJoinSQL(scope[id.Obj], value)
	}
	delete(scope, id.Obj)
	if value.known || len(value.origins) != 0 {
		scope[id.Obj] = value
	}
}

func conflictUpdateDeclSQL(x *ast.DeclStmt, scope conflictSQLScope) {
	decl, ok := x.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range decl.Specs {
		v, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, id := range v.Names {
			delete(scope, id.Obj)
			if i < len(v.Values) {
				if f := conflictSQLExpr(v.Values[i], scope); f.known || len(f.origins) != 0 {
					scope[id.Obj] = f
				}
			}
		}
	}
}

func conflictCopyScope(scope conflictSQLScope) conflictSQLScope {
	copy := make(conflictSQLScope, len(scope))
	for k, v := range scope {
		copy[k] = v
	}
	return copy
}

func conflictExecCallFromStmt(write ast.Stmt) (*ast.AssignStmt, *ast.CallExpr) {
	if as, call := guardAssignment(write); call != nil {
		return as, call
	}
	switch x := write.(type) {
	case *ast.ExprStmt:
		call, _ := x.X.(*ast.CallExpr)
		return nil, call
	case *ast.AssignStmt:
		if len(x.Rhs) == 1 {
			call, _ := x.Rhs[0].(*ast.CallExpr)
			return nil, call
		}
	}
	return nil, nil
}

func conflictExec(stmt ast.Stmt) (*ast.CallExpr, ast.Expr, bool) {
	write := stmt
	if branch, ok := stmt.(*ast.IfStmt); ok && branch.Init != nil {
		write = branch.Init
	}
	as, call := conflictExecCallFromStmt(write)
	if call == nil {
		return nil, nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Exec" && sel.Sel.Name != "ExecContext") {
		return nil, nil, false
	}
	if as == nil {
		return call, nil, false
	}
	errExpr := as.Lhs[len(as.Lhs)-1]
	if id, ok := errExpr.(*ast.Ident); ok && id.Name == "_" {
		return call, nil, false
	}
	return call, errExpr, write != stmt
}

package fingerprints

import (
	"go/ast"
	"go/token"
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

func detectEarlyCacheInvalidation(g goSiteContext, emit goSiteEmitter) {
	body := g.fn.Body.List
	if len(body) != 3 {
		return
	}
	drop := directCall(body[0])
	write := directCall(body[1])
	if !isSyncMapSingleKeyDBDelete(g, drop, write) {
		return
	}
	if returnsSameError(body[1], body[2]) {
		emit("sync_map_delete_before_db_delete")
	}
}

func isSyncMapSingleKeyDBDelete(g goSiteContext, drop, write *ast.CallExpr) bool {
	if drop == nil || write == nil || len(drop.Args) != 1 || g.method(drop.Fun, "sync", "Map") != "Delete" {
		return false
	}
	method := g.dbMethod(write)
	if method != "Exec" && method != "ExecContext" {
		return false
	}
	query, index, ok := sqlArgument(method, write)
	return ok && len(write.Args) == index+2 && sameGoBinding(drop.Args[0], write.Args[index+1]) &&
		analyzer.IsSingleKeyDelete(query)
}

func returnsSameError(assignStmt, returnStmt ast.Stmt) bool {
	assignment, assigned := assignStmt.(*ast.AssignStmt)
	ret, returned := returnStmt.(*ast.ReturnStmt)
	return assigned && returned && len(assignment.Lhs) == 2 && len(ret.Results) == 1 &&
		sameGoBinding(assignment.Lhs[1], ret.Results[0])
}

func detectGoroutinePanic(g goSiteContext, emit goSiteEmitter) {
	inspectGoBody(g.fn.Body, func(n ast.Node) {
		spawn, ok := n.(*ast.GoStmt)
		if !ok {
			return
		}
		lit, ok := spawn.Call.Fun.(*ast.FuncLit)
		if !ok || len(lit.Body.List) != 1 {
			return
		}
		call := directCall(lit.Body.List[0])
		if call != nil && len(call.Args) == 1 && g.builtin(call.Fun, "panic") {
			emit("direct_unrecovered_goroutine_panic")
		}
	})
}

func goStringLiteral(expr ast.Expr) (string, bool) {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		value, err := strconv.Unquote(lit.Value)
		return value, err == nil
	}
	return "", false
}

var sensitiveSecretEnvKeys = map[string]bool{
	"JWT_SECRET":        true,
	"API_KEY":           true,
	"DB_PASSWORD":       true,
	"DATABASE_PASSWORD": true,
	"AUTH_TOKEN":        true,
	"SIGNING_KEY":       true,
	"CLIENT_SECRET":     true,
	"SESSION_SECRET":    true,
}

func detectHardcodedSecretFallback(g goSiteContext, emit goSiteEmitter) {
	body := g.fn.Body.List
	if len(body) != 3 {
		return
	}
	target, key, ok := secretEnvBinding(g, body[0])
	if !ok || !sensitiveSecretEnvKeys[key] {
		return
	}
	if !hasEmptyFallbackGuard(body[1], target) {
		return
	}
	if ret, returned := body[2].(*ast.ReturnStmt); returned && len(ret.Results) == 1 && sameGoBinding(ret.Results[0], target) {
		emit("hardcoded_secret_env_fallback:" + key)
	}
}

func secretEnvBinding(g goSiteContext, stmt ast.Stmt) (ast.Expr, string, bool) {
	binding, ok := stmt.(*ast.AssignStmt)
	if !ok || len(binding.Lhs) != 1 {
		return nil, "", false
	}
	get := directCall(binding)
	if get == nil || !g.imported(get.Fun, "os", "Getenv") || len(get.Args) != 1 {
		return nil, "", false
	}
	key, ok := goStringLiteral(get.Args[0])
	return binding.Lhs[0], key, ok
}

func hasEmptyFallbackGuard(stmt ast.Stmt, target ast.Expr) bool {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Init != nil || guard.Else != nil || len(guard.Body.List) != 1 {
		return false
	}
	return isEmptyComparison(guard.Cond, target) && isNonEmptyStringAssign(guard.Body.List[0], target)
}

func isEmptyComparison(expr, target ast.Expr) bool {
	cond, ok := expr.(*ast.BinaryExpr)
	if !ok || cond.Op != token.EQL || !sameGoBinding(cond.X, target) {
		return false
	}
	value, ok := goStringLiteral(cond.Y)
	return ok && value == ""
}

func isNonEmptyStringAssign(stmt ast.Stmt, target ast.Expr) bool {
	fallback, ok := stmt.(*ast.AssignStmt)
	if !ok || fallback.Tok != token.ASSIGN || len(fallback.Lhs) != 1 || len(fallback.Rhs) != 1 ||
		!sameGoBinding(fallback.Lhs[0], target) {
		return false
	}
	value, ok := goStringLiteral(fallback.Rhs[0])
	return ok && value != ""
}

func detectFinancialFloat(g goSiteContext, emit goSiteEmitter) {
	for _, field := range g.fn.Type.Params.List {
		if !g.builtin(field.Type, "float64") && !g.builtin(field.Type, "float32") {
			continue
		}
		for _, name := range field.Names {
			if analyzer.IsFinancialFloatParameter(field, name) {
				emit("financial_float_parameter:" + name.Name)
			}
		}
	}
}

func detectDiscardedFailure(g goSiteContext, emit goSiteEmitter) {
	if !hasTwoResultsEndingInError(g) {
		return
	}
	// 只接受绑定到同一错误的紧邻分支。其它错误处理留给更完整的控制流分析。
	for i, stmt := range g.fn.Body.List {
		guard, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		errExpr, ok := nilGuardErrExpr(g, guard)
		if !ok {
			continue
		}
		origin := guard.Init
		if origin == nil && i > 0 {
			origin = g.fn.Body.List[i-1]
		}
		if call := discardedFailureCall(origin, errExpr); call != nil {
			emitDiscardedFailureCall(g, call, emit)
		}
	}
}

func hasTwoResultsEndingInError(g goSiteContext) bool {
	results := g.fn.Type.Results
	return results != nil && len(results.List) == 2 && len(results.List[1].Names) <= 1 &&
		g.builtin(results.List[1].Type, "error")
}

func nilGuardErrExpr(g goSiteContext, guard *ast.IfStmt) (ast.Expr, bool) {
	if guard.Else != nil || len(guard.Body.List) != 1 {
		return nil, false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 || !g.builtin(ret.Results[0], "nil") || !g.builtin(ret.Results[1], "nil") {
		return nil, false
	}
	cond, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return nil, false
	}
	if g.builtin(cond.Y, "nil") {
		return cond.X, true
	}
	if g.builtin(cond.X, "nil") {
		return cond.Y, true
	}
	return nil, false
}

func discardedFailureCall(origin ast.Stmt, errExpr ast.Expr) *ast.CallExpr {
	asn, ok := origin.(*ast.AssignStmt)
	if !ok || len(asn.Lhs) != 2 || !sameGoBinding(asn.Lhs[1], errExpr) {
		return nil
	}
	return directCall(asn)
}

func emitDiscardedFailureCall(g goSiteContext, call *ast.CallExpr, emit goSiteEmitter) {
	if g.imported(call.Fun, "os", "ReadFile") && len(call.Args) == 1 {
		emit("readfile_error_returned_as_nil")
		return
	}
	method := g.dbMethod(call)
	if (method == "Query" && len(call.Args) >= 1) || (method == "QueryContext" && len(call.Args) >= 2) {
		emit("sql_query_error_returned_as_nil:" + method)
	}
}

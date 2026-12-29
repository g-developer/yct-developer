package fingerprints

import (
	"go/ast"
	"path/filepath"
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

type goSiteContext struct {
	fn      *ast.FuncDecl
	imports map[string]string
}

type goSiteEmitter func(string)

type narrowGoProducer struct {
	id     string
	detect func(goSiteContext, goSiteEmitter)
}

var NarrowGoProducers = []narrowGoProducer{
	{"batch_n_plus_1_io", detectBatchSQLIO},
	{UnboundedQueryFingerprint, detectUnboundedGoQuery},
	{"cache_db_race_invalidation", detectEarlyCacheInvalidation},
	{"goroutine_panic_isolation", detectGoroutinePanic},
	{"secret_or_auth_boundary", detectHardcodedSecretFallback},
	{"precision_and_time_boundary", detectFinancialFloat},
	{"silent_fail_closed_drop", detectDiscardedFailure},
}

func goImportBindings(file *ast.File) map[string]string {
	bindings := make(map[string]string)
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := filepath.Base(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		bindings[name] = path
	}
	return bindings
}

func (g goSiteContext) imported(expr ast.Expr, path, name string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Obj == nil && g.imports[id.Name] == path
}

func (g goSiteContext) builtin(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name && id.Obj == nil && g.imports[name] == "" && g.imports["."] == ""
}

func boundField(expr ast.Expr) *ast.Field {
	id, ok := expr.(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil
	}
	field, _ := id.Obj.Decl.(*ast.Field)
	return field
}

func (g goSiteContext) method(expr ast.Expr, path, receiver string) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	field := boundField(sel.X)
	if field != nil {
		if ptr, ok := field.Type.(*ast.StarExpr); ok && g.imported(ptr.X, path, receiver) {
			return sel.Sel.Name
		}
	}
	return ""
}

func (g goSiteContext) dbMethod(call *ast.CallExpr) string {
	return g.method(call.Fun, "database/sql", "DB")
}

func sqlArgumentIndex(method string) int {
	switch method {
	case "QueryContext", "QueryRowContext", "ExecContext":
		return 1
	case "Query", "QueryRow", "Exec":
		return 0
	default:
		return -1
	}
}

func sqlArgument(method string, call *ast.CallExpr) (string, int, bool) {
	index := sqlArgumentIndex(method)
	if index < 0 || len(call.Args) <= index {
		return "", 0, false
	}
	query, ok := goStringLiteral(call.Args[index])
	return query, index, ok
}

func directCall(stmt ast.Stmt) *ast.CallExpr {
	var expr ast.Expr
	switch st := stmt.(type) {
	case *ast.ExprStmt:
		expr = st.X
	case *ast.AssignStmt:
		if len(st.Rhs) == 1 {
			expr = st.Rhs[0]
		}
	}
	call, _ := expr.(*ast.CallExpr)
	return call
}

func inspectGoBody(body *ast.BlockStmt, visit func(ast.Node)) {
	ast.Inspect(body, func(n ast.Node) bool {
		if _, nested := n.(*ast.FuncLit); nested {
			return false
		}
		visit(n)
		return true
	})
}

func detectBatchSQLIO(g goSiteContext, emit goSiteEmitter) {
	inspectGoBody(g.fn.Body, func(n ast.Node) {
		loop, ok := n.(*ast.RangeStmt)
		if !ok {
			return
		}
		field := boundField(loop.X)
		if field == nil {
			return
		}
		if slice, ok := field.Type.(*ast.ArrayType); !ok || slice.Len != nil {
			return
		}
		for _, stmt := range loop.Body.List {
			call := directCall(stmt)
			if call == nil {
				continue
			}
			method := g.dbMethod(call)
			if index := sqlArgumentIndex(method); index >= 0 && len(call.Args) > index && analyzer.IsSQLCallWithArgs("db."+method, len(call.Args)) {
				emit("sql_db_in_slice_range:" + method)
			}
		}
	})
}

func detectUnboundedGoQuery(g goSiteContext, emit goSiteEmitter) {
	inspectGoBody(g.fn.Body, func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		method := g.dbMethod(call)
		if method != "Query" && method != "QueryContext" {
			return
		}
		if query, _, ok := sqlArgument(method, call); ok && isUnboundedSelect(query) {
			emit("sql_db_unbounded_select:" + method)
		}
	})
}

func isUnboundedSelect(query string) bool {
	text, ok := stripSQLCommentsAndLiterals(query)
	return ok && balancedSQLParentheses(text) && analyzer.IsSimpleUnboundedSelect(text)
}

func sameGoBinding(a, b ast.Expr) bool {
	left, ok := a.(*ast.Ident)
	right, rightOK := b.(*ast.Ident)
	return ok && rightOK && left.Obj != nil && left.Obj == right.Obj
}

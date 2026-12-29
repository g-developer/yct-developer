package arch

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

func advancedRetryCall(call *ast.CallExpr, imports map[string]string) bool {
	_, method := advancedSelector(call.Fun)
	p := advancedCallPackage(call, imports)
	return (advancedPackageFamily(p, "github.com/avast/retry-go") && method == "Do") ||
		(advancedPackageFamily(p, "github.com/cenkalti/backoff") && (method == "Retry" || method == "RetryNotify" || method == "RetryWithData")) ||
		(p == "github.com/sethvargo/go-retry" && method == "Do")
}

func advancedPackageFamily(pkg, root string) bool {
	return pkg == root || strings.HasPrefix(pkg, root+"/")
}

func isStdOrCommonDBPkg(p string) bool {
	return p == "database/sql" || p == "github.com/jmoiron/sqlx" || advancedPackageFamily(p, "github.com/jackc/pgx")
}

func advancedDatabaseType(expr ast.Expr, imports map[string]string, transactionOnly bool) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	pkg, name := advancedSelector(expr)
	p := imports[pkg]
	if p == "gorm.io/gorm" && name == "DB" {
		return true
	}
	if name == "Tx" {
		return isStdOrCommonDBPkg(p)
	}
	return !transactionOnly && (name == "DB" || name == "Conn" || name == "Pool") && isStdOrCommonDBPkg(p)
}

var (
	advancedDBOpenPackages = map[string]bool{
		"database/sql":            true,
		"github.com/jmoiron/sqlx": true,
		"gorm.io/gorm":            true,
	}
	advancedDBOpenMethods   = map[string]bool{"Open": true, "Connect": true}
	advancedDBBeginMethods  = map[string]bool{"Begin": true, "BeginTx": true, "BeginTxx": true}
	advancedDBEndMethods    = map[string]bool{"Commit": true, "Rollback": true}
	advancedRouterFactories = map[string]map[string]bool{
		"github.com/go-chi/chi/v5": {"NewRouter": true},
		"github.com/gin-gonic/gin": {"New": true},
	}
	advancedMiddlewareChains = map[string]map[string]bool{
		"github.com/justinas/alice": {"New": true},
	}
)

type advTxScanner struct {
	imports map[string]string
	add     advancedGoReporter
	db      map[*ast.Object]bool
	closing map[*ast.Object]bool
}

func copyAdvTxOpenSet(open map[*ast.Object]bool) map[*ast.Object]bool {
	out := make(map[*ast.Object]bool, len(open))
	for key := range open {
		out[key] = true
	}
	return out
}

func (s *advTxScanner) recordAssignPair(id *ast.Ident, call *ast.CallExpr, open map[*ast.Object]bool) {
	_, method := advancedSelector(call.Fun)
	if advancedDBOpenPackages[advancedCallPackage(call, s.imports)] && advancedDBOpenMethods[method] {
		s.db[id.Obj] = true
	}
	if !advancedDBBeginMethods[method] {
		return
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	receiver, known := sel.X.(*ast.Ident)
	if s.closing[id.Obj] || (known && s.db[receiver.Obj]) {
		open[id.Obj] = true
		s.db[id.Obj] = true
	}
}

func (s *advTxScanner) recordAssign(assign *ast.AssignStmt, open map[*ast.Object]bool) {
	for i, rhs := range assign.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(assign.Lhs) {
			continue
		}
		if id, ok := assign.Lhs[i].(*ast.Ident); ok && id.Obj != nil {
			s.recordAssignPair(id, call, open)
		}
	}
}

func collectTxCallbackObjs(params *ast.FieldList, imports map[string]string) map[*ast.Object]bool {
	callback := map[*ast.Object]bool{}
	for _, field := range params.List {
		if !advancedDatabaseType(field.Type, imports, true) {
			continue
		}
		if len(field.Names) == 0 {
			callback[nil] = true
		}
		for _, id := range field.Names {
			callback[id.Obj] = true
		}
	}
	return callback
}

func (s *advTxScanner) inspectTxCallbackArgs(call *ast.CallExpr) {
	_, method := advancedSelector(call.Fun)
	pgxCallback := (method == "BeginFunc" || method == "BeginTxFunc") &&
		advancedPackageFamily(advancedCallPackage(call, s.imports), "github.com/jackc/pgx")
	if method != "Transaction" && method != "WithTransaction" && method != "WithTx" && !pgxCallback {
		return
	}
	for _, arg := range call.Args {
		lit, ok := arg.(*ast.FuncLit)
		if !ok || lit.Type.Params == nil {
			continue
		}
		if callback := collectTxCallbackObjs(lit.Type.Params, s.imports); len(callback) > 0 {
			s.scan(lit.Body, callback)
		}
	}
}

func (s *advTxScanner) inspectCall(call *ast.CallExpr, open map[*ast.Object]bool) {
	_, method := advancedSelector(call.Fun)
	if advancedDBEndMethods[method] {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				delete(open, id.Obj)
			}
		}
	}
	if len(open) > 0 && advancedRetryCall(call, s.imports) {
		s.add(protocol.SigGoTransactionRetry, protocol.DomainDataPipeline, call,
			"A retry decorator executes inside a visible transaction boundary; retries can retain locks or reuse an aborted transaction.",
			"Confirm database/driver semantics and retry the complete transaction when appropriate; check idempotency before replaying effects.")
	}
	s.inspectTxCallbackArgs(call)
}

func (s *advTxScanner) scan(body *ast.BlockStmt, open map[*ast.Object]bool) {
	for _, stmt := range body.List {
		if _, deferred := stmt.(*ast.DeferStmt); deferred {
			continue
		}
		if assign, ok := stmt.(*ast.AssignStmt); ok {
			s.recordAssign(assign, open)
		}
		ast.Inspect(stmt, func(n ast.Node) bool {
			if b, ok := n.(*ast.BlockStmt); ok {
				branch := copyAdvTxOpenSet(open)
				s.scan(b, branch)
				for key := range open {
					if !branch[key] {
						delete(open, key)
					}
				}
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok {
				s.inspectCall(call, open)
			}
			return true
		})
		if _, returned := stmt.(*ast.ReturnStmt); returned {
			break
		}
	}
}

func advancedGoTransactions(fn *ast.FuncDecl, imports map[string]string, add advancedGoReporter) {
	db := map[*ast.Object]bool{}
	for _, field := range fn.Type.Params.List {
		if advancedDatabaseType(field.Type, imports, false) {
			for _, id := range field.Names {
				db[id.Obj] = true
			}
		}
	}
	closing := map[*ast.Object]bool{}
	advancedWalkOwn(fn.Body, func(n ast.Node) {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Commit" || sel.Sel.Name == "Rollback") {
				if id, ok := sel.X.(*ast.Ident); ok && id.Obj != nil {
					closing[id.Obj] = true
				}
			}
		}
	})
	scanner := &advTxScanner{imports: imports, add: add, db: db, closing: closing}
	scanner.scan(fn.Body, map[*ast.Object]bool{})
}

func classifyMiddlewareRole(expr ast.Expr) string {
	if c, ok := expr.(*ast.CallExpr); ok {
		expr = c.Fun
	}
	name := ""
	switch x := expr.(type) {
	case *ast.SelectorExpr:
		name = x.Sel.Name
	case *ast.Ident:
		name = x.Name
	}
	switch strings.ToLower(name) {
	case "authenticate", "authentication", "authn", "basicauth", "jwt", "requireauth":
		return "authentication"
	case "authorize", "authorization", "authz", "requirerole", "requirepermission":
		return "authorization"
	case "recoverer", "recovery":
		return "recovery"
	}
	return ""
}

func checkMiddlewareArgOrder(args []ast.Expr, add advancedGoReporter) {
	firstAuthorization := -1
	authenticated, recovered := false, false
	for i, arg := range args {
		switch classifyMiddlewareRole(arg) {
		case "authorization":
			if firstAuthorization < 0 && !authenticated {
				firstAuthorization = i
			}
		case "authentication":
			authenticated = true
			if firstAuthorization >= 0 {
				add(protocol.SigGoMiddlewareOrder, protocol.DomainArchitecture, arg, "In this visible outer-to-inner middleware chain, authorization runs before authentication.", "Confirm the handlers' identity contract and place identity establishment before authorization when it supplies that identity.")
				firstAuthorization = -1
			}
		case "recovery":
			if i > 0 && !recovered {
				add(protocol.SigGoMiddlewareOrder, protocol.DomainArchitecture, arg, "Recovery is inside earlier middleware in a known outer-to-inner chain; it cannot catch a panic before those layers delegate.", "Verify the desired panic boundary and place recovery outside the middleware it must cover.")
			}
			recovered = true
		}
	}
}

func recordMiddlewareRouterAssign(stmt ast.Stmt, imports map[string]string, trusted map[*ast.Object]bool) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return
	}
	for i, rhs := range assign.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(assign.Lhs) {
			continue
		}
		if id, ok := assign.Lhs[i].(*ast.Ident); ok {
			_, method := advancedSelector(call.Fun)
			trusted[id.Obj] = advancedRouterFactories[advancedCallPackage(call, imports)][method]
		}
	}
}

func advancedGoMiddleware(fn *ast.FuncDecl, imports map[string]string, add advancedGoReporter) {
	trusted := map[*ast.Object]bool{}
	chains := map[*ast.Object][]ast.Expr{}
	var chainOrder []*ast.Object
	for _, stmt := range fn.Body.List {
		switch stmt.(type) {
		case *ast.AssignStmt, *ast.ExprStmt:
		default:
			continue
		}
		recordMiddlewareRouterAssign(stmt, imports, trusted)
		advancedWalkOwn(stmt, func(n ast.Node) {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return
			}
			_, method := advancedSelector(call.Fun)
			if advancedMiddlewareChains[advancedCallPackage(call, imports)][method] {
				checkMiddlewareArgOrder(call.Args, add)
				return
			}
			if method != "Use" {
				return
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return
			}
			if id, ok := sel.X.(*ast.Ident); ok && trusted[id.Obj] {
				if _, exists := chains[id.Obj]; !exists {
					chainOrder = append(chainOrder, id.Obj)
				}
				chains[id.Obj] = append(chains[id.Obj], call.Args...)
			}
		})
	}
	for _, key := range chainOrder {
		checkMiddlewareArgOrder(chains[key], add)
	}
}

func collectAdvInlineDBParams(fn *ast.FuncDecl, imports map[string]string) map[*ast.Object]bool {
	databases := map[*ast.Object]bool{}
	for _, field := range fn.Type.Params.List {
		if !advancedDatabaseType(field.Type, imports, false) {
			continue
		}
		typ := field.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		pkg, _ := advancedSelector(typ)
		isPgx := advancedPackageFamily(imports[pkg], "github.com/jackc/pgx")
		for _, id := range field.Names {
			databases[id.Obj] = isPgx
		}
	}
	return databases
}

func inlineSQLQueryArgIndex(method string, contextFirst bool) (int, bool) {
	switch method {
	case "QueryContext", "QueryRowContext", "ExecContext":
		return 1, true
	case "Query", "QueryRow", "Exec":
		if contextFirst {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func extractAdvInlineSQLArg(call *ast.CallExpr, databases map[*ast.Object]bool) (*ast.BasicLit, string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	receiver, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil, "", false
	}
	contextFirst, trusted := databases[receiver.Obj]
	arg, okArg := inlineSQLQueryArgIndex(sel.Sel.Name, contextFirst)
	if !trusted || !okArg || arg >= len(call.Args) {
		return nil, "", false
	}
	literal, ok := call.Args[arg].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return nil, "", false
	}
	query, err := strconv.Unquote(literal.Value)
	return literal, query, err == nil
}

func checkAdvInlineSQLCall(call *ast.CallExpr, databases map[*ast.Object]bool, add advancedGoReporter) {
	literal, query, ok := extractAdvInlineSQLArg(call, databases)
	if !ok {
		return
	}
	for _, signal := range sql.AnalyzeAdvancedSQL("inline.sql", query) {
		if signal.SignalID == protocol.SigAlgoLargeContainerDegrade && signal.SectionOrSymbol == "sql.deep_offset" {
			add(protocol.SigAlgoLargeContainerDegrade, protocol.DomainAlgorithmHotDS, literal, signal.Detail, signal.SuggestedAction)
		}
	}
}

// Inline query admission requires a visible database-typed parameter. Unknown
// receivers, assembled queries and dynamic offsets deliberately remain unclassified.
func advancedGoInlineSQL(fn *ast.FuncDecl, imports map[string]string, add advancedGoReporter) {
	databases := collectAdvInlineDBParams(fn, imports)
	if len(databases) == 0 {
		return
	}
	advancedWalkOwn(fn.Body, func(n ast.Node) {
		if call, ok := n.(*ast.CallExpr); ok {
			checkAdvInlineSQLCall(call, databases, add)
		}
	})
}

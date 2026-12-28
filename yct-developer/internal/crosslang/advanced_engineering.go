package crosslang

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// These heuristic IDs are intentionally outside the canonical binding inventory.
const (
	SigGoRequestFanout     = "go-request-fanout-unbounded"
	SigGoSpawnRecovery     = "go-spawn-recovery-boundary"
	SigGoRequestContext    = "go-request-detached-context"
	SigGoMetricCardinality = "go-metric-label-cardinality"
	SigGoDomainAmbient     = "go-domain-ambient-dependency"
	SigGoTransactionRetry  = "go-transaction-inner-retry"
	SigGoMiddlewareOrder   = "go-middleware-order"
	SigGoLogicClone        = "go-logic-clone-candidate"
	SigSQLMigrationDrop      = "sql-migration-drop-column"
	SigSQLMigrationNotNull   = "sql-migration-not-null-without-default"
	SigSQLMigrationIndex     = "sql-migration-blocking-index"
	SigSQLTriggerJSONBWriteAmp = "sql-trigger-jsonb-write-amplification"
)

type advancedGoReporter func(string, Domain, ast.Node, string, string)

var advancedSQLMaskSpan = regexp.MustCompile(`(?s).+`)

type advancedSQLToken struct {
	text   string
	offset int
}

var advancedSignalMetaHandlers = map[string]func(n ast.Node, section, severity, confidence string) (string, string, string){
	SigAlgoLargeContainerDegrade: func(_ ast.Node, _, _, _ string) (string, string, string) {
		return "sql.deep_offset", "audit_required", "high"
	},
	SigGoMetricCardinality: func(n ast.Node, section, severity, confidence string) (string, string, string) {
		if literal, ok := n.(*ast.BasicLit); ok {
			if key, err := strconv.Unquote(literal.Value); err == nil {
				section = "metric.label:" + key
			}
		}
		return section, severity, confidence
	},
	SigGoDomainAmbient: func(n ast.Node, section, severity, confidence string) (string, string, string) {
		if call, ok := n.(*ast.CallExpr); ok {
			_, method := advancedSelector(call.Fun)
			section = "domain.ambient:" + method
		}
		return section, severity, confidence
	},
}

var getAdvancedTypeRegistry = sync.OnceValue(func() map[string]map[string]map[string]bool {
	return map[string]map[string]map[string]bool{
		"context": {"context": {"Context": true}},
		"hot_request": {
			"net/http":                    {"Request": true},
			"github.com/gin-gonic/gin":    {"Context": true},
			"github.com/labstack/echo/v4": {"Context": true},
		},
		"semaphore":        {"golang.org/x/sync/semaphore": {"Weighted": true}},
		"errgroup":         {"golang.org/x/sync/errgroup": {"Group": true}},
		"prometheus_label": {"github.com/prometheus/client_golang/prometheus": {"Labels": true}},
	}
})

var (
	advancedPrometheusVecCtors = map[string]bool{
		"NewCounterVec": true, "NewGaugeVec": true, "NewHistogramVec": true, "NewSummaryVec": true,
	}
	advancedOtelMetricFuncs = map[string]map[string]bool{
		"go.opentelemetry.io/otel/metric": {"WithAttributes": true},
	}
	advancedOtelAttrFuncs = map[string]map[string]bool{
		"go.opentelemetry.io/otel/attribute": {
			"String": true, "Int": true, "Int64": true, "Float64": true,
			"Bool": true, "StringSlice": true, "IntSlice": true, "Int64Slice": true,
		},
	}
	advancedRouteRegMethods = map[string]bool{
		"HandleFunc": true, "Handle": true, "GET": true, "POST": true, "PUT": true,
		"PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true, "Any": true,
	}
)

func advancedMatchesRegisteredType(expr ast.Expr, imports map[string]string, kind string) bool {
	pkg, typeName := advancedSelector(expr)
	return getAdvancedTypeRegistry()[kind][imports[pkg]][typeName]
}

func makeAdvancedGoReport(relPath, src string, fs *token.FileSet, out *[]HighLevelSignal) func(string) advancedGoReporter {
	return func(symbol string) advancedGoReporter {
		return func(id string, domain Domain, n ast.Node, detail, action string) {
			line := fs.Position(n.Pos()).Line
			snippet := strings.SplitN(goNodeText(fs, src, n), "\n", 2)[0]
			section, severity, confidence := symbol, "advisory", "medium"
			if adjust, ok := advancedSignalMetaHandlers[id]; ok {
				section, severity, confidence = adjust(n, section, severity, confidence)
			}
			*out = append(*out, HighLevelSignal{
				SignalID: id, Domain: domain, AdapterKind: "go", File: relPath,
				SectionOrSymbol: section, LineStart: line, LineEnd: fs.Position(n.End()).Line,
				Severity: severity, Confidence: confidence, Snippet: strings.TrimSpace(snippet),
				Detail: detail, SuggestedAction: action,
			})
		}
	}
}

func analyzeAdvancedGoFunction(fn *ast.FuncDecl, imports map[string]string, add advancedGoReporter) {
	hot := advancedGoHotFunction(fn, imports)
	advancedGoLaunches(fn, imports, hot, add)
	if hot || (!advancedGoLifecycleFunction(fn) && advancedGoCallerContext(fn, imports)) {
		advancedGoContexts(fn, imports, add)
	}
	advancedGoTransactions(fn, imports, add)
	advancedGoMiddleware(fn, imports, add)
	advancedGoInlineSQL(fn, imports, add)
}

func analyzeAdvancedGo(relPath, src string, fs *token.FileSet, file *ast.File, imports map[string]string) []HighLevelSignal {
	var out []HighLevelSignal
	if strings.HasSuffix(relPath, "_test.go") || ast.IsGenerated(file) {
		return out
	}
	report := makeAdvancedGoReport(relPath, src, fs, &out)
	isDomain := isDomainLayerPath("/" + strings.ToLower(relPath))
	pkgAdd := report("package " + file.Name.Name)
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if isDomain {
			if call, ok := n.(*ast.CallExpr); ok && (advancedImportedCall(call, imports, "time", "Now") || advancedImportedCall(call, imports, "os", "Getenv")) {
				pkgAdd(SigGoDomainAmbient, DomainArchitecture, call, "Core/domain logic directly reads the process clock or environment.", "Inject a clock or explicit configuration at the composition boundary.")
			}
		}
		advancedMetricLabels(n, imports, pkgAdd)
		return true
	})
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			analyzeAdvancedGoFunction(fn, imports, report(goFuncQualifiedName(fn)))
		}
	}
	inspectAdvancedRouteCallbacks(fs, file, imports, report)
	return out
}

func inspectAdvancedRouteCallbacks(fs *token.FileSet, file *ast.File, imports map[string]string, report func(string) advancedGoReporter) {
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if _, method := advancedSelector(call.Fun); !advancedRouteRegMethods[method] {
			return true
		}
		for _, arg := range call.Args {
			lit, ok := arg.(*ast.FuncLit)
			if !ok {
				continue
			}
			cbName := "callback:" + strconv.Itoa(fs.Position(lit.Pos()).Line)
			fn := &ast.FuncDecl{Name: &ast.Ident{Name: cbName}, Type: lit.Type, Body: lit.Body}
			if advancedGoHotFunction(fn, imports) {
				analyzeAdvancedGoFunction(fn, imports, report(cbName))
			}
		}
		return true
	})
}

func advancedImportedCall(call *ast.CallExpr, imports map[string]string, pkg, method string) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != method {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && id.Obj == nil && imports[id.Name] == pkg
}

func advancedSelector(expr ast.Expr) (string, string) {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		return id.Name, sel.Sel.Name
	}
	return "", sel.Sel.Name
}

func advancedCallPackage(call *ast.CallExpr, imports map[string]string) string {
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Obj == nil {
			return imports[id.Name]
		}
	}
	return ""
}

func advancedGoLifecycleFunction(fn *ast.FuncDecl) bool {
	low := strings.ToLower(fn.Name.Name)
	for _, prefix := range []string{"init", "start", "stop", "shutdown", "cleanup", "close", "new", "bootstrap", "setup"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return low == "main"
}

func advancedGoCallerContext(fn *ast.FuncDecl, imports map[string]string) bool {
	for _, field := range fn.Type.Params.List {
		if advancedMatchesRegisteredType(field.Type, imports, "context") {
			return true
		}
	}
	return false
}

func advancedGoHotFunction(fn *ast.FuncDecl, imports map[string]string) bool {
	if advancedGoLifecycleFunction(fn) {
		return false
	}
	if isGoEntryOrConsumerFunc(fn) {
		return true
	}
	for _, field := range fn.Type.Params.List {
		t := field.Type
		if p, ok := t.(*ast.StarExpr); ok {
			t = p.X
		}
		if advancedMatchesRegisteredType(t, imports, "hot_request") {
			return true
		}
	}
	return false
}

func advancedWalkOwn(n ast.Node, visit func(ast.Node)) {
	ast.Inspect(n, func(child ast.Node) bool {
		if child == nil {
			return false
		}
		if _, nested := child.(*ast.FuncLit); nested {
			return false
		}
		visit(child)
		return true
	})
}

type advContextOrigins map[*ast.Object]bool

func (o advContextOrigins) clone() advContextOrigins {
	out := make(advContextOrigins, len(o))
	for key, value := range o {
		out[key] = value
	}
	return out
}

func isDetachedContextExpr(expr ast.Expr, env advContextOrigins, imports map[string]string) bool {
	if expr == nil {
		return false
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return x.Obj != nil && env[x.Obj]
	case *ast.CallExpr:
		if advancedImportedCall(x, imports, "context", "Background") || advancedImportedCall(x, imports, "context", "TODO") {
			return true
		}
		_, method := advancedSelector(x.Fun)
		return advancedCallPackage(x, imports) == "context" && strings.HasPrefix(method, "With") && len(x.Args) > 0 &&
			isDetachedContextExpr(x.Args[0], env, imports)
	}
	return false
}

func updateDetachedAssignEnv(x *ast.AssignStmt, env advContextOrigins, imports map[string]string) {
	values := make([]bool, len(x.Lhs))
	for i := range x.Lhs {
		if i < len(x.Rhs) {
			values[i] = isDetachedContextExpr(x.Rhs[i], env, imports)
		}
	}
	for i, lhs := range x.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
			env[id.Obj] = values[i]
		}
	}
}

func updateDetachedDeclEnv(x *ast.DeclStmt, env advContextOrigins, imports map[string]string) {
	gd, ok := x.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, s := range gd.Specs {
		if vs, ok := s.(*ast.ValueSpec); ok {
			for i, id := range vs.Names {
				env[id.Obj] = i < len(vs.Values) && isDetachedContextExpr(vs.Values[i], env, imports)
			}
		}
	}
}

func updateDetachedContextEnv(stmt ast.Stmt, env advContextOrigins, imports map[string]string) {
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		updateDetachedAssignEnv(x, env, imports)
	case *ast.DeclStmt:
		updateDetachedDeclEnv(x, env, imports)
	default:
		ast.Inspect(stmt, func(n ast.Node) bool {
			if _, literal := n.(*ast.FuncLit); literal {
				return false
			}
			if assign, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range assign.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						delete(env, id.Obj)
					}
				}
			}
			return true
		})
	}
}

func checkAdvContextCall(call *ast.CallExpr, hasCtxParam bool, env advContextOrigins, imports map[string]string, add advancedGoReporter) {
	if len(call.Args) == 0 {
		return
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || !isGoContextAcceptingIOCall(sel, imports) || !isDetachedContextExpr(call.Args[0], env, imports) {
		return
	}
	if hasCtxParam && isGoDetachedBlankContext(ast.Unparen(call.Args[0]), imports) {
		return
	}
	add(SigGoRequestContext, DomainNetworkLB, call,
		"I/O uses a Background/TODO-derived literal or local value while a caller/request context is available.",
		"Propagate the request context; verify intentional detached cleanup or independently owned background work separately.")
}

func inspectAdvContextBlock(fn *ast.FuncDecl, body *ast.BlockStmt, env advContextOrigins, imports map[string]string, add advancedGoReporter) {
	hasCtxParam := goFuncHasContextParam(fn)
	for _, stmt := range body.List {
		if _, cleanup := stmt.(*ast.DeferStmt); cleanup {
			continue
		}
		_, launched := stmt.(*ast.GoStmt)
		ast.Inspect(stmt, func(n ast.Node) bool {
			if _, literal := n.(*ast.FuncLit); literal && !launched {
				return false
			}
			if nested, ok := n.(*ast.BlockStmt); ok {
				inspectAdvContextBlock(fn, nested, env.clone(), imports, add)
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok {
				checkAdvContextCall(call, hasCtxParam, env, imports, add)
			}
			return true
		})
		updateDetachedContextEnv(stmt, env, imports)
	}
}

func advancedGoContexts(fn *ast.FuncDecl, imports map[string]string, add advancedGoReporter) {
	inspectAdvContextBlock(fn, fn.Body, advContextOrigins{}, imports, add)
}

func checkMetricLabelExpr(expr ast.Expr, add advancedGoReporter) {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return
	}
	key, err := strconv.Unquote(lit.Value)
	if err != nil {
		return
	}
	switch strings.ToLower(key) {
	case "user_id", "order_id", "task_id", "url":
		add(SigGoMetricCardinality, DomainDataPipeline, lit,
			"Metric label key "+strconv.Quote(key)+" may create an unbounded series dimension; values and environment contents were not inspected.",
			"Confirm the cardinality budget; use bounded categories or route templates and put identifiers in logs/traces.")
	}
}

func checkPrometheusCallLabels(x *ast.CallExpr, pkg, name string, add advancedGoReporter) {
	if (pkg != "github.com/prometheus/client_golang/prometheus" && pkg != "github.com/prometheus/client_golang/prometheus/promauto") ||
		!advancedPrometheusVecCtors[name] || len(x.Args) < 2 {
		return
	}
	if labels, ok := x.Args[1].(*ast.CompositeLit); ok {
		for _, elt := range labels.Elts {
			checkMetricLabelExpr(elt, add)
		}
	}
}

func checkOtelCallLabels(x *ast.CallExpr, pkg, name string, imports map[string]string, add advancedGoReporter) {
	if !advancedOtelMetricFuncs[pkg][name] {
		return
	}
	for _, arg := range x.Args {
		call, ok := arg.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			continue
		}
		_, method := advancedSelector(call.Fun)
		if advancedOtelAttrFuncs[advancedCallPackage(call, imports)][method] {
			checkMetricLabelExpr(call.Args[0], add)
		}
	}
}

func advancedMetricLabels(n ast.Node, imports map[string]string, add advancedGoReporter) {
	switch x := n.(type) {
	case *ast.CompositeLit:
		if advancedMatchesRegisteredType(x.Type, imports, "prometheus_label") {
			for _, elt := range x.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					checkMetricLabelExpr(kv.Key, add)
				}
			}
		}
	case *ast.CallExpr:
		_, name := advancedSelector(x.Fun)
		pkg := advancedCallPackage(x, imports)
		checkPrometheusCallLabels(x, pkg, name, add)
		checkOtelCallLabels(x, pkg, name, imports, add)
	}
}

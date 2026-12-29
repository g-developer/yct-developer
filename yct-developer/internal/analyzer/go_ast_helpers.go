package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func recordVisitorResourceCall(v *funcAuditVisitor, callee string) {
	if strings.HasSuffix(callee, ".Body.Close") {
		v.closedResources[strings.TrimSuffix(callee, ".Body.Close")] = true
		return
	}
	if strings.HasSuffix(callee, ".Close") {
		v.closedResources[strings.TrimSuffix(callee, ".Close")] = true
		return
	}
	if strings.HasSuffix(callee, ".Err") {
		v.errCheckedRows[strings.TrimSuffix(callee, ".Err")] = true
	}
}

type callInspectorFn func(v *funcAuditVisitor, node *ast.CallExpr, callee string)

type callInspectorRule struct {
	match  func(v *funcAuditVisitor, node *ast.CallExpr, callee string) bool
	handle callInspectorFn
}

var getExactCallInspectors = sync.OnceValue(func() map[string]callInspectorFn {
	handleHTTPDefault := func(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
		v.addTag("http_client")
		v.res.HasHTTPClient = true
		if !v.res.IsTest {
			v.addFinding(policy.RuleHTTPNoTimeout, node.Pos(), v.fnName,
				fmt.Sprintf("%s uses http.DefaultClient with no timeout; configure an http.Client with explicit Timeout", callee),
				"high")
		}
	}
	handleContextDetached := func(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
		v.addTag("context")
		if v.deferDepth == 0 && v.cleanupDepth == 0 && !v.res.IsTest && v.fnName != "main" && v.fnName != "run" {
			v.addFinding(policy.RuleUnwrappedContextTODO, node.Pos(), v.fnName,
				fmt.Sprintf("%s called inside %s; propagate caller context.Context instead", callee, v.fnName),
				"medium")
		}
	}
	return map[string]callInspectorFn{
		"panic": func(v *funcAuditVisitor, node *ast.CallExpr, _ string) {
			if !v.res.IsTest && v.hasReceiverOrExp && isUnimplementedPanicCall(node) {
				v.addTag("interface")
				v.addFinding(policy.RuleLSPContractRisk, node.Pos(), v.fnName,
					fmt.Sprintf("%s panics with unimplemented stub; violates Liskov Substitution contract", v.fnName),
					"high")
			}
		},
		"http.Get":           handleHTTPDefault,
		"http.Post":          handleHTTPDefault,
		"http.PostForm":      handleHTTPDefault,
		"http.Head":          handleHTTPDefault,
		"context.TODO":       handleContextDetached,
		"context.Background": handleContextDetached,
	}
})

var getCallInspectorRules = sync.OnceValue(func() []callInspectorRule {
	return []callInspectorRule{
		{
			match: func(_ *funcAuditVisitor, _ *ast.CallExpr, callee string) bool {
				return strings.Contains(callee, ".Lock") || strings.Contains(callee, ".RLock")
			},
			handle: func(v *funcAuditVisitor, _ *ast.CallExpr, _ string) {
				v.addTag("mutex")
				v.res.HasConcurrency = true
				v.res.HasMutex = true
			},
		},
		{
			match: func(_ *funcAuditVisitor, _ *ast.CallExpr, callee string) bool {
				return strings.HasSuffix(callee, ".Begin") || strings.HasSuffix(callee, ".BeginTx")
			},
			handle: func(v *funcAuditVisitor, _ *ast.CallExpr, _ string) {
				v.addTag("sql")
				v.res.HasSQLTx = true
			},
		},
		{
			match: func(v *funcAuditVisitor, _ *ast.CallExpr, callee string) bool {
				return strings.Contains(callee, "Rollback") || strings.HasSuffix(callee, ".Commit") || (v.deferDepth > 0 && astcore.CalleeMatchesHelperMap(callee, v.txRollbackHelpers))
			},
			handle: func(v *funcAuditVisitor, _ *ast.CallExpr, _ string) {
				v.res.HasSQLTx = true
			},
		},
		{
			match: func(_ *funcAuditVisitor, _ *ast.CallExpr, callee string) bool {
				return strings.HasSuffix(callee, ".Close") || strings.HasSuffix(callee, ".Err")
			},
			handle: func(v *funcAuditVisitor, _ *ast.CallExpr, callee string) {
				recordVisitorResourceCall(v, callee)
			},
		},
		{
			match: func(_ *funcAuditVisitor, _ *ast.CallExpr, callee string) bool {
				return astcore.IsRowsCollectorHelperCall(callee)
			},
			handle: func(v *funcAuditVisitor, node *ast.CallExpr, _ string) {
				v.addTag("sql")
				v.res.HasSQLRead = true
				for _, a := range node.Args {
					if nm := resourceArgIdentName(a); nm != "" {
						v.closedResources[nm] = true
						v.errCheckedRows[nm] = true
					}
				}
			},
		},
		{
			match: func(_ *funcAuditVisitor, node *ast.CallExpr, callee string) bool {
				return IsSQLCallWithArgs(callee, len(node.Args))
			},
			handle: inspectSQLCallExpr,
		},
		{
			match: func(v *funcAuditVisitor, node *ast.CallExpr, _ string) bool {
				return goflow.BlockingIOCall(node, nil, v.pkgHelpers.IoImports)
			},
			handle: func(v *funcAuditVisitor, _ *ast.CallExpr, callee string) {
				inspectBlockingIOCallTag(v, callee)
			},
		},
	}
})

func isSQLRiskArg(arg ast.Expr, v *funcAuditVisitor) bool {
	if hasDynamicStringConcatOrSprintf(arg, v.constStrVars, v.staticMapVars) {
		return true
	}
	id, ok := arg.(*ast.Ident)
	return ok && v.taintedSQLVars[id.Name]
}

func inspectSQLCallExpr(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
	v.addTag("sql")
	if sqlCallLooksLikeWrite(callee, node.Args) {
		v.res.HasSQLTx = true
	} else {
		v.res.HasSQLRead = true
	}
	if v.res.IsTest {
		return
	}
	if v.dynamicLoopDepth > 0 && !isBatchResultsCall(callee, len(node.Args), v.batchResultVars) {
		v.addTag("n_plus_one")
		v.addFinding(policy.RuleSQLQueryInLoop, node.Pos(), v.fnName,
			fmt.Sprintf("SQL call %s executed inside loop in %s (N+1 risk); batch query or prefetch", callee, v.fnName),
			"medium")
	}
	sqlArgIdx := 0
	if strings.HasSuffix(callee, "Context") || (len(node.Args) > 1 && isContextArgExpr(node.Args[0])) {
		sqlArgIdx = 1
	}
	if sqlArgIdx < len(node.Args) && isSQLRiskArg(node.Args[sqlArgIdx], v) {
		v.addFinding(policy.RuleSQLStringConcatRisk, node.Pos(), v.fnName,
			fmt.Sprintf("SQL call %s uses dynamic string concatenation/Sprintf; use parameterized placeholders instead", callee),
			"high")
	}
}

func inspectBlockingIOCallTag(v *funcAuditVisitor, callee string) {
	if strings.HasPrefix(callee, "os.") {
		v.addTag("file_io")
		return
	}
	if strings.HasPrefix(callee, "exec.") {
		v.addTag("exec")
		return
	}
	if strings.HasPrefix(callee, "http.") {
		v.addTag("http_client")
		v.res.HasHTTPClient = true
	}
}

func dispatchCallInspection(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
	if handler, ok := getExactCallInspectors()[callee]; ok {
		handler(v, node, callee)
		return
	}
	for _, rule := range getCallInspectorRules() {
		if rule.match(v, node, callee) {
			rule.handle(v, node, callee)
			return
		}
	}
}

func inspectVisitorCallExpr(v *funcAuditVisitor, node *ast.CallExpr) {
	callee := astcore.ExprName(node.Fun)
	if callee != "" && v.res != nil {
		v.res.CalledSymbols = append(v.res.CalledSymbols, callee)
	}
	trackTaintedWriterCall(v, node, callee)
	dispatchCallInspection(v, node, callee)
	applyHelperFactCallbacks(v, node, callee)
	design.CheckCallSecurityAndResilience(design.CallSecurityCheckCtx{
		Node: node, Callee: callee, FnName: v.fnName, MathRandAlias: v.mathRandAlias,
		CryptoRandAlias: v.cryptoRandAlias, HasLimitReader: v.hasLimitReader, LoopDepth: v.loopDepth,
		ModernGoTimerGC: v.modernGoTimerGC, IsTest: v.res.IsTest, AddTag: v.addTag, AddFinding: v.addFinding,
	})
	walkAuditNode(v, node.Fun)
	for _, a := range node.Args {
		walkAuditNode(v, a)
	}
}

func trackTaintedWriterCall(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
	if !strings.HasSuffix(callee, ".WriteString") && !strings.HasSuffix(callee, ".Write") {
		return
	}
	rec := strings.TrimSuffix(strings.TrimSuffix(callee, ".WriteString"), ".Write")
	if rec != "" && len(node.Args) > 0 && !astcore.IsStaticStringExpr(node.Args[0], v.constStrVars, v.staticMapVars) {
		v.taintedSQLVars[rec] = true
	}
}

func applyHelperFactCallbacks(v *funcAuditVisitor, node *ast.CallExpr, callee string) {
	if callee == "" || (len(v.pkgHelpers.ClosesParam) == 0 && len(v.pkgHelpers.ErrChecksParam) == 0) {
		return
	}
	for argIdx, arg := range node.Args {
		nm := resourceArgIdentName(arg)
		if nm == "" {
			continue
		}
		if astcore.CalleeMatchesHelperParam(callee, argIdx, v.pkgHelpers.ClosesParam) {
			v.closedResources[nm] = true
		}
		if astcore.CalleeMatchesHelperParam(callee, argIdx, v.pkgHelpers.ErrChecksParam) {
			v.errCheckedRows[nm] = true
		}
	}
}

func isContextArgExpr(e ast.Expr) bool {
	name := strings.ToLower(astcore.ExprName(e))
	return name == "ctx" || strings.HasSuffix(name, "ctx") || strings.HasSuffix(name, ".context") || strings.HasPrefix(name, "context.")
}

func isBuilderStringCall(e ast.Expr, tainted map[string]bool) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	callee := astcore.ExprName(call.Fun)
	if callee == "strings.Join" || callee == "fmt.Sprint" || callee == "fmt.Sprintln" {
		return true
	}
	if strings.HasSuffix(callee, ".String") {
		return tainted[strings.TrimSuffix(callee, ".String")]
	}
	return false
}

func compositeHasZeroTimeout(cl *ast.CompositeLit) bool {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Timeout" {
			if bl, ok := kv.Value.(*ast.BasicLit); ok && bl.Kind == token.INT && bl.Value == "0" {
				return true
			}
		}
	}
	return false
}

func isCompilerASTTypeSwitch(assign ast.Stmt) bool {
	as, ok := assign.(*ast.AssignStmt)
	if !ok || len(as.Rhs) == 0 {
		return false
	}
	ta, ok := as.Rhs[0].(*ast.TypeAssertExpr)
	if !ok {
		return false
	}
	nx := astcore.ExprName(ta.X)
	return nx == "n" || strings.HasSuffix(nx, "node") || strings.Contains(strings.ToLower(nx), "ast.")
}

func resolveRandAliases(f *ast.File) (mathAlias, cryptoAlias string) {
	if f == nil {
		return "", ""
	}
	for _, imp := range f.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		alias := randImportAlias(imp)
		if p == "math/rand" || p == "math/rand/v2" {
			mathAlias = alias
		} else if p == "crypto/rand" {
			cryptoAlias = alias
		}
	}
	return mathAlias, cryptoAlias
}

func randImportAlias(imp *ast.ImportSpec) string {
	if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
		return imp.Name.Name
	}
	return "rand"
}

func goModUsesModernTimers(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) >= 2 && f[0] == "go" {
			parts := strings.Split(f[1], ".")
			if len(parts) >= 2 {
				var maj, min int
				fmt.Sscanf(parts[0], "%d", &maj)
				fmt.Sscanf(parts[1], "%d", &min)
				return maj > 1 || (maj == 1 && min >= 23)
			}
		}
	}
	return false
}

func repoUsesModernGoTimers(startDir string) bool {
	dir := startDir
	for i := 0; i < 6 && dir != "" && dir != "/"; i++ {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			return goModUsesModernTimers(data)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return false
}

func collectPackageInterfaceTypes(files []*ast.File) map[string]*ast.InterfaceType {
	out := make(map[string]*ast.InterfaceType)
	for _, f := range files {
		if f == nil {
			continue
		}
		for _, decl := range f.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok {
				recordGenDeclInterfaces(gd, out)
			}
		}
	}
	return out
}

func recordGenDeclInterfaces(gd *ast.GenDecl, out map[string]*ast.InterfaceType) {
	for _, spec := range gd.Specs {
		if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name != nil {
			if iface, ok := ts.Type.(*ast.InterfaceType); ok {
				out[ts.Name.Name] = iface
			}
		}
	}
}

var constraintCompositeExprTypes = map[reflect.Type]bool{
	reflect.TypeOf((*ast.ArrayType)(nil)):  true,
	reflect.TypeOf((*ast.MapType)(nil)):    true,
	reflect.TypeOf((*ast.ChanType)(nil)):   true,
	reflect.TypeOf((*ast.StructType)(nil)): true,
	reflect.TypeOf((*ast.StarExpr)(nil)):   true,
	reflect.TypeOf((*ast.FuncType)(nil)):   true,
}

func isInterfaceTypeConstraintExpr(e ast.Expr) bool {
	if e == nil {
		return false
	}
	if constraintCompositeExprTypes[reflect.TypeOf(e)] {
		return true
	}
	switch x := e.(type) {
	case *ast.UnaryExpr:
		return x.Op == token.TILDE
	case *ast.BinaryExpr:
		return x.Op == token.OR
	case *ast.ParenExpr:
		return isInterfaceTypeConstraintExpr(x.X)
	case *ast.Ident:
		return goPredeclaredNonIfaceTypes[x.Name]
	}
	return false
}

// countInterfaceMethods expands embedded interfaces (same-package + stdlib) with deduplication
// and recognizes Go 1.18+ generic type-set/union constraints so raw Methods.List length does not false-positive.
func countInterfaceMethods(iface *ast.InterfaceType, pkgIfaces map[string]*ast.InterfaceType) (int, bool) {
	if iface == nil || iface.Methods == nil {
		return 0, false
	}
	methods := make(map[string]bool)
	visited := make(map[string]bool)
	isConstraint := false
	walkInterfaceMethodList(iface, pkgIfaces, methods, visited, &isConstraint)
	return len(methods), isConstraint
}

func walkInterfaceMethodList(
	cur *ast.InterfaceType,
	pkgIfaces map[string]*ast.InterfaceType,
	methods, visited map[string]bool,
	isConstraint *bool,
) {
	if cur == nil || cur.Methods == nil {
		return
	}
	for _, field := range cur.Methods.List {
		if len(field.Names) > 0 {
			for _, nm := range field.Names {
				if nm != nil && nm.Name != "" {
					methods[nm.Name] = true
				}
			}
			continue
		}
		walkEmbeddedInterfaceElem(field.Type, pkgIfaces, methods, visited, isConstraint)
	}
}

func walkEmbeddedInterfaceElem(
	ft ast.Expr,
	pkgIfaces map[string]*ast.InterfaceType,
	methods, visited map[string]bool,
	isConstraint *bool,
) {
	if isInterfaceTypeConstraintExpr(ft) {
		*isConstraint = true
		return
	}
	if nested, ok := ft.(*ast.InterfaceType); ok {
		walkInterfaceMethodList(nested, pkgIfaces, methods, visited, isConstraint)
		return
	}
	embName := astcore.ExprName(ft)
	if embName == "" || embName == "any" {
		return
	}
	if stdMethods, ok := stdlibInterfaceMethods[embName]; ok {
		for _, m := range stdMethods {
			methods[m] = true
		}
		return
	}
	if target, ok := pkgIfaces[embName]; ok && !visited[embName] {
		visited[embName] = true
		walkInterfaceMethodList(target, pkgIfaces, methods, visited, isConstraint)
	}
}

package gotx

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// GoTxIssue describes a transaction rollback guard or rollback context defect in a Go function.
type GoTxIssue struct {
	RuleID  string
	Pos     token.Pos
	Line    int
	Symbol  string
	Message string
	Kind    string // "missing_rollback" | "unsafe_rollback_ctx"
}

type txBeginSite struct {
	pos              token.Pos
	varName          string
	errVar           string
	guarded          bool
	hasValueDefer    bool
	returnedToCaller bool
	syncRolledBack   bool
	hasUnguardedExit bool
	failed           bool
}

type byRefTxDefer struct {
	site *txBeginSite
}

type txScanInput struct {
	fset         *token.FileSet
	file         *ast.File
	fn           *ast.FuncDecl
	sym          string
	callerDirRel string
	resolver     *TxPackageResolver
}

type txLifecycleScanner struct {
	in           txScanInput
	ctxUseByPos  map[token.Pos]txRollbackCtxUse
	namedReturns []string
	activeByVar  map[string][]*txBeginSite
	byRefDefers  map[string][]byRefTxDefer
	allSites     []*txBeginSite
	nestedIssues []GoTxIssue
}

// AnalyzeGoFuncTxRollback runs unified transaction lifecycle and rollback context checks on fn.
func AnalyzeGoFuncTxRollback(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	sym string,
	resolver *TxPackageResolver,
) []GoTxIssue {
	if fn == nil || fn.Body == nil || fset == nil {
		return nil
	}
	in := txScanInput{
		fset:         fset,
		file:         file,
		fn:           fn,
		sym:          sym,
		callerDirRel: resolveCallerDirRel(fset, file, fn, resolver),
		resolver:     resolver,
	}
	ctxRes := analyzeTxCtxLifecycle(fset, file, fn, in.callerDirRel, resolver, 0)
	issues := collectRollbackCtxIssues(in, ctxRes)
	sc := newTxLifecycleScanner(in, ctxRes)
	sc.walkBlock(fn.Body)
	issues = append(issues, sc.nestedIssues...)
	for _, s := range sc.allSites {
		if s.failed || s.hasUnguardedExit || (!s.guarded && !s.returnedToCaller && !s.syncRolledBack) {
			issues = append(issues, GoTxIssue{
				RuleID: policy.RuleSQLTxMissingRollback, Pos: s.pos, Line: fset.Position(s.pos).Line,
				Symbol: sym, Kind: "missing_rollback", Message: "transaction started in " + sym + " without guaranteed rollback guard",
			})
		}
	}
	return issues
}

func resolveCallerDirRel(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, resolver *TxPackageResolver) string {
	if file == nil {
		return "."
	}
	fnPath := fset.Position(fn.Pos()).Filename
	if fnPath == "" {
		return "."
	}
	if resolver != nil && filepath.IsAbs(fnPath) {
		return resolveDirRelFromResolver(resolver, fnPath)
	}
	return filepath.ToSlash(path.Dir(filepath.ToSlash(fnPath)))
}

func collectRollbackCtxIssues(in txScanInput, ctxRes txCtxAnalysis) []GoTxIssue {
	if shouldSuppressPureHelperCtx(in.fn, in.file, in.callerDirRel, in.resolver, ctxRes) {
		return nil
	}
	var issues []GoTxIssue
	for _, u := range ctxRes.uses {
		if !u.isUnsafe() {
			continue
		}
		issues = append(issues, GoTxIssue{
			RuleID: policy.RuleRollbackContextRisk, Pos: u.pos, Line: in.fset.Position(u.pos).Line,
			Symbol: in.sym, Kind: "unsafe_rollback_ctx", Message: formatRollbackCtxIssueMsg(u, in.sym),
		})
	}
	return issues
}

func resolveDirRelFromResolver(r *TxPackageResolver, filename string) string {
	slash := filepath.ToSlash(filename)
	if dr, ok := r.reader.(*DiskGoSourceReader); ok && dr.root != "" {
		absRoot, err1 := filepath.Abs(dr.root)
		absFile, err2 := filepath.Abs(slash)
		if err1 == nil && err2 == nil {
			if rel, err := filepath.Rel(absRoot, absFile); err == nil && !strings.HasPrefix(rel, "..") {
				return path.Dir(filepath.ToSlash(rel))
			}
		}
	}
	return path.Dir(slash)
}

func formatRollbackCtxIssueMsg(u txRollbackCtxUse, sym string) string {
	argName := astcore.ExprName(u.argExpr)
	if argName == "" {
		argName = "ctx"
	}
	if u.helper.isHelper {
		if u.helper.nonNilParam >= 0 && u.snapshot.isNilParent() {
			return fmt.Sprintf("%s(%s, ...) in %s passes nil context to rollback wrapper (panics on WithoutCancel)", u.callee, argName, sym)
		}
		if u.helper.internalRisk {
			return fmt.Sprintf("%s(...) in %s calls rollback helper with unsafe or pre-cancelled rollback context", u.callee, sym)
		}
		return fmt.Sprintf("%s(%s, ...) in %s passes cancellable or pre-cancelled context to rollback helper", u.callee, argName, sym)
	}
	if u.snapshot.isZeroTimeout() {
		return fmt.Sprintf("tx.Rollback(%s) in %s uses zero/expired timeout rollback context", argName, sym)
	}
	if u.cancelledBeforeDefer || u.snapshot.isCancelled() {
		return fmt.Sprintf("tx.Rollback(%s) in %s uses rollback context cancelled before rollback executes", argName, sym)
	}
	return fmt.Sprintf("tx.Rollback(%s) in %s uses cancellable context; client disconnect can abort rollback (use context.Background()/WithoutCancel)", argName, sym)
}

func newTxLifecycleScanner(in txScanInput, ctxRes txCtxAnalysis) *txLifecycleScanner {
	useByPos := make(map[token.Pos]txRollbackCtxUse, len(ctxRes.uses))
	for _, u := range ctxRes.uses {
		useByPos[u.pos] = u
	}
	return &txLifecycleScanner{
		in:           in,
		ctxUseByPos:  useByPos,
		namedReturns: flattenFuncResultNames(in.fn.Type),
		activeByVar:  make(map[string][]*txBeginSite),
		byRefDefers:  make(map[string][]byRefTxDefer),
	}
}

func flattenFuncResultNames(ft *ast.FuncType) []string {
	if ft == nil || ft.Results == nil {
		return nil
	}
	var out []string
	for _, f := range ft.Results.List {
		if len(f.Names) == 0 {
			out = append(out, "")
			continue
		}
		for _, nm := range f.Names {
			if nm == nil || nm.Name == "_" {
				out = append(out, "")
			} else {
				out = append(out, nm.Name)
			}
		}
	}
	return out
}

func (sc *txLifecycleScanner) cloneState() (map[string][]*txBeginSite, map[string][]byRefTxDefer) {
	ab := make(map[string][]*txBeginSite, len(sc.activeByVar))
	for k, list := range sc.activeByVar {
		ab[k] = append([]*txBeginSite(nil), list...)
	}
	br := make(map[string][]byRefTxDefer, len(sc.byRefDefers))
	for k, list := range sc.byRefDefers {
		br[k] = append([]byRefTxDefer(nil), list...)
	}
	return ab, br
}

func (sc *txLifecycleScanner) restoreState(ab map[string][]*txBeginSite, br map[string][]byRefTxDefer) {
	sc.activeByVar, sc.byRefDefers = ab, br
}

func (sc *txLifecycleScanner) mergeActive(other map[string][]*txBeginSite) {
	for k, list := range other {
		for _, s := range list {
			if !slices.Contains(sc.activeByVar[k], s) {
				sc.activeByVar[k] = append(sc.activeByVar[k], s)
			}
		}
	}
}

func (sc *txLifecycleScanner) walkBlock(b *ast.BlockStmt) {
	if b == nil {
		return
	}
	for _, st := range b.List {
		sc.walkStmt(st)
	}
}

func (sc *txLifecycleScanner) walkStmt(st ast.Stmt) {
	switch x := st.(type) {
	case *ast.BlockStmt:
		sc.walkBlock(x)
	case *ast.DeclStmt:
		sc.walkDeclStmt(x)
	case *ast.AssignStmt:
		sc.walkAssignStmt(x)
	case *ast.ExprStmt:
		sc.walkExprStmt(x)
	default:
		txScanControlStmt(sc, st)
	}
}

func txScanControlStmt(sc *txLifecycleScanner, st ast.Stmt) {
	switch x := st.(type) {
	case *ast.DeferStmt:
		txScanDeferStmt(sc, x)
	case *ast.ReturnStmt:
		txScanReturnStmt(sc, x)
	case *ast.IfStmt:
		txScanIfStmt(sc, x)
	case *ast.SwitchStmt:
		txScanSwitchStmt(sc, x)
	default:
		txScanLoopOrGoStmt(sc, st)
	}
}

func txScanLoopOrGoStmt(sc *txLifecycleScanner, st ast.Stmt) {
	switch x := st.(type) {
	case *ast.ForStmt:
		sc.walkBlock(x.Body)
	case *ast.RangeStmt:
		sc.walkBlock(x.Body)
	case *ast.GoStmt:
		if x.Call != nil {
			txScanInspectNestedFuncLits(sc, x.Call)
		}
	}
}

func (sc *txLifecycleScanner) walkDeclStmt(x *ast.DeclStmt) {
	gd, ok := x.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || len(vs.Values) == 0 {
			continue
		}
		sc.handleAssignments(identExprs(vs.Names), vs.Values)
	}
}

func (sc *txLifecycleScanner) walkAssignStmt(x *ast.AssignStmt) {
	sc.handleAssignments(x.Lhs, x.Rhs)
}

func (sc *txLifecycleScanner) handleAssignments(lhs, rhs []ast.Expr) {
	if len(rhs) == 1 {
		if call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr); ok && isTxBeginCall(call) {
			sc.openTxSite(call.Pos(), cleanAssignVar(lhs, 0), cleanAssignVar(lhs, 1))
			txScanInspectNestedFuncLits(sc, call)
			return
		}
	}
	for i, r := range rhs {
		txScanInspectNestedFuncLits(sc, r)
		if call, ok := ast.Unparen(r).(*ast.CallExpr); ok {
			sc.handleSyncCall(call)
		}
		if nm := cleanAssignVar(lhs, i); nm != "" {
			sc.handleVarReassigned(nm, r)
		}
	}
}

func cleanAssignVar(lhs []ast.Expr, idx int) string {
	if idx < 0 || idx >= len(lhs) {
		return ""
	}
	nm := astcore.ExprName(lhs[idx])
	if nm == "_" {
		return ""
	}
	return nm
}

func (sc *txLifecycleScanner) openTxSite(pos token.Pos, txVar, errVar string) {
	if txVar == "" {
		sc.allSites = append(sc.allSites, &txBeginSite{pos: pos, failed: true})
		return
	}
	sc.invalidatePriorVarSites(txVar)
	site := &txBeginSite{pos: pos, varName: txVar, errVar: errVar}
	sc.activeByVar[txVar] = []*txBeginSite{site}
	sc.allSites = append(sc.allSites, site)
}

func (sc *txLifecycleScanner) invalidatePriorVarSites(txVar string) {
	for _, d := range sc.byRefDefers[txVar] {
		if d.site != nil && !d.site.hasValueDefer {
			d.site.guarded = false
			d.site.failed = true
		}
	}
	delete(sc.byRefDefers, txVar)
	for _, prev := range sc.activeByVar[txVar] {
		if !prev.guarded && !prev.syncRolledBack && !prev.returnedToCaller {
			prev.failed = true
		}
	}
}

func (sc *txLifecycleScanner) handleVarReassigned(nm string, rhs ast.Expr) {
	rhsName := astcore.ExprName(rhs)
	if rhsName != nm && len(sc.byRefDefers[nm]) > 0 {
		for _, d := range sc.byRefDefers[nm] {
			if d.site != nil && !d.site.hasValueDefer {
				d.site.guarded = false
				d.site.failed = true
			}
		}
		delete(sc.byRefDefers, nm)
	}
	if rhsName != "" && len(sc.activeByVar[rhsName]) > 0 {
		sc.activeByVar[nm] = append([]*txBeginSite(nil), sc.activeByVar[rhsName]...)
	}
}

func (sc *txLifecycleScanner) walkExprStmt(x *ast.ExprStmt) {
	call, ok := ast.Unparen(x.X).(*ast.CallExpr)
	if !ok {
		return
	}
	if lit, isLit := ast.Unparen(call.Fun).(*ast.FuncLit); isLit && lit.Body != nil {
		sc.walkBlock(lit.Body)
		return
	}
	sc.handleSyncCall(call)
	txScanInspectNestedFuncLits(sc, call)
}

func (sc *txLifecycleScanner) handleSyncCall(call *ast.CallExpr) {
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Rollback") {
		if !sc.isCallCtxUnsafe(call.Pos()) {
			recv := strings.TrimSuffix(callee, ".Rollback")
			for _, s := range sc.activeByVar[recv] {
				s.syncRolledBack = true
			}
		}
		return
	}
	if sc.in.resolver == nil {
		return
	}
	summary, ok := sc.in.resolver.SummarizeTxWrapper(sc.in.callerDirRel, sc.in.file, sc.in.fn, callee, 1)
	if !ok || sc.isCallCtxUnsafe(call.Pos()) || hasNilGuardedParamArg(call, summary) {
		return
	}
	for argIdx, arg := range call.Args {
		if !summary.ValidForTxParam[argIdx] {
			continue
		}
		for _, s := range sc.activeByVar[astcore.ExprName(arg)] {
			s.syncRolledBack = true
		}
	}
}

func (sc *txLifecycleScanner) isCallCtxUnsafe(pos token.Pos) bool {
	u, ok := sc.ctxUseByPos[pos]
	return ok && u.isUnsafe()
}

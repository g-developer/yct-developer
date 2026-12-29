package gotx

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// TxWrapperSummary describes the transaction rollback contract of a helper function.
type TxWrapperSummary struct {
	ValidForTxParam        map[int]bool
	RequiresNonNilCtxParam int
	RequiresSafeCtxParam   int
	NeedsNonNilParams      map[int]bool
	InternalCtxRisk        bool
	ZeroArgRollback        bool
}

func (s TxWrapperSummary) hasTxRollback() bool {
	return len(s.ValidForTxParam) > 0
}

// SummarizeTxWrapper inspects a same-package or cross-package helper to verify whether it safely rolls back a tx parameter.
func (r *TxPackageResolver) SummarizeTxWrapper(
	callerDirRel string,
	callerFile *ast.File,
	callerFn *ast.FuncDecl,
	callee string,
	depth int,
) (TxWrapperSummary, bool) {
	empty := TxWrapperSummary{RequiresNonNilCtxParam: -1, RequiresSafeCtxParam: -1}
	if r == nil || depth > 4 || callee == "" {
		return empty, false
	}
	target, ok := r.ResolveCallee(callerDirRel, callerFile, callerFn, callee)
	if !ok || target.Decl == nil || target.Decl.Body == nil {
		return empty, false
	}
	if cached, hit := r.summaries[target.Key]; hit {
		return cached, cached.hasTxRollback() || cached.InternalCtxRisk
	}
	if r.visiting[target.Key] {
		return empty, false
	}
	r.visiting[target.Key] = true
	defer delete(r.visiting, target.Key)

	ctxRes := analyzeTxCtxLifecycle(target.Fset, target.File, target.Decl, target.PkgDir, r, depth)
	summary := summarizeTxWrapperBody(target, ctxRes, r, depth)
	r.summaries[target.Key] = summary
	return summary, summary.hasTxRollback() || summary.InternalCtxRisk
}

type wrapperBodyState struct {
	target            ResolvedTxTarget
	ctxRes            txCtxAnalysis
	resolver          *TxPackageResolver
	depth             int
	paramIdx          map[string]int
	txAliases         map[string]int
	swapped           map[int]bool
	returned          bool
	nilGuardRetParams map[int]bool
	summary           TxWrapperSummary
	ctxUseByPos       map[token.Pos]txRollbackCtxUse
}

func summarizeTxWrapperBody(target ResolvedTxTarget, ctxRes txCtxAnalysis, resolver *TxPackageResolver, depth int) TxWrapperSummary {
	paramIdx := astcore.FlattenFuncParamIndices(target.Decl.Type)
	txAliases := make(map[string]int, len(paramIdx))
	for nm, idx := range paramIdx {
		txAliases[nm] = idx
	}
	useByPos := make(map[token.Pos]txRollbackCtxUse, len(ctxRes.uses))
	for _, u := range ctxRes.uses {
		useByPos[u.pos] = u
	}
	ws := &wrapperBodyState{
		target:            target,
		ctxRes:            ctxRes,
		resolver:          resolver,
		depth:             depth,
		paramIdx:          paramIdx,
		txAliases:         txAliases,
		swapped:           make(map[int]bool),
		nilGuardRetParams: make(map[int]bool),
		ctxUseByPos:       useByPos,
		summary: TxWrapperSummary{
			ValidForTxParam:        make(map[int]bool),
			RequiresNonNilCtxParam: -1,
			RequiresSafeCtxParam:   -1,
			NeedsNonNilParams:      make(map[int]bool),
		},
	}
	ws.walkStmtList(target.Decl.Body.List)
	for idx := range ws.nilGuardRetParams {
		if !ws.summary.ValidForTxParam[idx] && idx != ws.summary.RequiresNonNilCtxParam && idx != ws.summary.RequiresSafeCtxParam {
			ws.summary.NeedsNonNilParams[idx] = true
		}
	}
	return ws.summary
}

func (ws *wrapperBodyState) walkStmtList(stmts []ast.Stmt) {
	for _, st := range stmts {
		if ws.returned {
			return
		}
		ws.walkStmt(st)
	}
}

func (ws *wrapperBodyState) walkStmt(st ast.Stmt) {
	switch x := st.(type) {
	case *ast.ReturnStmt:
		for _, res := range x.Results {
			ast.Inspect(res, func(n ast.Node) bool {
				if _, ok := n.(*ast.FuncLit); ok {
					return false
				}
				if call, ok := n.(*ast.CallExpr); ok {
					ws.handleCallExpr(call)
				}
				return true
			})
		}
		ws.returned = true
	case *ast.BlockStmt:
		ws.walkStmtList(x.List)
	case *ast.DeclStmt:
		ws.handleDeclStmt(x)
	case *ast.AssignStmt:
		ws.handleAssignExprs(x.Lhs, x.Rhs)
	default:
		ws.walkCallOrBranchStmt(st)
	}
}

func (ws *wrapperBodyState) walkCallOrBranchStmt(st ast.Stmt) {
	switch x := st.(type) {
	case *ast.ExprStmt:
		if call, ok := ast.Unparen(x.X).(*ast.CallExpr); ok {
			ws.handleCallExpr(call)
		}
	case *ast.DeferStmt:
		ws.handleDeferStmt(x)
	case *ast.IfStmt:
		ws.handleIfStmt(x)
	case *ast.SwitchStmt:
		ws.handleSwitchStmt(x)
	}
}

func (ws *wrapperBodyState) handleDeclStmt(d *ast.DeclStmt) {
	gd, ok := d.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || len(vs.Values) == 0 {
			continue
		}
		ws.handleAssignExprs(identExprs(vs.Names), vs.Values)
	}
}

func (ws *wrapperBodyState) handleSwitchStmt(sw *ast.SwitchStmt) {
	if sw.Init != nil {
		ws.walkStmt(sw.Init)
	}
	if sw.Body == nil {
		return
	}
	savedReturned := ws.returned
	for _, st := range sw.Body.List {
		if cc, ok := st.(*ast.CaseClause); ok {
			ws.returned = savedReturned
			ws.walkStmtList(cc.Body)
		}
	}
	ws.returned = savedReturned
}

func (ws *wrapperBodyState) handleAssignExprs(lhs, rhs []ast.Expr) {
	for i, r := range rhs {
		if call, ok := ast.Unparen(r).(*ast.CallExpr); ok {
			ws.handleCallExpr(call)
		}
		if i >= len(lhs) {
			continue
		}
		nm := astcore.ExprName(lhs[i])
		if nm == "" || nm == "_" {
			continue
		}
		if idx, isAlias := ws.txAliases[nm]; isAlias {
			ws.swapped[idx] = true
			delete(ws.txAliases, nm)
		}
		if rhsName := astcore.ExprName(r); rhsName != "" {
			if idx, ok := ws.txAliases[rhsName]; ok && !ws.swapped[idx] {
				ws.txAliases[nm] = idx
			}
		}
	}
	for i := len(rhs); i < len(lhs); i++ {
		nm := astcore.ExprName(lhs[i])
		if nm == "" || nm == "_" {
			continue
		}
		if idx, isAlias := ws.txAliases[nm]; isAlias {
			ws.swapped[idx] = true
			delete(ws.txAliases, nm)
		}
	}
}

func (ws *wrapperBodyState) handleDeferStmt(d *ast.DeferStmt) {
	if d.Call == nil {
		return
	}
	if lit, ok := ast.Unparen(d.Call.Fun).(*ast.FuncLit); ok && lit.Body != nil {
		ws.walkStmtList(lit.Body.List)
		return
	}
	ws.handleCallExpr(d.Call)
}

func (ws *wrapperBodyState) handleIfStmt(x *ast.IfStmt) {
	if isConstBoolIdent(x.Cond, "false") {
		return
	}
	if x.Init != nil {
		ws.walkStmt(x.Init)
	}
	if nm, ok := nilCheckVarName(x.Cond); ok && blockAlwaysTerminates(x.Body) {
		if idx, isParam := ws.paramIdx[nm]; isParam {
			ws.nilGuardRetParams[idx] = true
		}
		return
	}
	if isConstBoolIdent(x.Cond, "true") {
		ws.walkStmtList(x.Body.List)
		return
	}
	savedReturned := ws.returned
	ws.walkStmtList(x.Body.List)
	thenRet := ws.returned
	ws.returned = savedReturned
	if x.Else != nil {
		ws.walkStmt(x.Else)
		ws.returned = thenRet && ws.returned
		return
	}
	ws.returned = savedReturned
}

func (ws *wrapperBodyState) handleCallExpr(call *ast.CallExpr) {
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Rollback") {
		ws.recordDirectRollback(call, callee)
		return
	}
	if ws.resolver == nil || ws.depth >= 4 {
		return
	}
	inner, ok := ws.resolver.SummarizeTxWrapper(ws.target.PkgDir, ws.target.File, ws.target.Decl, callee, ws.depth+1)
	if !ok {
		return
	}
	ws.recordForwardedRollback(call, inner)
}

func (ws *wrapperBodyState) recordDirectRollback(call *ast.CallExpr, callee string) {
	recv := strings.TrimSuffix(callee, ".Rollback")
	pIdx, ok := ws.txAliases[recv]
	if !ok || ws.swapped[pIdx] {
		return
	}
	if len(call.Args) == 0 {
		ws.summary.ValidForTxParam[pIdx] = true
		ws.summary.ZeroArgRollback = true
		return
	}
	ws.summary.ValidForTxParam[pIdx] = true
	use, hasUse := ws.ctxUseByPos[call.Pos()]
	if !hasUse {
		return
	}
	if !use.isUnsafe() {
		if use.snapshot.originParam >= 0 && !ws.ctxRes.nonNilParams[use.snapshot.originParam] {
			ws.summary.RequiresNonNilCtxParam = use.snapshot.originParam
		}
		return
	}
	if use.snapshot.originParam < 0 {
		if cIdx, isParam := ws.paramIdx[use.ctxVarName]; isParam && !use.snapshot.isCancelled() && !use.cancelledBeforeDefer && !use.byRefMutatedUnsafe {
			ws.summary.RequiresSafeCtxParam = cIdx
			return
		}
	}
	ws.summary.InternalCtxRisk = true
}

func (ws *wrapperBodyState) recordForwardedRollback(call *ast.CallExpr, inner TxWrapperSummary) {
	if inner.InternalCtxRisk {
		ws.summary.InternalCtxRisk = true
	}
	matchedParam := -1
	for argIdx, arg := range call.Args {
		if !inner.ValidForTxParam[argIdx] {
			continue
		}
		if pIdx, ok := ws.txAliases[astcore.ExprName(arg)]; ok && !ws.swapped[pIdx] {
			matchedParam = pIdx
			ws.summary.ValidForTxParam[pIdx] = true
		}
	}
	if matchedParam < 0 {
		return
	}
	ws.propagateInnerCtxRequirements(call, inner)
}

func (ws *wrapperBodyState) propagateInnerCtxRequirements(call *ast.CallExpr, inner TxWrapperSummary) {
	if inner.RequiresNonNilCtxParam >= 0 && inner.RequiresNonNilCtxParam < len(call.Args) {
		argName := astcore.ExprName(call.Args[inner.RequiresNonNilCtxParam])
		if argName == "nil" {
			ws.summary.InternalCtxRisk = true
		} else if cIdx, isParam := ws.paramIdx[argName]; isParam && !ws.ctxRes.nonNilParams[cIdx] {
			ws.summary.RequiresNonNilCtxParam = cIdx
		}
	}
	if inner.RequiresSafeCtxParam >= 0 && inner.RequiresSafeCtxParam < len(call.Args) {
		use, hasUse := ws.ctxUseByPos[call.Pos()]
		if hasUse && !use.isUnsafe() {
			if use.snapshot.originParam >= 0 && !ws.ctxRes.nonNilParams[use.snapshot.originParam] {
				ws.summary.RequiresNonNilCtxParam = use.snapshot.originParam
			}
			return
		}
		argName := astcore.ExprName(call.Args[inner.RequiresSafeCtxParam])
		if cIdx, isParam := ws.paramIdx[argName]; isParam {
			ws.summary.RequiresSafeCtxParam = cIdx
			return
		}
		ws.summary.InternalCtxRisk = true
	}
}

func shouldSuppressPureHelperCtx(fn *ast.FuncDecl, _ *ast.File, dirRel string, resolver *TxPackageResolver, ctxRes txCtxAnalysis) bool {
	if resolver == nil || ctxRes.usedParamIdx < 0 || !isPureRollbackHelper(fn) {
		return false
	}
	if hasIntrinsicCtxDefect(ctxRes.uses) {
		return false
	}
	pkg := resolver.loadPkg(dirRel)
	if pkg == nil {
		return false
	}
	return pkgCallsPureHelperSafelyOnly(pkg, dirRel, fn, resolver)
}

func hasIntrinsicCtxDefect(uses []txRollbackCtxUse) bool {
	for _, u := range uses {
		if u.isUnsafe() && (u.snapshot.isZeroTimeout() || u.snapshot.isCancelled() || u.cancelledBeforeDefer || u.byRefMutatedUnsafe || u.snapshot.isNilParent()) {
			return true
		}
	}
	return false
}

func pkgCallsPureHelperSafelyOnly(pkg *resolvedGoPkg, dirRel string, targetFn *ast.FuncDecl, resolver *TxPackageResolver) bool {
	sawSafeCaller := false
	for _, pf := range pkg.files {
		for _, decl := range pf.Decls {
			callerFn, ok := decl.(*ast.FuncDecl)
			if !ok || callerFn.Body == nil || callerFn == targetFn {
				continue
			}
			callerCtx := analyzeTxCtxLifecycle(pkg.fset, pf, callerFn, dirRel, resolver, 1)
			safeHit, unsafeHit := inspectCallerUsesOfHelper(callerCtx.uses, targetFn.Name.Name)
			if unsafeHit {
				return false
			}
			sawSafeCaller = sawSafeCaller || safeHit
		}
	}
	return sawSafeCaller
}

func inspectCallerUsesOfHelper(uses []txRollbackCtxUse, helperName string) (sawSafe, sawUnsafe bool) {
	for _, u := range uses {
		if u.helper.isHelper && matchesFnCallee(u.callee, helperName) {
			if u.isUnsafe() {
				return false, true
			}
			sawSafe = true
		}
	}
	return sawSafe, false
}

func matchesFnCallee(callee, fnName string) bool {
	if callee == fnName {
		return true
	}
	return strings.HasSuffix(callee, "."+fnName)
}

func isPureRollbackHelper(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	pure := false
	bad := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, isDefer := n.(*ast.DeferStmt); isDefer {
			// A pure rollback helper executes Rollback directly (defer cancel() is fine, defer tx.Rollback is business fn).
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := astcore.ExprName(call.Fun)
		switch {
		case strings.HasSuffix(callee, ".Rollback"):
			pure = true
		case strings.HasSuffix(callee, ".Begin"), strings.HasSuffix(callee, ".BeginTx"),
			strings.HasSuffix(callee, ".Commit"), astcore.IsSQLCall(callee),
			strings.HasPrefix(callee, "http."), strings.HasSuffix(callee, ".Unmarshal"):
			bad = true
			return false
		}
		return true
	})
	return pure && !bad
}

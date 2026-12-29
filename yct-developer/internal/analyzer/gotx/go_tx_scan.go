package gotx

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func txScanDeferStmt(sc *txLifecycleScanner, x *ast.DeferStmt) {
	if x.Call == nil {
		return
	}
	if lit, ok := ast.Unparen(x.Call.Fun).(*ast.FuncLit); ok && lit.Body != nil {
		txScanDeferClosure(sc, lit, x.Call.Args)
		return
	}
	txScanApplyDeferRollback(sc, x.Call, nil)
}

func txScanDeferClosure(sc *txLifecycleScanner, lit *ast.FuncLit, args []ast.Expr) {
	paramArgs := make(map[string]string)
	for i, nm := range flattenFuncParamNames(lit.Type) {
		if nm != "" && i < len(args) {
			paramArgs[nm] = astcore.ExprName(args[i])
		}
	}
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			txScanApplyDeferRollback(sc, call, paramArgs)
		}
		return true
	})
}

func txScanApplyDeferRollback(sc *txLifecycleScanner, call *ast.CallExpr, paramArgs map[string]string) {
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Rollback") {
		if sc.isCallCtxUnsafe(call.Pos()) {
			return
		}
		recv := strings.TrimSuffix(callee, ".Rollback")
		txScanMarkGuardedByDefer(sc, recv, paramArgs)
		return
	}
	if sc.in.resolver == nil {
		return
	}
	summary, ok := sc.in.resolver.SummarizeTxWrapper(sc.in.callerDirRel, sc.in.file, sc.in.fn, callee, 1)
	if !ok || sc.isCallCtxUnsafe(call.Pos()) {
		return
	}
	if hasNilGuardedParamArg(call, summary) {
		return
	}
	for argIdx, arg := range call.Args {
		if summary.ValidForTxParam[argIdx] {
			txScanMarkGuardedByDefer(sc, astcore.ExprName(arg), paramArgs)
		}
	}
}

func hasNilGuardedParamArg(call *ast.CallExpr, summary TxWrapperSummary) bool {
	for idx := range summary.NeedsNonNilParams {
		if idx >= 0 && idx < len(call.Args) && astcore.ExprName(call.Args[idx]) == "nil" {
			return true
		}
	}
	return false
}

func txScanMarkGuardedByDefer(sc *txLifecycleScanner, varName string, paramArgs map[string]string) {
	if varName == "" {
		return
	}
	isValue := paramArgs == nil
	targetVar := varName
	if paramArgs != nil {
		if outerName, isParam := paramArgs[varName]; isParam {
			isValue = true
			targetVar = outerName
		}
	}
	for _, s := range sc.activeByVar[targetVar] {
		s.guarded = true
		if isValue {
			s.hasValueDefer = true
		} else {
			sc.byRefDefers[targetVar] = append(sc.byRefDefers[targetVar], byRefTxDefer{site: s})
		}
	}
}

func txScanReturnStmt(sc *txLifecycleScanner, x *ast.ReturnStmt) {
	returnedVars := make(map[string]bool)
	txScanNamedReturns(sc, x, returnedVars)
	for _, r := range x.Results {
		txScanReturnCalls(sc, r)
		txScanInspectNestedFuncLits(sc, r)
		if nm := astcore.ExprName(r); nm != "" {
			returnedVars[nm] = true
			txScanMarkReturnedToCaller(sc.activeByVar[nm])
		}
	}
	txScanMarkUnguardedExits(sc, x, returnedVars)
}

func txScanReturnCalls(sc *txLifecycleScanner, expr ast.Expr) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			sc.handleSyncCall(call)
		}
		return true
	})
}

func txScanNamedReturns(sc *txLifecycleScanner, x *ast.ReturnStmt, returnedVars map[string]bool) {
	if len(sc.namedReturns) == 0 {
		return
	}
	if len(x.Results) == 0 {
		for _, retVar := range sc.namedReturns {
			returnedVars[retVar] = true
			txScanMarkReturnedToCaller(sc.activeByVar[retVar])
		}
		return
	}
	for slotIdx, retVar := range sc.namedReturns {
		if retVar == "" || slotIdx >= len(x.Results) {
			continue
		}
		if astcore.ExprName(x.Results[slotIdx]) == retVar {
			returnedVars[retVar] = true
			txScanMarkReturnedToCaller(sc.activeByVar[retVar])
			continue
		}
		txScanInvalidateByRefDefers(sc.byRefDefers[retVar])
	}
}

func txScanMarkReturnedToCaller(sites []*txBeginSite) {
	for _, s := range sites {
		s.returnedToCaller = true
	}
}

func txScanInvalidateByRefDefers(defers []byRefTxDefer) {
	for _, d := range defers {
		if d.site != nil && !d.site.hasValueDefer {
			d.site.guarded = false
			d.site.failed = true
		}
	}
}

func txScanMarkUnguardedExits(sc *txLifecycleScanner, x *ast.ReturnStmt, returnedVars map[string]bool) {
	for vName, sites := range sc.activeByVar {
		if returnedVars[vName] {
			continue
		}
		for _, s := range sites {
			if !s.guarded && !s.syncRolledBack && !s.returnedToCaller && !returnCallsCommitForVar(x, vName) {
				s.hasUnguardedExit = true
			}
		}
	}
}

func txScanIfStmt(sc *txLifecycleScanner, x *ast.IfStmt) {
	if x.Init != nil {
		sc.walkStmt(x.Init)
	}
	if txScanIsBeginErrEarlyReturn(sc, x) {
		return
	}
	savedActive, savedByRef := sc.cloneState()
	savedSync := snapshotSyncRolledBack(sc.activeByVar)
	sc.walkBlock(x.Body)
	thenActive := sc.activeByVar
	thenTerminates := blockAlwaysTerminates(x.Body)
	sc.restoreState(savedActive, savedByRef)
	if thenTerminates {
		restoreSyncRolledBack(savedSync)
	}
	if x.Else == nil {
		if !thenTerminates {
			sc.mergeActive(thenActive)
		}
		return
	}
	sc.walkStmt(x.Else)
	sc.mergeActive(thenActive)
}

func txScanIsBeginErrEarlyReturn(sc *txLifecycleScanner, x *ast.IfStmt) bool {
	if x.Else != nil || !blockAlwaysTerminates(x.Body) {
		return false
	}
	errVar, ok := errNotNilVarName(x.Cond)
	if !ok {
		return false
	}
	for _, sites := range sc.activeByVar {
		for _, s := range sites {
			if s.errVar == errVar && !s.guarded {
				return true
			}
		}
	}
	return false
}

func txScanSwitchStmt(sc *txLifecycleScanner, x *ast.SwitchStmt) {
	if x.Init != nil {
		sc.walkStmt(x.Init)
	}
	if x.Body == nil {
		return
	}
	savedActive, savedByRef := sc.cloneState()
	merged := make(map[string][]*txBeginSite)
	for _, st := range x.Body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok {
			continue
		}
		bActive, bByRef := sc.cloneState()
		sc.restoreState(bActive, bByRef)
		for _, bst := range cc.Body {
			sc.walkStmt(bst)
		}
		for k, list := range sc.activeByVar {
			for _, s := range list {
				if !slices.Contains(merged[k], s) {
					merged[k] = append(merged[k], s)
				}
			}
		}
		sc.restoreState(savedActive, savedByRef)
	}
	sc.mergeActive(merged)
}

func txScanInspectNestedFuncLits(sc *txLifecycleScanner, node ast.Node) {
	ast.Inspect(node, func(n ast.Node) bool {
		lit, ok := n.(*ast.FuncLit)
		if !ok || lit.Body == nil {
			return true
		}
		fnFake := &ast.FuncDecl{Name: ast.NewIdent(sc.in.sym + "$lit"), Type: lit.Type, Body: lit.Body}
		sc.nestedIssues = append(sc.nestedIssues, AnalyzeGoFuncTxRollback(sc.in.fset, sc.in.file, fnFake, sc.in.sym, sc.in.resolver)...)
		return false
	})
}

func returnCallsCommitForVar(ret *ast.ReturnStmt, txVar string) bool {
	if ret == nil || txVar == "" {
		return false
	}
	for _, r := range ret.Results {
		if call, ok := ast.Unparen(r).(*ast.CallExpr); ok && astcore.ExprName(call.Fun) == txVar+".Commit" {
			return true
		}
	}
	return false
}

func snapshotSyncRolledBack(active map[string][]*txBeginSite) map[*txBeginSite]bool {
	out := make(map[*txBeginSite]bool)
	for _, sites := range active {
		for _, s := range sites {
			out[s] = s.syncRolledBack
		}
	}
	return out
}

func restoreSyncRolledBack(saved map[*txBeginSite]bool) {
	for s, v := range saved {
		s.syncRolledBack = v
	}
}

func isTxBeginCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	callee := astcore.ExprName(call.Fun)
	return strings.HasSuffix(callee, ".Begin") || strings.HasSuffix(callee, ".BeginTx")
}

func errNotNilVarName(cond ast.Expr) (string, bool) {
	bin, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return "", false
	}
	if astcore.IsNilIdent(bin.Y) {
		if id, ok := ast.Unparen(bin.X).(*ast.Ident); ok {
			return id.Name, true
		}
	}
	if astcore.IsNilIdent(bin.X) {
		if id, ok := ast.Unparen(bin.Y).(*ast.Ident); ok {
			return id.Name, true
		}
	}
	return "", false
}

func isConstBoolIdent(e ast.Expr, want string) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && id.Name == want
}

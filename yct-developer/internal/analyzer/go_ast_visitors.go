package analyzer

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func blockHasShutdownOrCancel(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if isNodeShutdownOrCancel(n) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isNodeShutdownOrCancel(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.SelectStmt:
		return true
	case *ast.UnaryExpr:
		return x.Op == token.ARROW
	case *ast.CallExpr:
		cn := strings.ToLower(astcore.ExprName(x.Fun))
		return strings.HasSuffix(cn, ".shutdown") || strings.HasSuffix(cn, ".close") ||
			strings.Contains(cn, "cancel") || strings.HasSuffix(cn, ".wait") ||
			strings.Contains(cn, "signal.notify")
	}
	return false
}

var stopSignalExactNames = map[string]bool{
	"ctx": true, "context": true, "done": true, "stop": true,
	"quit": true, "cancel": true, "wg": true, "eg": true,
}

func isStopSignalIdentName(name string) bool {
	low := strings.ToLower(name)
	if stopSignalExactNames[low] {
		return true
	}
	return strings.HasPrefix(low, "stop") || strings.HasPrefix(low, "cancel") ||
		strings.HasSuffix(low, "done") || strings.HasSuffix(low, "ctx")
}

func goroutineHasStopSignal(gs *ast.GoStmt) bool {
	return goroutineHasStopSignalWithParent(gs, false)
}

func goroutineHasStopSignalWithParent(gs *ast.GoStmt, parentHasStopper bool) bool {
	if fl, ok := gs.Call.Fun.(*ast.FuncLit); ok {
		return funcLitHasStopSignal(fl, parentHasStopper)
	}
	return callArgsHaveStopSignal(gs.Call.Args)
}

func funcLitHasStopSignal(fl *ast.FuncLit, parentHasStopper bool) bool {
	found, hasListenSend := false, false
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		return inspectGoroutineStopNode(n, &found, &hasListenSend)
	})
	return found || (hasListenSend && parentHasStopper)
}

func inspectGoroutineStopNode(n ast.Node, found, hasListenSend *bool) bool {
	if call, ok := n.(*ast.CallExpr); ok {
		return inspectGoroutineCallStop(call, found, hasListenSend)
	}
	switch x := n.(type) {
	case *ast.SelectStmt:
		if selectHasCancelOrDone(x) {
			*found = true
			return false
		}
	case *ast.ForStmt:
		if forCondChecksDoneOrCancel(x.Cond) {
			*found = true
			return false
		}
	case *ast.UnaryExpr:
		if x.Op == token.ARROW && exprMentionsStopSignal(x.X) {
			*found = true
			return false
		}
	case *ast.SendStmt:
		*hasListenSend = true
	}
	return true
}

func inspectGoroutineCallStop(x *ast.CallExpr, found, hasListenSend *bool) bool {
	callee := astcore.ExprName(x.Fun)
	cLow := strings.ToLower(callee)
	if callee == "close" && len(x.Args) == 1 && exprMentionsStopSignal(x.Args[0]) {
		*found = true
		return false
	}
	if strings.HasSuffix(cLow, ".done") || strings.Contains(cLow, "cancel") {
		*found = true
		return false
	}
	if strings.Contains(cLow, "listenandserve") || strings.Contains(cLow, ".serveunix") || strings.HasSuffix(cLow, ".serve") {
		*hasListenSend = true
	}
	if callArgsHaveStopSignal(x.Args) {
		*found = true
		return false
	}
	return true
}

func callArgsHaveStopSignal(args []ast.Expr) bool {
	for _, arg := range args {
		if id, ok := arg.(*ast.Ident); ok && isStopSignalIdentName(id.Name) {
			return true
		}
		if exprMentionsStopSignal(arg) {
			return true
		}
	}
	return false
}

func selectHasCancelOrDone(sel *ast.SelectStmt) bool {
	if sel == nil || sel.Body == nil {
		return false
	}
	for _, st := range sel.Body.List {
		cc, ok := st.(*ast.CommClause)
		if ok && cc.Comm != nil && exprMentionsStopSignal(cc.Comm) {
			return true
		}
	}
	return false
}

func forCondChecksDoneOrCancel(cond ast.Expr) bool {
	if cond == nil {
		return false
	}
	low := strings.ToLower(astcore.ExprTextApprox(cond))
	return astcore.ContainsAnySub(low, "err()", "done", "stop", "quit", "cancel")
}

func exprMentionsStopSignal(n ast.Node) bool {
	if n == nil {
		return false
	}
	hit := false
	ast.Inspect(n, func(sub ast.Node) bool {
		switch x := sub.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "Done" || x.Sel.Name == "Err" {
				hit = true
				return false
			}
		case *ast.Ident:
			low := strings.ToLower(x.Name)
			if low == "done" || low == "stop" || low == "quit" || low == "cancel" {
				hit = true
				return false
			}
		}
		return true
	})
	return hit
}

type lockBlockIOCtx struct {
	fnName     string
	addTag     func(string)
	addFinding func(string, token.Pos, string, string, string)
	res        *FileAnalysis
	imports    map[string]string
	lockActive bool
	lockVar    string
}

func inspectLockBlockIO(
	block *ast.BlockStmt,
	fnName string,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
	res *FileAnalysis,
	imports map[string]string,
) {
	ctx := &lockBlockIOCtx{
		fnName: fnName, addTag: addTag, addFinding: addFinding, res: res, imports: imports,
	}
	for _, stmt := range block.List {
		ctx.stepStmt(stmt)
	}
}

func (ctx *lockBlockIOCtx) stepStmt(stmt ast.Stmt) {
	if es, ok := stmt.(*ast.ExprStmt); ok {
		if call, ok := es.X.(*ast.CallExpr); ok {
			callee := astcore.ExprName(call.Fun)
			if strings.HasSuffix(callee, ".Lock") || strings.HasSuffix(callee, ".RLock") {
				ctx.addTag("mutex")
				ctx.res.HasConcurrency, ctx.res.HasMutex = true, true
				ctx.lockActive = true
				ctx.lockVar = strings.TrimSuffix(strings.TrimSuffix(callee, ".RLock"), ".Lock")
				return
			}
			if strings.HasSuffix(callee, ".Unlock") || strings.HasSuffix(callee, ".RUnlock") {
				ctx.lockActive = false
				return
			}
		}
	}
	if _, ok := stmt.(*ast.DeferStmt); ok || !ctx.lockActive {
		return
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if ok && goflow.BlockingIOCall(call, nil, ctx.imports) {
			ctx.addFinding(policy.RuleIOInsideLock, call.Pos(), ctx.fnName,
				"blocking I/O call "+astcore.ExprName(call.Fun)+" executed while holding lock "+ctx.lockVar+" in "+ctx.fnName,
				"medium")
		}
		return true
	})
}

// collectSafeFnStrVars marks local string variables whose reaching assignments are all compile-time literals
// and scalar variables explicitly bounded by an early-return literal whitelist guard in fnBody.
func collectSafeFnStrVars(fnBody *ast.BlockStmt, pkgConstStrs, pkgStaticMaps map[string]bool) map[string]bool {
	safe := astcore.CopyBoolMap(pkgConstStrs)
	if fnBody == nil {
		return safe
	}
	collectGuardedEnumVars(fnBody, safe)
	collectStaticAssignVars(fnBody, safe, pkgStaticMaps)
	return safe
}

func splitOrDisjuncts(e ast.Expr) []ast.Expr {
	cur := astcore.UnwrapParens(e)
	if bin, ok := cur.(*ast.BinaryExpr); ok && bin.Op == token.LOR {
		return append(splitOrDisjuncts(bin.X), splitOrDisjuncts(bin.Y)...)
	}
	return []ast.Expr{cur}
}

func collectGuardedEnumVars(fnBody *ast.BlockStmt, safe map[string]bool) {
	ast.Inspect(fnBody, func(n ast.Node) bool {
		ifSt, ok := n.(*ast.IfStmt)
		if !ok || ifSt.Body == nil || ifSt.Else != nil || !blockEndsWithReturn(ifSt.Body) {
			return true
		}
		for _, disj := range splitOrDisjuncts(ifSt.Cond) {
			if tgt, ok := guardedEnumTarget(disj); ok {
				safe[tgt] = true
			}
		}
		return true
	})
}

func collectStaticAssignVars(fnBody *ast.BlockStmt, safe, pkgStaticMaps map[string]bool) {
	assignSafe := make(map[string]bool)
	assignUnsafe := make(map[string]bool)
	for pass := 0; pass < 2; pass++ {
		merged := astcore.CopyBoolMap(safe)
		for k, v := range assignSafe {
			if v && !assignUnsafe[k] {
				merged[k] = true
			}
		}
		collectStaticAssignPass(fnBody, merged, pkgStaticMaps, assignSafe, assignUnsafe)
	}
	for k, v := range assignSafe {
		if v && !assignUnsafe[k] {
			safe[k] = true
		}
	}
}

func collectStaticAssignPass(fnBody *ast.BlockStmt, merged, pkgStaticMaps, assignSafe, assignUnsafe map[string]bool) {
	ast.Inspect(fnBody, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, rhs := range as.Rhs {
			if i >= len(as.Lhs) {
				continue
			}
			id, ok := as.Lhs[i].(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			if astcore.IsStaticStringExpr(rhs, merged, pkgStaticMaps) {
				assignSafe[id.Name] = true
			} else {
				assignUnsafe[id.Name] = true
			}
		}
		return true
	})
}

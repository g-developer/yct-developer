package gotx

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func txCtxWalkDecl(tr *txCtxTracker, x *ast.DeclStmt, depth int) {
	gd, ok := x.Decl.(*ast.GenDecl)
	if !ok || gd.Tok != token.VAR {
		return
	}
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		if len(vs.Values) == 0 {
			for _, nm := range vs.Names {
				if nm != nil && nm.Name != "_" {
					tr.nilVars[nm.Name] = true
				}
			}
			continue
		}
		txCtxAssignPairs(tr, identExprs(vs.Names), vs.Values, depth)
	}
}

func identExprs(ids []*ast.Ident) []ast.Expr {
	out := make([]ast.Expr, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

func txCtxAssignPairs(tr *txCtxTracker, lhs, rhs []ast.Expr, depth int) {
	if len(rhs) == 1 {
		if call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr); ok {
			if txCtxHandleFactoryAssign(tr, lhs, call) {
				return
			}
			txCtxInspectSyncCall(tr, call, depth)
		}
	}
	for i, r := range rhs {
		if i >= len(lhs) {
			break
		}
		txCtxHandleSingleAssign(tr, lhs[i], r)
	}
}

func txCtxHandleFactoryAssign(tr *txCtxTracker, lhs []ast.Expr, call *ast.CallExpr) bool {
	callee := astcore.ExprName(call.Fun)
	if !isCtxFactoryCallee(callee) || len(lhs) == 0 {
		return false
	}
	ctxVar := astcore.ExprName(lhs[0])
	st := evalTxCtxExpr(tr, call)
	if ctxVar != "" && ctxVar != "_" {
		tr.setVarState(ctxVar, st)
	}
	if len(lhs) >= 2 {
		if cKey := canonicalCancelKey(lhs[1]); cKey != "" && ctxVar != "" && ctxVar != "_" {
			tr.cancelTargets[cKey] = ctxVar
		}
	}
	return true
}

func txCtxHandleSingleAssign(tr *txCtxTracker, lhs, rhs ast.Expr) {
	lKey := canonicalCancelKey(lhs)
	unparenRHS := ast.Unparen(rhs)
	if lit, ok := unparenRHS.(*ast.FuncLit); ok && lKey != "" {
		tr.localClosures[lKey] = lit
	}
	if cl := unwrapCompositeLit(unparenRHS); cl != nil && lKey != "" {
		txCtxBindStructCancelFields(tr, lKey, cl)
	}
	if rKey := canonicalCancelKey(rhs); rKey != "" && lKey != "" {
		if target, ok := tr.cancelTargets[rKey]; ok {
			tr.cancelTargets[lKey] = target
		}
	}
	if un, ok := unparenRHS.(*ast.UnaryExpr); ok && un.Op == token.ARROW {
		txCtxMarkDoneReceived(tr, un.X)
	}
	if lID, ok := ast.Unparen(lhs).(*ast.Ident); ok && lID.Name != "_" {
		tr.setVarState(lID.Name, evalTxCtxExpr(tr, rhs))
	}
}

func unwrapCompositeLit(e ast.Expr) *ast.CompositeLit {
	if cl, ok := e.(*ast.CompositeLit); ok {
		return cl
	}
	if un, ok := e.(*ast.UnaryExpr); ok && un.Op == token.AND {
		if cl, ok := ast.Unparen(un.X).(*ast.CompositeLit); ok {
			return cl
		}
	}
	return nil
}

func txCtxBindStructCancelFields(tr *txCtxTracker, varKey string, cl *ast.CompositeLit) {
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		fName := astcore.ExprName(kv.Key)
		rKey := canonicalCancelKey(kv.Value)
		if fName != "" && rKey != "" {
			if target, ok := tr.cancelTargets[rKey]; ok {
				tr.cancelTargets[varKey+"."+fName] = target
			}
		}
	}
}

func txCtxWalkExpr(tr *txCtxTracker, x *ast.ExprStmt, depth int) {
	if un, ok := ast.Unparen(x.X).(*ast.UnaryExpr); ok && un.Op == token.ARROW {
		txCtxMarkDoneReceived(tr, un.X)
		return
	}
	call, ok := ast.Unparen(x.X).(*ast.CallExpr)
	if !ok {
		return
	}
	txCtxInspectSyncCall(tr, call, depth)
}

func txCtxInspectSyncCall(tr *txCtxTracker, call *ast.CallExpr, depth int) {
	if lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit); ok {
		txCtxWalkClosureLit(tr, lit, depth)
		return
	}
	callee := canonicalCancelKey(call.Fun)
	if lit, ok := tr.localClosures[callee]; ok {
		txCtxWalkClosureLit(tr, lit, depth)
		return
	}
	if ctxVar, ok := tr.cancelTargets[callee]; ok {
		tr.markVarCancelled(ctxVar)
		return
	}
	txCtxRecordSyncRollback(tr, call, depth)
}

func txCtxWalkClosureLit(tr *txCtxTracker, lit *ast.FuncLit, depth int) {
	if lit == nil || lit.Body == nil || tr.visitedLits[lit] {
		return
	}
	tr.visitedLits[lit] = true
	defer delete(tr.visitedLits, lit)
	tr.walkBlock(lit.Body, depth)
}

func txCtxMarkDoneReceived(tr *txCtxTracker, expr ast.Expr) {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Done" {
		return
	}
	ctxVar := astcore.ExprName(sel.X)
	if ctxVar == "" {
		return
	}
	tr.markVarCancelled(ctxVar)
}

func txCtxRecordSyncRollback(tr *txCtxTracker, call *ast.CallExpr, depth int) {
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Rollback") && len(call.Args) > 0 {
		arg := call.Args[0]
		tr.uses = append(tr.uses, txRollbackCtxUse{
			pos:        call.Pos(),
			callee:     callee,
			argExpr:    arg,
			ctxVarName: astcore.ExprName(arg),
			snapshot:   evalTxCtxExpr(tr, arg),
		})
		return
	}
	recordTxCtxHelperCall(tr, call, false, 0, depth)
}

func walkTxCtxDeferStmt(tr *txCtxTracker, x *ast.DeferStmt, depth int) {
	seq := tr.deferSeq
	tr.deferSeq++
	call := x.Call
	if call == nil {
		return
	}
	if lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit); ok {
		walkTxCtxDeferFuncLit(tr, lit, call.Args, seq, depth)
		return
	}
	cKey := canonicalCancelKey(call.Fun)
	if ctxVar, ok := tr.cancelTargets[cKey]; ok {
		tr.deferCancels[ctxVar] = append(tr.deferCancels[ctxVar], seq)
		return
	}
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Rollback") && len(call.Args) > 0 {
		arg := call.Args[0]
		tr.uses = append(tr.uses, txRollbackCtxUse{
			pos:        call.Pos(),
			callee:     callee,
			argExpr:    arg,
			ctxVarName: astcore.ExprName(arg),
			isDefer:    true,
			seq:        seq,
			snapshot:   evalTxCtxExpr(tr, arg),
		})
		return
	}
	recordTxCtxHelperCall(tr, call, true, seq, depth)
}

func walkTxCtxDeferFuncLit(tr *txCtxTracker, lit *ast.FuncLit, args []ast.Expr, seq, depth int) {
	if lit == nil || lit.Body == nil {
		return
	}
	paramBindings := make(map[string]ctxSafetyState)
	for i, nm := range flattenFuncParamNames(lit.Type) {
		if nm != "" && i < len(args) {
			paramBindings[nm] = evalTxCtxExpr(tr, args[i])
		}
	}
	localCancelled := make(map[string]bool)
	for _, st := range lit.Body.List {
		inspectTxCtxDeferClosureStmt(tr, st, paramBindings, localCancelled, seq, depth)
	}
}

func inspectTxCtxDeferClosureStmt(
	tr *txCtxTracker,
	st ast.Stmt,
	paramBindings map[string]ctxSafetyState,
	localCancelled map[string]bool,
	seq, depth int,
) {
	ast.Inspect(st, func(n ast.Node) bool {
		if _, isDefer := n.(*ast.DeferStmt); isDefer {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		cKey := canonicalCancelKey(call.Fun)
		if ctxVar, ok := tr.cancelTargets[cKey]; ok {
			localCancelled[ctxVar] = true
			return true
		}
		callee := astcore.ExprName(call.Fun)
		if strings.HasSuffix(callee, ".Rollback") && len(call.Args) > 0 {
			recordTxCtxDeferClosureRollback(tr, call, callee, paramBindings, localCancelled, seq)
			return true
		}
		recordTxCtxDeferClosureHelper(tr, call, paramBindings, localCancelled, seq, depth)
		return true
	})
}

func recordTxCtxDeferClosureRollback(
	tr *txCtxTracker,
	call *ast.CallExpr,
	callee string,
	paramBindings map[string]ctxSafetyState,
	localCancelled map[string]bool,
	seq int,
) {
	arg := call.Args[0]
	argName := astcore.ExprName(arg)
	snap, isParam := paramBindings[argName]
	byRef := !isParam && argName != ""
	if !isParam {
		snap = evalTxCtxExpr(tr, arg)
	}
	tr.uses = append(tr.uses, txRollbackCtxUse{
		pos:                  call.Pos(),
		callee:               callee,
		argExpr:              arg,
		ctxVarName:           argName,
		isDefer:              true,
		seq:                  seq,
		byRefCapture:         byRef,
		cancelledBeforeDefer: localCancelled[argName],
		snapshot:             snap,
	})
}

func recordTxCtxDeferClosureHelper(
	tr *txCtxTracker,
	call *ast.CallExpr,
	paramBindings map[string]ctxSafetyState,
	localCancelled map[string]bool,
	seq, depth int,
) {
	if tr.in.resolver == nil || depth >= 4 {
		return
	}
	summary, ok := tr.in.resolver.SummarizeTxWrapper(tr.in.callerDirRel, tr.in.file, tr.in.fn, astcore.ExprName(call.Fun), depth+1)
	if !ok {
		return
	}
	appendTxCtxHelperUse(txCtxHelperAppendInput{
		tr: tr, call: call, summary: summary, isDefer: true, seq: seq,
		paramBindings: paramBindings, localCancelled: localCancelled,
	})
}

func recordTxCtxHelperCall(tr *txCtxTracker, call *ast.CallExpr, isDefer bool, seq, depth int) {
	if tr.in.resolver == nil || depth >= 4 {
		return
	}
	summary, ok := tr.in.resolver.SummarizeTxWrapper(tr.in.callerDirRel, tr.in.file, tr.in.fn, astcore.ExprName(call.Fun), depth+1)
	if !ok {
		return
	}
	appendTxCtxHelperUse(txCtxHelperAppendInput{
		tr: tr, call: call, summary: summary, isDefer: isDefer, seq: seq,
	})
}

type txCtxHelperAppendInput struct {
	tr             *txCtxTracker
	call           *ast.CallExpr
	summary        TxWrapperSummary
	isDefer        bool
	seq            int
	paramBindings  map[string]ctxSafetyState
	localCancelled map[string]bool
}

func appendTxCtxHelperUse(in txCtxHelperAppendInput) {
	tr, call, summary := in.tr, in.call, in.summary
	if !summary.hasTxRollback() {
		return
	}
	ctxIdx := summary.RequiresSafeCtxParam
	if ctxIdx < 0 {
		ctxIdx = summary.RequiresNonNilCtxParam
	}
	if ctxIdx < 0 || ctxIdx >= len(call.Args) {
		if summary.InternalCtxRisk {
			tr.uses = append(tr.uses, txRollbackCtxUse{
				pos: call.Pos(), callee: astcore.ExprName(call.Fun), isDefer: in.isDefer, seq: in.seq,
				helper: txCtxHelperMeta{isHelper: true, nonNilParam: -1, safeCtxParam: -1, internalRisk: true},
			})
		}
		return
	}
	arg := call.Args[ctxIdx]
	argName := astcore.ExprName(arg)
	snap, isParam := in.paramBindings[argName]
	byRef := in.isDefer && in.paramBindings != nil && !isParam && argName != ""
	if !isParam {
		snap = evalTxCtxExpr(tr, arg)
	}
	tr.uses = append(tr.uses, txRollbackCtxUse{
		pos: call.Pos(), callee: astcore.ExprName(call.Fun), argExpr: arg, ctxVarName: argName,
		isDefer: in.isDefer, seq: in.seq, byRefCapture: byRef,
		cancelledBeforeDefer: in.localCancelled[argName], snapshot: snap,
		helper: txCtxHelperMeta{
			isHelper:     true,
			nonNilParam:  summary.RequiresNonNilCtxParam,
			safeCtxParam: summary.RequiresSafeCtxParam,
			internalRisk: summary.InternalCtxRisk,
		},
	})
}

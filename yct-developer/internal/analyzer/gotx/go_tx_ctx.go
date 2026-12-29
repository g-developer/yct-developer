package gotx

import (
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

type ctxSafetyStatus uint8

const (
	ctxStatusUnsafe ctxSafetyStatus = iota
	ctxStatusSafe
	ctxStatusCancelled
	ctxStatusZeroTimeout
	ctxStatusNilParent
)

type ctxSafetyState struct {
	status      ctxSafetyStatus
	originParam int
}

func (s ctxSafetyState) isSafe() bool        { return s.status == ctxStatusSafe }
func (s ctxSafetyState) isCancelled() bool   { return s.status == ctxStatusCancelled }
func (s ctxSafetyState) isZeroTimeout() bool { return s.status == ctxStatusZeroTimeout }
func (s ctxSafetyState) isNilParent() bool   { return s.status == ctxStatusNilParent }

type txCtxHelperMeta struct {
	isHelper     bool
	nonNilParam  int
	safeCtxParam int
	internalRisk bool
}

type txRollbackCtxUse struct {
	pos                  token.Pos
	callee               string
	argExpr              ast.Expr
	ctxVarName           string
	isDefer              bool
	seq                  int
	byRefCapture         bool
	byRefMutatedUnsafe   bool
	byRefMutatedNil      bool
	cancelledBeforeDefer bool
	snapshot             ctxSafetyState
	helper               txCtxHelperMeta
}

type txCtxAnalysis struct {
	uses            []txRollbackCtxUse
	deferCancels    map[string][]int
	nonNilParams    map[int]bool
	directUseSafe   bool
	usedParamIdx    int
	needsNonNilIdx  int
	hasInternalRisk bool
}

type txCtxTracker struct {
	in            txScanInput
	paramIdx      map[string]int
	localClosures map[string]*ast.FuncLit
	visitedLits   map[*ast.FuncLit]bool
	vars          map[string]ctxSafetyState
	nilVars       map[string]bool
	cancelTargets map[string]string
	nonNilParams  map[int]bool
	deferSeq      int
	deferCancels  map[string][]int
	uses          []txRollbackCtxUse
}

func analyzeTxCtxLifecycle(
	fset *token.FileSet,
	file *ast.File,
	fn *ast.FuncDecl,
	callerDirRel string,
	resolver *TxPackageResolver,
	depth int,
) txCtxAnalysis {
	tr := &txCtxTracker{
		in: txScanInput{
			fset:         fset,
			file:         file,
			fn:           fn,
			callerDirRel: callerDirRel,
			resolver:     resolver,
		},
		paramIdx:      astcore.FlattenFuncParamIndices(fn.Type),
		localClosures: make(map[string]*ast.FuncLit),
		visitedLits:   make(map[*ast.FuncLit]bool),
		vars:          make(map[string]ctxSafetyState),
		nilVars:       make(map[string]bool),
		cancelTargets: make(map[string]string),
		nonNilParams:  make(map[int]bool),
		deferCancels:  make(map[string][]int),
	}
	if fn.Body != nil {
		tr.walkBlock(fn.Body, depth)
	}
	return tr.finalize()
}

func (tr *txCtxTracker) finalize() txCtxAnalysis {
	res := txCtxAnalysis{
		uses:           tr.uses,
		deferCancels:   tr.deferCancels,
		nonNilParams:   tr.nonNilParams,
		usedParamIdx:   -1,
		needsNonNilIdx: -1,
	}
	for i := range res.uses {
		u := &res.uses[i]
		if !u.isDefer {
			continue
		}
		if tr.hasLaterDeferCancel(u.ctxVarName, u.seq) {
			u.cancelledBeforeDefer = true
		}
	}
	for _, u := range res.uses {
		if u.isUnsafe() {
			res.hasInternalRisk = true
		} else {
			res.directUseSafe = true
			if u.snapshot.originParam >= 0 && !tr.nonNilParams[u.snapshot.originParam] {
				res.needsNonNilIdx = u.snapshot.originParam
			}
		}
		if u.snapshot.originParam < 0 {
			if pIdx, ok := tr.paramIdx[u.ctxVarName]; ok && !u.snapshot.isSafe() {
				res.usedParamIdx = pIdx
			}
		}
	}
	return res
}

func (tr *txCtxTracker) hasLaterDeferCancel(ctxVar string, useSeq int) bool {
	if ctxVar == "" {
		return false
	}
	for _, cancelSeq := range tr.deferCancels[ctxVar] {
		if cancelSeq > useSeq {
			return true
		}
	}
	return false
}

func (u txRollbackCtxUse) isUnsafe() bool {
	if u.helper.isHelper {
		return u.helper.internalRisk ||
			(u.helper.nonNilParam >= 0 && (u.snapshot.isNilParent() || u.byRefMutatedNil)) ||
			(u.helper.safeCtxParam >= 0 && u.isCtxStateBroken())
	}
	return u.isCtxStateBroken()
}

func (u txRollbackCtxUse) isCtxStateBroken() bool {
	return u.cancelledBeforeDefer || u.byRefMutatedUnsafe || !u.snapshot.isSafe()
}

func (tr *txCtxTracker) cloneVars() (map[string]ctxSafetyState, map[string]bool, map[string]string) {
	v := make(map[string]ctxSafetyState, len(tr.vars))
	for k, val := range tr.vars {
		v[k] = val
	}
	n := make(map[string]bool, len(tr.nilVars))
	for k, val := range tr.nilVars {
		n[k] = val
	}
	c := make(map[string]string, len(tr.cancelTargets))
	for k, val := range tr.cancelTargets {
		c[k] = val
	}
	return v, n, c
}

func (tr *txCtxTracker) restoreVars(v map[string]ctxSafetyState, n map[string]bool, c map[string]string) {
	tr.vars, tr.nilVars, tr.cancelTargets = v, n, c
}

var ctxStatusPriority = [5]uint8{
	ctxStatusSafe:        0,
	ctxStatusUnsafe:      1,
	ctxStatusNilParent:   2,
	ctxStatusZeroTimeout: 3,
	ctxStatusCancelled:   4,
}

func mergeCtxSafetyStatus(a, b ctxSafetyStatus) ctxSafetyStatus {
	if ctxStatusPriority[b] > ctxStatusPriority[a] {
		return b
	}
	return a
}

func (tr *txCtxTracker) mergeVars(otherVars map[string]ctxSafetyState, otherNil map[string]bool) {
	for k, ov := range otherVars {
		cur, ok := tr.vars[k]
		if !ok {
			if !ov.isSafe() {
				tr.vars[k] = ov
			}
			continue
		}
		tr.vars[k] = ctxSafetyState{
			status:      mergeCtxSafetyStatus(cur.status, ov.status),
			originParam: cur.originParam,
		}
	}
	for k := range otherNil {
		tr.nilVars[k] = true
	}
}

func (tr *txCtxTracker) walkBlock(b *ast.BlockStmt, depth int) {
	if b == nil {
		return
	}
	for _, st := range b.List {
		tr.walkStmt(st, depth)
	}
}

func (tr *txCtxTracker) walkStmt(st ast.Stmt, depth int) {
	switch x := st.(type) {
	case *ast.BlockStmt:
		tr.walkBlock(x, depth)
	case *ast.DeclStmt:
		txCtxWalkDecl(tr, x, depth)
	case *ast.AssignStmt:
		txCtxAssignPairs(tr, x.Lhs, x.Rhs, depth)
	case *ast.ExprStmt:
		txCtxWalkExpr(tr, x, depth)
	default:
		txCtxWalkControlStmt(tr, st, depth)
	}
}

func txCtxWalkControlStmt(tr *txCtxTracker, st ast.Stmt, depth int) {
	switch x := st.(type) {
	case *ast.DeferStmt:
		walkTxCtxDeferStmt(tr, x, depth)
	case *ast.IfStmt:
		tr.walkIfStmt(x, depth)
	case *ast.ForStmt:
		tr.walkBlock(x.Body, depth)
	case *ast.RangeStmt:
		tr.walkBlock(x.Body, depth)
	default:
		if sw, ok := st.(*ast.SwitchStmt); ok {
			tr.walkSwitchStmt(sw, depth)
		}
	}
}

func (tr *txCtxTracker) setVarState(name string, st ctxSafetyState) {
	tr.vars[name] = st
	if st.isNilParent() {
		tr.nilVars[name] = true
	} else if !isLiteralNilName(name) {
		delete(tr.nilVars, name)
	}
	for i := range tr.uses {
		u := &tr.uses[i]
		if u.byRefCapture && u.ctxVarName == name && !st.isSafe() {
			u.byRefMutatedUnsafe = true
			if st.isNilParent() {
				u.byRefMutatedNil = true
			}
		}
	}
}

func (tr *txCtxTracker) markVarCancelled(ctxVar string) {
	st := tr.vars[ctxVar]
	st.status = ctxStatusCancelled
	tr.vars[ctxVar] = st
	for i := range tr.uses {
		if tr.uses[i].isDefer && tr.uses[i].ctxVarName == ctxVar {
			tr.uses[i].cancelledBeforeDefer = true
		}
	}
}

func (tr *txCtxTracker) walkIfStmt(x *ast.IfStmt, depth int) {
	if x.Init != nil {
		tr.walkStmt(x.Init, depth)
	}
	if pName, ok := nilCheckVarName(x.Cond); ok {
		if pIdx, isParam := tr.paramIdx[pName]; isParam {
			if blockAlwaysTerminates(x.Body) || blockAssignsVar(x.Body, pName) {
				tr.nonNilParams[pIdx] = true
				delete(tr.nilVars, pName)
			}
		}
	}
	savedVars, savedNil, savedCancels := tr.cloneVars()
	tr.walkBlock(x.Body, depth)
	thenTerminates := blockAlwaysTerminates(x.Body)
	thenVars, thenNil := tr.vars, tr.nilVars

	if x.Else == nil {
		tr.restoreVars(savedVars, savedNil, savedCancels)
		if !thenTerminates {
			tr.mergeVars(thenVars, thenNil)
		}
		return
	}
	tr.restoreVars(savedVars, savedNil, savedCancels)
	tr.walkStmt(x.Else, depth)
	elseTerminates := stmtAlwaysTerminates(x.Else)
	switch {
	case thenTerminates && elseTerminates:
		tr.mergeVars(thenVars, thenNil)
	case thenTerminates:
		// Keep elseVars as active state.
	case elseTerminates:
		tr.vars, tr.nilVars = thenVars, thenNil
	default:
		tr.mergeVars(thenVars, thenNil)
	}
}

func (tr *txCtxTracker) walkSwitchStmt(x *ast.SwitchStmt, depth int) {
	if x.Init != nil {
		tr.walkStmt(x.Init, depth)
	}
	if x.Body == nil {
		return
	}
	savedVars, savedNil, savedCancels := tr.cloneVars()
	for _, st := range x.Body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok {
			continue
		}
		branchVars, branchNil, branchCancels := tr.cloneVars()
		tr.restoreVars(branchVars, branchNil, branchCancels)
		for _, bst := range cc.Body {
			tr.walkStmt(bst, depth)
		}
		if !stmtListAlwaysTerminates(cc.Body) {
			bV, bN := tr.vars, tr.nilVars
			tr.restoreVars(savedVars, savedNil, savedCancels)
			tr.mergeVars(bV, bN)
			savedVars, savedNil, savedCancels = tr.cloneVars()
		}
		tr.restoreVars(savedVars, savedNil, savedCancels)
	}
}

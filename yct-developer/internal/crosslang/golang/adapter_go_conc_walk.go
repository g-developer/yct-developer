package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/arch"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func goLoopHasResilienceGuard(body *ast.BlockStmt) bool {
	guarded := false
	protocol.GoLoopScopeWalk(body, func(node ast.Node) bool {
		if goResilienceGuardNode(node) {
			guarded = true
			return false
		}
		return true
	})
	return guarded
}

// goBlockHasResilienceGuard recognizes only structured admission operations in
// the current function body. Names, declarations, comments and strings are not
// evidence of a guard.
func goBlockHasResilienceGuard(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	guarded := false
	protocol.GoLoopScopeWalk(body, func(node ast.Node) bool {
		if goResilienceGuardNode(node) {
			guarded = true
			return false
		}
		return true
	})
	return guarded
}

func goResilienceGuardNode(node ast.Node) bool {
	switch n := node.(type) {
	case *ast.CallExpr:
		sel, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "SetLimit"
	case *ast.SendStmt:
		return n.Chan != nil
	case *ast.UnaryExpr:
		return n.Op == token.ARROW && n.X != nil
	}
	return false
}

type unlockFetchState struct {
	lockName   string
	unlockLine int
	fetchLine  int
}

type goConcWalkState struct {
	env             astutil.GoInspectEnv
	hasSingleflight bool
}

func (w *goConcWalkState) walkNonBlockingLock(stmts []ast.Stmt, idx int, lockName string, cur []string, loopAcquired *[]string) ([]string, bool) {
	if idx+1 >= len(stmts) {
		return cur, false
	}
	nextIf, ok := stmts[idx+1].(*ast.IfStmt)
	if !ok {
		return cur, false
	}
	condText := protocol.GoNodeText(w.env.Fset, w.env.Src, nextIf.Cond)
	if strings.Contains(condText, "== nil") {
		if astutil.HasDirectBreakStmt(nextIf.Body.List) {
			*loopAcquired = astutil.AppendUniqueStr(*loopAcquired, lockName)
		}
		_, subAcq := w.walk(nextIf.Body.List, append(append([]string(nil), cur...), lockName), nextIf, nil)
		for _, a := range subAcq {
			*loopAcquired = astutil.AppendUniqueStr(*loopAcquired, a)
		}
		return cur, true
	}
	if strings.Contains(condText, "!= nil") && blockAlwaysExits(nextIf.Body) {
		return append(cur, lockName), true
	}
	return cur, false
}

func (w *goConcWalkState) walkLockStmt(stmts []ast.Stmt, idx int, st ast.Stmt, cur []string, stampede **unlockFetchState, loopAcquired *[]string) ([]string, bool) {
	lockName, method, nonBlocking := astutil.GoLockCallEx(w.env.Fset, w.env.Src, st)
	if method == "" {
		return cur, false
	}
	ln := w.env.Fset.Position(st.Pos()).Line
	if method == "Unlock" || method == "RUnlock" {
		*stampede = &unlockFetchState{lockName: lockName, unlockLine: ln}
		return protocol.RemoveStr(cur, lockName), true
	}
	if nonBlocking {
		nextCur, _ := w.walkNonBlockingLock(stmts, idx, lockName, cur, loopAcquired)
		return nextCur, true
	}
	stVal := *stampede
	if !w.hasSingleflight && stVal != nil && stVal.lockName == lockName && stVal.fetchLine > stVal.unlockLine && ln > stVal.fetchLine {
		w.env.Add(protocol.SigNetMissingCircuitOrBackpressure, protocol.DomainNetworkLB, w.env.Sym, stVal.unlockLine, ln, "audit_required", "high",
			fmt.Sprintf("check-unlock-fetch-relock on %s allows concurrent cache stampede during remote/blocking load", lockName),
			"Coalesce misses via singleflight.Group.Do so only one goroutine populates the cache on expiry or miss.")
		stVal.fetchLine = 0
	}
	return append(cur, lockName), true
}

func (w *goConcWalkState) checkHeldLockStmt(stmts []ast.Stmt, idx int, st, prevStmt ast.Stmt, cur []string, stampede *unlockFetchState) {
	ln := w.env.Fset.Position(st.Pos()).Line
	if len(cur) == 0 {
		if stampede != nil && stampede.unlockLine > 0 && hasGoBlockingCall(st, w.env.Imports, false) {
			stampede.fetchLine = ln
		}
		return
	}
	if hasGoBlockingCall(st, w.env.Imports, astutil.OnlyFlockLocks(cur)) {
		w.env.Add(protocol.SigConcIOUnderLock, protocol.DomainConcurrency, w.env.Sym, ln, ln, "block", "high",
			fmt.Sprintf("blocking I/O executed while holding lock %s", cur[len(cur)-1]),
			"Copy needed state under lock, unlock before I/O, and re-acquire only to commit results.")
		prev := prevStmt
		if idx > 0 {
			prev = stmts[idx-1]
		}
		if prev != nil && astutil.DirectSleepAfterMutexLock(prev, st, w.env.Imports) {
			w.env.Mark("go-sync-mutex-sleep", nil)
		}
		return
	}
	if heavyDesc := findGoHeavyWorkUnderLock(st, w.env.Imports); heavyDesc != "" {
		lockName := cur[len(cur)-1]
		col := w.env.Fset.Position(st.Pos()).Column
		w.env.Add(protocol.SigConcIOUnderLock, protocol.DomainConcurrency, w.env.Sym, ln, ln, "audit_required", "high",
			fmt.Sprintf("heavy non-critical-section %s executed while holding lock %s", heavyDesc, lockName),
			"Snapshot minimal state under lock, release the lock, and perform serialization/sorting/hashing outside the critical section.")
		w.env.Mark("go-heavy-work-under-lock", func(sig *protocol.HighLevelSignal) {
			sig.GoHeavyWork = &protocol.GoHeavyWorkDeclaration{
				HeavyWorkAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				HeldLockName:    lockName, HeavyWorkKind: heavyDesc, HeavyWorkDesc: heavyDesc,
			}
		})
	}
}

func mergeUniqueStrings(dst, items []string) []string {
	for _, a := range items {
		dst = astutil.AppendUniqueStr(dst, a)
	}
	return dst
}

func (w *goConcWalkState) walkIfStmt(stmts []ast.Stmt, idx int, b *ast.IfStmt, cur []string, loopAcquired *[]string) ([]string, bool) {
	if idx > 0 {
		if _, prevMeth, prevNB := astutil.GoLockCallEx(w.env.Fset, w.env.Src, stmts[idx-1]); prevNB &&
			(prevMeth == "Lock" || prevMeth == "RLock") && strings.Contains(protocol.GoNodeText(w.env.Fset, w.env.Src, b.Cond), "== nil") {
			return cur, true
		}
	}
	thenAfter, subAcq := w.walk(b.Body.List, cur, b, nil)
	*loopAcquired = mergeUniqueStrings(*loopAcquired, subAcq)
	if b.Else == nil {
		return cur, false
	}
	if eb, ok := b.Else.(*ast.BlockStmt); ok {
		elseAfter, elseAcq := w.walk(eb.List, cur, b, nil)
		*loopAcquired = mergeUniqueStrings(*loopAcquired, elseAcq)
		if len(thenAfter) < len(cur) && len(elseAfter) < len(cur) {
			return astutil.IntersectLockSlice(thenAfter, elseAfter), false
		}
	} else if ei, ok := b.Else.(*ast.IfStmt); ok {
		_, eiAcq := w.walk([]ast.Stmt{ei}, cur, b, nil)
		*loopAcquired = mergeUniqueStrings(*loopAcquired, eiAcq)
	}
	return cur, false
}

func (w *goConcWalkState) walkLoopBodyLocks(body *ast.BlockStmt, cur []string, st ast.Stmt) []string {
	if body == nil {
		return cur
	}
	_, postLoop := w.walk(body.List, cur, st, nil)
	return mergeUniqueStrings(cur, postLoop)
}

func (w *goConcWalkState) walkClauseList(list []ast.Stmt, cur []string, st ast.Stmt) {
	for _, cc := range list {
		if clause, ok := cc.(*ast.CaseClause); ok {
			_, _ = w.walk(clause.Body, cur, st, nil)
		} else if comm, ok := cc.(*ast.CommClause); ok {
			_, _ = w.walk(comm.Body, cur, st, nil)
		}
	}
}

func (w *goConcWalkState) walkLoopOrSelect(st ast.Stmt, cur []string) []string {
	switch b := st.(type) {
	case *ast.ForStmt:
		return w.walkLoopBodyLocks(b.Body, cur, st)
	case *ast.RangeStmt:
		return w.walkLoopBodyLocks(b.Body, cur, st)
	case *ast.SwitchStmt:
		if b.Body != nil {
			w.walkClauseList(b.Body.List, cur, st)
		}
	case *ast.SelectStmt:
		if b.Body != nil {
			w.walkClauseList(b.Body.List, cur, st)
		}
	}
	return cur
}

func (w *goConcWalkState) walk(stmts []ast.Stmt, held []string, prevStmt ast.Stmt, stampede *unlockFetchState) ([]string, []string) {
	cur := append([]string(nil), held...)
	var loopAcquired []string
	for i, st := range stmts {
		if nextCur, walked := w.walkLockStmt(stmts, i, st, cur, &stampede, &loopAcquired); walked {
			cur, prevStmt = nextCur, st
			continue
		}
		w.checkHeldLockStmt(stmts, i, st, prevStmt, cur, stampede)
		switch b := st.(type) {
		case *ast.BlockStmt:
			nextCur, subAcq := w.walk(b.List, cur, st, nil)
			cur = nextCur
			for _, a := range subAcq {
				loopAcquired = astutil.AppendUniqueStr(loopAcquired, a)
			}
		case *ast.IfStmt:
			nextCur, skipPrev := w.walkIfStmt(stmts, i, b, cur, &loopAcquired)
			cur = nextCur
			if skipPrev {
				prevStmt = st
				continue
			}
		default:
			cur = w.walkLoopOrSelect(st, cur)
		}
		prevStmt = st
	}
	return cur, loopAcquired
}

func emitLoopSpawnSignals(env astutil.GoInspectEnv, loopKind string, loopPos token.Pos, body *ast.BlockStmt) {
	if protocol.GoLoopHasGuard(env.Fset, env.Src, body) {
		return
	}
	lpLine, lpCol := env.Fset.Position(loopPos).Line, env.Fset.Position(loopPos).Column
	msg := "goroutine spawned directly inside loop without bounded worker pool or semaphore"
	act := "Submit via errgroup.Go with SetLimit(N), or use a bounded worker pool to prevent goroutine/memory exhaustion."
	fanoutMsg := "goroutine fan-out is admitted directly from a loop without a bounded worker or semaphore"
	if loopKind == "range" {
		msg = "goroutine spawned per element inside range loop without concurrency bound"
		act = "Submit via errgroup.Go with SetLimit(N), or use a bounded worker pool to cap concurrent fan-out."
		fanoutMsg = "goroutine fan-out is admitted directly from a range loop without a concurrency bound"
	}
	for _, gs := range protocol.GoDirectLoopSpawns(body) {
		if arch.AdvancedGoSpawnBound(env.Fn, gs, env.Imports) {
			continue
		}
		ln, col := env.Fset.Position(gs.Pos()).Line, env.Fset.Position(gs.Pos()).Column
		mkDecl := func(sig *protocol.HighLevelSignal) {
			sig.GoLoopSpawn = &protocol.GoLoopSpawnDeclaration{
				LoopKind: loopKind, LoopAnchor: archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
				GoroutineSpawnAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
			}
		}
		env.Add(protocol.SigConcUnboundedQueueOrTasks, protocol.DomainConcurrency, env.Sym, ln, ln, "audit_required", "high", msg, act)
		env.Mark(protocol.GoDirectLoopSpawnCapability, mkDecl)
		env.Add(protocol.SigConcUnboundedQueueOrTasks, protocol.DomainConcurrency, env.Sym, ln, ln, "audit_required", "high",
			fanoutMsg, "Use a bounded worker pool, errgroup.Go with SetLimit, or an explicit semaphore admission path.")
		env.Mark("go-task-fanout", mkDecl)
	}
}

func inspectBackgroundGoroutine(env astutil.GoInspectEnv, gs *ast.GoStmt) {
	literal, _ := ast.Unparen(gs.Call.Fun).(*ast.FuncLit)
	if literal == nil {
		return
	}
	goLine, goCol := env.Fset.Position(gs.Pos()).Line, env.Fset.Position(gs.Pos()).Column
	ast.Inspect(literal.Body, func(inner ast.Node) bool {
		if _, nested := inner.(*ast.FuncLit); nested {
			return false
		}
		if background, ok := inner.(*ast.ForStmt); ok && background.Cond == nil && !astutil.GoLoopHasStop(background) {
			ln, col := env.Fset.Position(background.Pos()).Line, env.Fset.Position(background.Pos()).Column
			env.Add(protocol.SigConcTaskLeakOrNoCancel, protocol.DomainConcurrency, env.Sym, ln, ln, "audit_required", "high",
				"background goroutine runs an infinite loop without a cancellation exit",
				"Select on ctx.Done() or an explicit stop channel and exit on shutdown.")
			env.Mark("go-background-loop-no-cancel", func(sig *protocol.HighLevelSignal) {
				sig.GoTaskLifecycle = &protocol.GoTaskLifecycleDeclaration{
					GoroutineAnchor:    archfacts.Anchor{File: sig.File, Line: goLine, Column: goCol},
					InfiniteLoopAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				}
			})
		}
		return true
	})
}

func InspectGoConcurrencySignals(env astutil.GoInspectEnv, lockBearingTypes map[string]bool) {
	InspectGoMutexAndLifecycleSignals(env, lockBearingTypes)
	bodyTxt := protocol.GoNodeText(env.Fset, env.Src, env.Fn.Body)
	w := &goConcWalkState{
		env:             env,
		hasSingleflight: strings.Contains(bodyTxt, "singleflight") || strings.Contains(bodyTxt, ".Do("),
	}
	_, _ = w.walk(env.Fn.Body.List, nil, nil, nil)

	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		switch loop := n.(type) {
		case *ast.ForStmt:
			emitLoopSpawnSignals(env, "for", loop.Pos(), loop.Body)
		case *ast.RangeStmt:
			emitLoopSpawnSignals(env, "range", loop.Pos(), loop.Body)
		case *ast.GoStmt:
			inspectBackgroundGoroutine(env, loop)
		}
		return true
	})
}

package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

var goDownstreamHTTPMethods = map[string]map[string]bool{
	"net/http": {"Get": true, "Post": true, "Head": true, "PostForm": true},
}

var goContextAcceptingPkgMethods = map[string]map[string]bool{
	"net/http": {"NewRequestWithContext": true},
	"os/exec":  {"CommandContext": true},
}

func isDownstreamClientRecvName(recvLow, name string) bool {
	isClient := strings.Contains(recvLow, "httpclient") || strings.Contains(recvLow, "rpcclient") ||
		strings.Contains(recvLow, "grpcclient") || strings.Contains(recvLow, "downstream") ||
		strings.Contains(recvLow, "upstream")
	if !isClient {
		return false
	}
	switch name {
	case "Get", "Post", "Put", "Delete", "Call", "Send", "Do":
		return true
	}
	return false
}

func isGoDownstreamHTTPRPCSelector(sel *ast.SelectorExpr, imports map[string]string) bool {
	name := sel.Sel.Name
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Obj == nil {
		if goDownstreamHTTPMethods[imports[id.Name]][name] {
			return true
		}
	}
	if name == "Do" || name == "Invoke" || name == "NewStream" {
		return true
	}
	return isDownstreamClientRecvName(strings.ToLower(goExprIdent(sel.X)), name)
}

func isGoTypedDownstreamHTTPRPCSelector(sel *ast.SelectorExpr, imports map[string]string) bool {
	if sel == nil {
		return false
	}
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		return goDownstreamHTTPMethods[imports[id.Name]][sel.Sel.Name]
	}
	return false
}

func isGoContextAcceptingIOCall(sel *ast.SelectorExpr, imports map[string]string) bool {
	name := sel.Sel.Name
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		if goContextAcceptingPkgMethods[imports[id.Name]][name] {
			return true
		}
	}
	switch name {
	case "NewRequestWithContext", "QueryContext", "QueryRowContext", "ExecContext", "PingContext", "DialContext", "Invoke":
		return true
	}
	return false
}

func isGoDetachedBlankContext(expr ast.Expr, imports map[string]string) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && (id.Name == "context" || imports[id.Name] == "context")
}

func goLoopScopeWalk(body *ast.BlockStmt, visit func(ast.Node) bool) {
	if body == nil {
		return
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || node == body {
			return true
		}
		switch node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
			return false
		}
		return visit(node)
	})
}

func goDirectLoopSpawns(body *ast.BlockStmt) []*ast.GoStmt {
	var spawns []*ast.GoStmt
	goLoopScopeWalk(body, func(node ast.Node) bool {
		if stmt, ok := node.(*ast.GoStmt); ok {
			spawns = append(spawns, stmt)
		}
		return true
	})
	return spawns
}

func goLoopHasGuard(_ *token.FileSet, _ string, body *ast.BlockStmt) bool {
	guarded := false
	goLoopScopeWalk(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if selector, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok && selector.Sel.Name == "SetLimit" {
				guarded = true
				return false
			}
		case *ast.SendStmt:
			if n.Chan != nil {
				guarded = true
				return false
			}
		case *ast.ChanType:
			if element, ok := ast.Unparen(n.Value).(*ast.StructType); ok && element.Fields != nil && len(element.Fields.List) == 0 {
				guarded = true
				return false
			}
		}
		return true
	})
	return guarded
}

func goLoopHasResilienceGuard(body *ast.BlockStmt) bool {
	guarded := false
	goLoopScopeWalk(body, func(node ast.Node) bool {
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
	goLoopScopeWalk(body, func(node ast.Node) bool {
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
	env             goInspectEnv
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
	condText := goNodeText(w.env.fset, w.env.src, nextIf.Cond)
	if strings.Contains(condText, "== nil") {
		if hasDirectBreakStmt(nextIf.Body.List) {
			*loopAcquired = appendUniqueStr(*loopAcquired, lockName)
		}
		_, subAcq := w.walk(nextIf.Body.List, append(append([]string(nil), cur...), lockName), nextIf, nil)
		for _, a := range subAcq {
			*loopAcquired = appendUniqueStr(*loopAcquired, a)
		}
		return cur, true
	}
	if strings.Contains(condText, "!= nil") && blockAlwaysExits(nextIf.Body) {
		return append(cur, lockName), true
	}
	return cur, false
}

func (w *goConcWalkState) walkLockStmt(stmts []ast.Stmt, idx int, st ast.Stmt, cur []string, stampede **unlockFetchState, loopAcquired *[]string) ([]string, bool) {
	lockName, method, nonBlocking := goLockCallEx(w.env.fset, w.env.src, st)
	if method == "" {
		return cur, false
	}
	ln := w.env.fset.Position(st.Pos()).Line
	if method == "Unlock" || method == "RUnlock" {
		*stampede = &unlockFetchState{lockName: lockName, unlockLine: ln}
		return removeStr(cur, lockName), true
	}
	if nonBlocking {
		nextCur, _ := w.walkNonBlockingLock(stmts, idx, lockName, cur, loopAcquired)
		return nextCur, true
	}
	stVal := *stampede
	if !w.hasSingleflight && stVal != nil && stVal.lockName == lockName && stVal.fetchLine > stVal.unlockLine && ln > stVal.fetchLine {
		w.env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, w.env.sym, stVal.unlockLine, ln, "audit_required", "high",
			fmt.Sprintf("check-unlock-fetch-relock on %s allows concurrent cache stampede during remote/blocking load", lockName),
			"Coalesce misses via singleflight.Group.Do so only one goroutine populates the cache on expiry or miss.")
		stVal.fetchLine = 0
	}
	return append(cur, lockName), true
}

func (w *goConcWalkState) checkHeldLockStmt(stmts []ast.Stmt, idx int, st, prevStmt ast.Stmt, cur []string, stampede *unlockFetchState) {
	ln := w.env.fset.Position(st.Pos()).Line
	if len(cur) == 0 {
		if stampede != nil && stampede.unlockLine > 0 && hasGoBlockingCall(st, w.env.imports, false) {
			stampede.fetchLine = ln
		}
		return
	}
	if hasGoBlockingCall(st, w.env.imports, onlyFlockLocks(cur)) {
		w.env.add(SigConcIOUnderLock, DomainConcurrency, w.env.sym, ln, ln, "block", "high",
			fmt.Sprintf("blocking I/O executed while holding lock %s", cur[len(cur)-1]),
			"Copy needed state under lock, unlock before I/O, and re-acquire only to commit results.")
		prev := prevStmt
		if idx > 0 {
			prev = stmts[idx-1]
		}
		if prev != nil && directSleepAfterMutexLock(prev, st, w.env.imports) {
			w.env.mark("go-sync-mutex-sleep", nil)
		}
		return
	}
	if heavyDesc := findGoHeavyWorkUnderLock(st, w.env.imports); heavyDesc != "" {
		lockName := cur[len(cur)-1]
		col := w.env.fset.Position(st.Pos()).Column
		w.env.add(SigConcIOUnderLock, DomainConcurrency, w.env.sym, ln, ln, "audit_required", "high",
			fmt.Sprintf("heavy non-critical-section %s executed while holding lock %s", heavyDesc, lockName),
			"Snapshot minimal state under lock, release the lock, and perform serialization/sorting/hashing outside the critical section.")
		w.env.mark("go-heavy-work-under-lock", func(sig *HighLevelSignal) {
			sig.GoHeavyWork = &GoHeavyWorkDeclaration{
				HeavyWorkAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				HeldLockName:    lockName, HeavyWorkKind: heavyDesc, HeavyWorkDesc: heavyDesc,
			}
		})
	}
}

func mergeUniqueStrings(dst, items []string) []string {
	for _, a := range items {
		dst = appendUniqueStr(dst, a)
	}
	return dst
}

func (w *goConcWalkState) walkIfStmt(stmts []ast.Stmt, idx int, b *ast.IfStmt, cur []string, loopAcquired *[]string) ([]string, bool) {
	if idx > 0 {
		if _, prevMeth, prevNB := goLockCallEx(w.env.fset, w.env.src, stmts[idx-1]); prevNB &&
			(prevMeth == "Lock" || prevMeth == "RLock") && strings.Contains(goNodeText(w.env.fset, w.env.src, b.Cond), "== nil") {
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
			return intersectLockSlice(thenAfter, elseAfter), false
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
				loopAcquired = appendUniqueStr(loopAcquired, a)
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

func emitLoopSpawnSignals(env goInspectEnv, loopKind string, loopPos token.Pos, body *ast.BlockStmt) {
	if goLoopHasGuard(env.fset, env.src, body) {
		return
	}
	lpLine, lpCol := env.fset.Position(loopPos).Line, env.fset.Position(loopPos).Column
	msg := "goroutine spawned directly inside loop without bounded worker pool or semaphore"
	act := "Submit via errgroup.Go with SetLimit(N), or use a bounded worker pool to prevent goroutine/memory exhaustion."
	fanoutMsg := "goroutine fan-out is admitted directly from a loop without a bounded worker or semaphore"
	if loopKind == "range" {
		msg = "goroutine spawned per element inside range loop without concurrency bound"
		act = "Submit via errgroup.Go with SetLimit(N), or use a bounded worker pool to cap concurrent fan-out."
		fanoutMsg = "goroutine fan-out is admitted directly from a range loop without a concurrency bound"
	}
	for _, gs := range goDirectLoopSpawns(body) {
		if advancedGoSpawnBound(env.fn, gs, env.imports) {
			continue
		}
		ln, col := env.fset.Position(gs.Pos()).Line, env.fset.Position(gs.Pos()).Column
		mkDecl := func(sig *HighLevelSignal) {
			sig.GoLoopSpawn = &GoLoopSpawnDeclaration{
				LoopKind: loopKind, LoopAnchor: archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
				GoroutineSpawnAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
			}
		}
		env.add(SigConcUnboundedQueueOrTasks, DomainConcurrency, env.sym, ln, ln, "audit_required", "high", msg, act)
		env.mark(GoDirectLoopSpawnCapability, mkDecl)
		env.add(SigConcUnboundedQueueOrTasks, DomainConcurrency, env.sym, ln, ln, "audit_required", "high",
			fanoutMsg, "Use a bounded worker pool, errgroup.Go with SetLimit, or an explicit semaphore admission path.")
		env.mark("go-task-fanout", mkDecl)
	}
}

func inspectBackgroundGoroutine(env goInspectEnv, gs *ast.GoStmt) {
	literal, _ := ast.Unparen(gs.Call.Fun).(*ast.FuncLit)
	if literal == nil {
		return
	}
	goLine, goCol := env.fset.Position(gs.Pos()).Line, env.fset.Position(gs.Pos()).Column
	ast.Inspect(literal.Body, func(inner ast.Node) bool {
		if _, nested := inner.(*ast.FuncLit); nested {
			return false
		}
		if background, ok := inner.(*ast.ForStmt); ok && background.Cond == nil && !goLoopHasStop(background) {
			ln, col := env.fset.Position(background.Pos()).Line, env.fset.Position(background.Pos()).Column
			env.add(SigConcTaskLeakOrNoCancel, DomainConcurrency, env.sym, ln, ln, "audit_required", "high",
				"background goroutine runs an infinite loop without a cancellation exit",
				"Select on ctx.Done() or an explicit stop channel and exit on shutdown.")
			env.mark("go-background-loop-no-cancel", func(sig *HighLevelSignal) {
				sig.GoTaskLifecycle = &GoTaskLifecycleDeclaration{
					GoroutineAnchor:    archfacts.Anchor{File: sig.File, Line: goLine, Column: goCol},
					InfiniteLoopAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				}
			})
		}
		return true
	})
}

func inspectGoConcurrencySignals(env goInspectEnv, lockBearingTypes map[string]bool) {
	inspectGoMutexAndLifecycleSignals(env, lockBearingTypes)
	bodyTxt := goNodeText(env.fset, env.src, env.fn.Body)
	w := &goConcWalkState{
		env:             env,
		hasSingleflight: strings.Contains(bodyTxt, "singleflight") || strings.Contains(bodyTxt, ".Do("),
	}
	_, _ = w.walk(env.fn.Body.List, nil, nil, nil)

	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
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

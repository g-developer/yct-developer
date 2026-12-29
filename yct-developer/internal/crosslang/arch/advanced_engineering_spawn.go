package arch

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strconv"
)

func findEnclosingLoopScope(fn *ast.FuncDecl, spawn *ast.GoStmt) (token.Pos, ast.Node) {
	repetition := fn.Body.Pos()
	var repetitionNode ast.Node = fn.Body
	loopSeen := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil || spawn.Pos() < n.Pos() || spawn.End() > n.End() {
			return false
		}
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			if !loopSeen {
				repetition, repetitionNode, loopSeen = n.Pos(), n, true
			}
		}
		return true
	})
	return repetition, repetitionNode
}

func isLoopInvariantRef(ref ast.Expr, repetition token.Pos, repetitionNode ast.Node) bool {
	root := ref
	for {
		sel, ok := root.(*ast.SelectorExpr)
		if !ok {
			break
		}
		root = sel.X
	}
	id, ok := root.(*ast.Ident)
	if !ok || id.Obj == nil || id.Obj.Pos() >= repetition {
		return false
	}
	stable := true
	advancedWalkOwn(repetitionNode, func(n ast.Node) {
		if assign, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range assign.Lhs {
				if advancedSameReference(ref, lhs) {
					stable = false
				}
			}
		}
	})
	return stable
}

func checkChannelSpawnBound(prevStmt ast.Stmt, lit *ast.FuncLit, repetition token.Pos, repetitionNode ast.Node) bool {
	send, ok := prevStmt.(*ast.SendStmt)
	if !ok {
		return false
	}
	channel := ast.Unparen(send.Chan)
	if !isLoopInvariantRef(channel, repetition, repetitionNode) {
		return false
	}
	bounded := false
	for _, inner := range lit.Body.List {
		deferStmt, ok := inner.(*ast.DeferStmt)
		if !ok {
			continue
		}
		release, ok := ast.Unparen(deferStmt.Call.Fun).(*ast.FuncLit)
		if !ok {
			continue
		}
		advancedWalkOwn(release.Body, func(node ast.Node) {
			if recv, ok := node.(*ast.UnaryExpr); ok && recv.Op == token.ARROW && advancedSameReference(channel, recv.X) {
				bounded = true
			}
		})
	}
	return bounded
}

func semReleaseMatches(releaseNode ast.Node, semObj *ast.Object, weightVal string) bool {
	matched := false
	advancedWalkOwn(releaseNode, func(n ast.Node) {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return
		}
		release, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || release.Sel.Name != "Release" {
			return
		}
		id, ok := release.X.(*ast.Ident)
		w, literal := call.Args[0].(*ast.BasicLit)
		if ok && literal && id.Obj == semObj && w.Value == weightVal {
			matched = true
		}
	})
	return matched
}

func parseSemaphoreAcquire(prevStmt ast.Stmt, repetition token.Pos, repetitionNode ast.Node, imports map[string]string) (*ast.Object, string, bool) {
	acquire, ok := advancedSemaphoreAdmission(prevStmt)
	if !ok || len(acquire.Args) != 2 {
		return nil, "", false
	}
	sel, ok := acquire.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	sem, ok := sel.X.(*ast.Ident)
	if !ok || !isLoopInvariantRef(sem, repetition, repetitionNode) || !advancedSemaphoreObject(sem.Obj, imports) {
		return nil, "", false
	}
	weight, ok := acquire.Args[1].(*ast.BasicLit)
	if !ok {
		return nil, "", false
	}
	if n, err := strconv.Atoi(weight.Value); err != nil || n <= 0 {
		return nil, "", false
	}
	return sem.Obj, weight.Value, true
}

func checkSemaphoreSpawnBound(prevStmt ast.Stmt, lit *ast.FuncLit, repetition token.Pos, repetitionNode ast.Node, imports map[string]string) bool {
	semObj, weightVal, ok := parseSemaphoreAcquire(prevStmt, repetition, repetitionNode, imports)
	if !ok {
		return false
	}
	for _, inner := range lit.Body.List {
		deferred, ok := inner.(*ast.DeferStmt)
		if !ok {
			continue
		}
		var releaseNode ast.Node = deferred.Call
		if literal, ok := deferred.Call.Fun.(*ast.FuncLit); ok {
			releaseNode = literal.Body
		}
		if semReleaseMatches(releaseNode, semObj, weightVal) {
			return true
		}
	}
	return false
}

// Admission must dominate this launch and release in its own goroutine.
// A recover, an unrelated SetLimit, or a semaphore identifier is not admission.
func AdvancedGoSpawnBound(fn *ast.FuncDecl, spawn *ast.GoStmt, imports map[string]string) bool {
	lit, ok := ast.Unparen(spawn.Call.Fun).(*ast.FuncLit)
	if !ok {
		return false
	}
	repetition, repetitionNode := findEnclosingLoopScope(fn, spawn)
	bounded := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i, stmt := range block.List {
			if stmt != spawn || i == 0 {
				continue
			}
			prev := block.List[i-1]
			if checkChannelSpawnBound(prev, lit, repetition, repetitionNode) ||
				checkSemaphoreSpawnBound(prev, lit, repetition, repetitionNode, imports) {
				bounded = true
			}
		}
		return true
	})
	return bounded
}

func advancedSameReference(a, b ast.Expr) bool {
	switch x := ast.Unparen(a).(type) {
	case *ast.Ident:
		y, ok := ast.Unparen(b).(*ast.Ident)
		return ok && x.Obj == y.Obj && x.Name == y.Name
	case *ast.SelectorExpr:
		y, ok := ast.Unparen(b).(*ast.SelectorExpr)
		return ok && x.Sel.Name == y.Sel.Name && advancedSameReference(x.X, y.X)
	}
	return false
}

func isSemaphoreFactoryRHS(rhs ast.Expr, imports map[string]string) bool {
	call, ok := rhs.(*ast.CallExpr)
	return ok && advancedImportedCall(call, imports, "golang.org/x/sync/semaphore", "NewWeighted")
}

func isSemaphoreAssignedObj(assign *ast.AssignStmt, obj *ast.Object, imports map[string]string) bool {
	for i, rhs := range assign.Rhs {
		if i < len(assign.Lhs) {
			if id, ok := assign.Lhs[i].(*ast.Ident); ok && id.Obj == obj && isSemaphoreFactoryRHS(rhs, imports) {
				return true
			}
		}
	}
	return false
}

func advancedSemaphoreObject(obj *ast.Object, imports map[string]string) bool {
	if obj == nil {
		return false
	}
	if field, ok := obj.Decl.(*ast.Field); ok {
		typ := field.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		return advancedMatchesRegisteredType(typ, imports, "semaphore")
	}
	if assign, ok := obj.Decl.(*ast.AssignStmt); ok {
		return isSemaphoreAssignedObj(assign, obj, imports)
	}
	if spec, ok := obj.Decl.(*ast.ValueSpec); ok {
		for i, id := range spec.Names {
			if id.Obj == obj && i < len(spec.Values) && isSemaphoreFactoryRHS(spec.Values[i], imports) {
				return true
			}
		}
	}
	return false
}

func isGuardErrCheck(guard *ast.IfStmt, errObj *ast.Object) bool {
	cond, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ {
		return false
	}
	left, lok := cond.X.(*ast.Ident)
	right, rok := cond.Y.(*ast.Ident)
	if !lok || !rok || left.Obj != errObj || right.Name != "nil" {
		return false
	}
	switch last := guard.Body.List[len(guard.Body.List)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return last.Tok == token.CONTINUE && last.Label == nil
	default:
		return false
	}
}

func advancedSemaphoreAdmission(stmt ast.Stmt) (*ast.CallExpr, bool) {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Else != nil || len(guard.Body.List) == 0 {
		return nil, false
	}
	assign, ok := guard.Init.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil, false
	}
	errID, ok := assign.Lhs[0].(*ast.Ident)
	if !ok || !isGuardErrCheck(guard, errID.Obj) {
		return nil, false
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	_, method := advancedSelector(call.Fun)
	return call, method == "Acquire"
}

func advancedGoRecovered(body *ast.BlockStmt) bool {
	for _, stmt := range body.List {
		deferred, ok := stmt.(*ast.DeferStmt)
		if !ok {
			continue
		}
		lit, ok := ast.Unparen(deferred.Call.Fun).(*ast.FuncLit)
		if !ok {
			continue
		}
		found := false
		advancedWalkOwn(lit.Body, func(n ast.Node) {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Name == "recover" && id.Obj == nil {
					found = true
				}
			}
		})
		if found {
			return true
		}
	}
	return false
}

func inspectAdvGoLaunchStmt(fn *ast.FuncDecl, x *ast.GoStmt, loopBody *ast.BlockStmt, hot bool, imports map[string]string, add advancedGoReporter) {
	inLoop := loopBody != nil
	if !hot && !inLoop {
		return
	}
	lit, _ := ast.Unparen(x.Call.Fun).(*ast.FuncLit)
	bound := AdvancedGoSpawnBound(fn, x, imports)
	if lit != nil && !bound {
		if hot && !inLoop {
			add(protocol.SigGoRequestFanout, protocol.DomainConcurrency, x, "Each request/hot-path invocation launches a goroutine without an associated admission/release bound.", "Confirm request arrival limits and use an owned bounded worker or semaphore admission before launch.")
		} else if inLoop && protocol.GoLoopHasGuard(nil, "", loopBody) {
			add(protocol.SigGoRequestFanout, protocol.DomainConcurrency, x, "Loop contains a legacy guard marker, but no associated admission/release bound was recognized for this goroutine launch.", "Verify that admission uses a shared bound before launch and releases it in the goroutine; a loop-local semaphore or unrelated SetLimit does not establish that bound.")
		}
	}
	if lit != nil && !advancedGoRecovered(lit.Body) {
		add(protocol.SigGoSpawnRecovery, protocol.DomainConcurrency, x, "Repeated goroutine launch has no visible deferred recover in that goroutine; caller recovery cannot cover its panic.", "Confirm the panic policy; if isolation is required, recover and report failures inside the launched goroutine. Recovery does not bound concurrency.")
	}
}

func inspectAdvErrgroupCall(fn *ast.FuncDecl, x *ast.CallExpr, inScope bool, imports map[string]string, add advancedGoReporter) {
	if !inScope || !advancedErrgroupGo(x, imports) {
		return
	}
	if !advancedErrgroupLimited(fn, x) {
		add(protocol.SigGoRequestFanout, protocol.DomainConcurrency, x, "Repeated errgroup.Go submission has no visible bounded SetLimit on this group before submission.", "Set a positive limit on the same group before admission, or verify an external bound.")
	}
	for _, arg := range x.Args {
		if lit, ok := arg.(*ast.FuncLit); ok && !advancedGoRecovered(lit.Body) {
			add(protocol.SigGoSpawnRecovery, protocol.DomainConcurrency, x, "Repeated errgroup.Go submission has no visible deferred recover in its goroutine; SetLimit does not establish a panic boundary.", "Confirm the panic policy and recover/report inside the submitted function when isolation is required.")
		}
	}
}

func advancedGoLaunches(fn *ast.FuncDecl, imports map[string]string, hot bool, add advancedGoReporter) {
	var walk func(ast.Node, *ast.BlockStmt)
	walk = func(root ast.Node, loopBody *ast.BlockStmt) {
		inScope := hot || loopBody != nil
		ast.Inspect(root, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if fs, ok := n.(*ast.ForStmt); ok {
				walk(fs.Body, fs.Body)
				return false
			}
			if rs, ok := n.(*ast.RangeStmt); ok {
				walk(rs.Body, rs.Body)
				return false
			}
			if gs, ok := n.(*ast.GoStmt); ok {
				inspectAdvGoLaunchStmt(fn, gs, loopBody, hot, imports, add)
				return false
			}
			if ce, ok := n.(*ast.CallExpr); ok {
				inspectAdvErrgroupCall(fn, ce, inScope, imports, add)
			}
			return true
		})
	}
	walk(fn.Body, nil)
}

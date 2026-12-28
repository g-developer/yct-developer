package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func isTypedDownstreamCallExpr(call *ast.CallExpr, typedReceivers map[*ast.Object]bool) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Do" && sel.Sel.Name != "Invoke" && sel.Sel.Name != "Call") {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && typedReceivers[id.Obj]
}

func markGuardedBreakerOuterCall(outer *ast.CallExpr, typedReceivers map[*ast.Object]bool, guardedCalls map[*ast.CallExpr]bool) {
	sel, ok := ast.Unparen(outer.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Execute" && sel.Sel.Name != "Run" && sel.Sel.Name != "Call") {
		return
	}
	receiver := strings.ToLower(goExprIdent(sel.X))
	if !strings.Contains(receiver, "breaker") && !strings.Contains(receiver, "circuit") && receiver != "cb" {
		return
	}
	ast.Inspect(outer, func(inner ast.Node) bool {
		if call, ok := inner.(*ast.CallExpr); ok && call != outer && isTypedDownstreamCallExpr(call, typedReceivers) {
			guardedCalls[call] = true
		}
		return true
	})
}

func collectBreakerGuardedCalls(body *ast.BlockStmt, typedReceivers map[*ast.Object]bool) map[*ast.CallExpr]bool {
	guardedCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(body, func(node ast.Node) bool {
		if outer, ok := node.(*ast.CallExpr); ok {
			markGuardedBreakerOuterCall(outer, typedReceivers, guardedCalls)
		}
		return true
	})
	return guardedCalls
}

type breakerStateScan struct {
	closed, opened, half bool
	callLine             int
	callName             string
}

func (s *breakerStateScan) observeIdent(name string) {
	low := strings.ToLower(name)
	s.closed = s.closed || strings.Contains(low, "closed")
	s.opened = s.opened || low == "open" || strings.Contains(low, "stateopen") || strings.HasSuffix(low, "breakeropen") || strings.HasSuffix(low, "openstate")
	s.half = s.half || strings.Contains(low, "halfopen") || strings.Contains(low, "half_open")
}

func scanBreakerStateUsage(body *ast.BlockStmt, typedReceivers map[*ast.Object]bool, guardedCalls map[*ast.CallExpr]bool, fset *token.FileSet, src string) breakerStateScan {
	var st breakerStateScan
	ast.Inspect(body, func(node ast.Node) bool {
		if n, ok := node.(*ast.Ident); ok {
			st.observeIdent(n.Name)
		} else if call, ok := node.(*ast.CallExpr); ok && st.callLine == 0 && !guardedCalls[call] && isTypedDownstreamCallExpr(call, typedReceivers) {
			st.callLine = fset.Position(call.Pos()).Line
			st.callName = goNodeText(fset, src, ast.Unparen(call.Fun))
		}
		return true
	})
	return st
}

func inspectGoCircuitBreakerState(env goInspectEnv) {
	if env.fn == nil || env.fn.Body == nil || strings.Contains(strings.ToLower(env.fn.Name.Name), "async") {
		return
	}
	typedReceivers := collectTypedNetReceivers(env.fn)
	guardedCalls := collectBreakerGuardedCalls(env.fn.Body, typedReceivers)
	st := scanBreakerStateUsage(env.fn.Body, typedReceivers, guardedCalls, env.fset, env.src)
	if st.callLine == 0 || (st.closed && st.opened && st.half) {
		return
	}
	env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, env.sym, st.callLine, st.callLine, "audit_required", "high",
		fmt.Sprintf("synchronous downstream call %s lacks complete Closed/Open/Half-Open breaker state evidence", st.callName),
		"Verify a synchronous circuit breaker exposes complete Closed, Open, and Half-Open transitions around the downstream call.")
	env.decorate(func(sig *HighLevelSignal) {
		sig.Capability = "go-downstream-breaker-state"
		sig.GoCircuitBreaker = &GoCircuitBreakerDeclaration{
			CallAnchor: archfacts.Anchor{File: sig.File, Line: st.callLine, Column: 1}, DownstreamCall: st.callName,
			ClosedObserved: st.closed, OpenObserved: st.opened, HalfOpenObserved: st.half, Synchronous: true,
		}
	})
}

var sleepTimeUnits = map[string]bool{
	"Nanosecond": true, "Microsecond": true, "Millisecond": true,
	"Second": true, "Minute": true, "Hour": true,
}

func resolveLockExprMutexType(lockExpr ast.Expr) *ast.SelectorExpr {
	receiver, _ := ast.Unparen(lockExpr).(*ast.Ident)
	if receiver == nil || receiver.Obj == nil {
		return nil
	}
	var typ ast.Expr
	if decl, ok := receiver.Obj.Decl.(*ast.Field); ok {
		typ = decl.Type
	} else if decl, ok := receiver.Obj.Decl.(*ast.ValueSpec); ok {
		typ = decl.Type
	}
	if pointer, ok := typ.(*ast.StarExpr); ok {
		typ = pointer.X
	}
	mutex, _ := typ.(*ast.SelectorExpr)
	return mutex
}

func isTimeSleepUnitCall(sleep *ast.SelectorExpr, sleepCall *ast.CallExpr, imports map[string]string) bool {
	if sleep == nil || len(sleepCall.Args) != 1 || sleep.Sel.Name != "Sleep" || !goImportedSelector(sleep, imports, "time") {
		return false
	}
	unit, _ := ast.Unparen(sleepCall.Args[0]).(*ast.SelectorExpr)
	return unit != nil && goImportedSelector(unit, imports, "time") && sleepTimeUnits[unit.Sel.Name]
}

// directSleepAfterMutexLock recognizes the frozen local blocking case without
// inheriting Stop for unresolved receiver methods in the same signal bucket.
func directSleepAfterMutexLock(previous, current ast.Stmt, imports map[string]string) bool {
	lock, lockCall := goStatementSelector(previous)
	sleep, sleepCall := goStatementSelector(current)
	if lock == nil || len(lockCall.Args) != 0 || !isTimeSleepUnitCall(sleep, sleepCall, imports) {
		return false
	}
	mutex := resolveLockExprMutexType(lock.X)
	if mutex == nil || !goImportedSelector(mutex, imports, "sync") {
		return false
	}
	return (lock.Sel.Name == "Lock" && (mutex.Sel.Name == "Mutex" || mutex.Sel.Name == "RWMutex")) ||
		(lock.Sel.Name == "RLock" && mutex.Sel.Name == "RWMutex")
}

func goImportedSelector(sel *ast.SelectorExpr, imports map[string]string, path string) bool {
	id, _ := ast.Unparen(sel.X).(*ast.Ident)
	return id != nil && id.Obj == nil && imports[id.Name] == path
}

func goStatementSelector(stmt ast.Stmt) (*ast.SelectorExpr, *ast.CallExpr) {
	expr, _ := stmt.(*ast.ExprStmt)
	if expr == nil {
		return nil, nil
	}
	call, _ := ast.Unparen(expr.X).(*ast.CallExpr)
	if call == nil {
		return nil, nil
	}
	sel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return sel, call
}

func intersectLockSlice(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	bSet := make(map[string]bool, len(b))
	for _, x := range b {
		bSet[x] = true
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		if bSet[x] {
			out = append(out, x)
		}
	}
	return out
}

func hasDirectBreakStmt(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		if br, ok := st.(*ast.BranchStmt); ok && br.Tok == token.BREAK && br.Label == nil {
			return true
		}
	}
	return false
}

func appendUniqueStr(dst []string, v string) []string {
	for _, item := range dst {
		if item == v {
			return dst
		}
	}
	return append(dst, v)
}

func onlyFlockLocks(held []string) bool {
	if len(held) == 0 {
		return false
	}
	for _, name := range held {
		if !strings.HasPrefix(name, "flock:") {
			return false
		}
	}
	return true
}

func goLockCall(fset *token.FileSet, src string, stmt ast.Stmt) (string, string) {
	lockName, method, _ := goLockCallEx(fset, src, stmt)
	return lockName, method
}

var goFlockPackages = map[string]bool{"syscall": true, "unix": true}

func extractStmtLockCall(stmt ast.Stmt) (*ast.SelectorExpr, *ast.CallExpr) {
	sel, call := goStatementSelector(stmt)
	if call != nil {
		return sel, call
	}
	if as, ok := stmt.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
		if c, okC := ast.Unparen(as.Rhs[0]).(*ast.CallExpr); okC {
			s, _ := ast.Unparen(c.Fun).(*ast.SelectorExpr)
			return s, c
		}
	}
	return nil, nil
}

func goLockCallEx(fset *token.FileSet, src string, stmt ast.Stmt) (string, string, bool) {
	sel, call := extractStmtLockCall(stmt)
	if call == nil || sel == nil {
		return "", "", false
	}
	if len(call.Args) == 0 {
		return zeroArgLockMethod(fset, src, sel)
	}
	if sel.Sel.Name == "Flock" && len(call.Args) == 2 && goFlockPackages[goExprIdent(sel.X)] {
		return goFlockCallEx(fset, src, call)
	}
	return "", "", false
}

func zeroArgLockMethod(fset *token.FileSet, src string, sel *ast.SelectorExpr) (string, string, bool) {
	switch sel.Sel.Name {
	case "Lock", "Unlock", "RLock", "RUnlock":
		return goNodeText(fset, src, ast.Unparen(sel.X)), sel.Sel.Name, false
	case "TryLock":
		return goNodeText(fset, src, ast.Unparen(sel.X)), "Lock", true
	case "TryRLock":
		return goNodeText(fset, src, ast.Unparen(sel.X)), "RLock", true
	}
	return "", "", false
}

func goFlockCallEx(fset *token.FileSet, src string, call *ast.CallExpr) (string, string, bool) {
	fd := goNodeText(fset, src, call.Args[0])
	mode := goNodeText(fset, src, call.Args[1])
	if strings.Contains(mode, "LOCK_UN") {
		return "flock:" + fd, "Unlock", false
	}
	if strings.Contains(mode, "LOCK_EX") || strings.Contains(mode, "LOCK_SH") {
		return "flock:" + fd, "Lock", strings.Contains(mode, "LOCK_NB")
	}
	return "", "", false
}

func recordBoundedReaderAssignments(body *ast.BlockStmt, imports map[string]string) map[*ast.Object]bool {
	bindings := make(map[*ast.Object]bool)
	ast.Inspect(body, func(node ast.Node) bool {
		if stmt, ok := node.(*ast.AssignStmt); ok {
			for i, lhs := range stmt.Lhs {
				if i < len(stmt.Rhs) {
					if name, ok := ast.Unparen(lhs).(*ast.Ident); ok && name.Obj != nil {
						bindings[name.Obj] = goExprIsBoundedReader(stmt.Rhs[i], imports)
					}
				}
			}
		} else if stmt, ok := node.(*ast.ValueSpec); ok {
			for i, name := range stmt.Names {
				if i < len(stmt.Values) && name != nil && name.Obj != nil {
					bindings[name.Obj] = goExprIsBoundedReader(stmt.Values[i], imports)
				}
			}
		}
		return true
	})
	return bindings
}

func goReadAllHasBoundedReader(call *ast.CallExpr, imports map[string]string, body *ast.BlockStmt) bool {
	if call == nil || len(call.Args) != 1 {
		return false
	}
	if goExprIsBoundedReader(call.Args[0], imports) {
		return true
	}
	id, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	if !ok || id.Obj == nil || body == nil {
		return false
	}
	return recordBoundedReaderAssignments(body, imports)[id.Obj]
}

// goExprIsBoundedReader inspects only the expression passed to ReadAll. A
// LimitReader elsewhere in the function cannot suppress an actual unbounded
// read, while aliases such as `import i "io"` remain supported through imports.
func goExprIsBoundedReader(expr ast.Expr, imports map[string]string) bool {
	reader, _ := ast.Unparen(expr).(*ast.CallExpr)
	if reader == nil {
		return false
	}
	sel, _ := ast.Unparen(reader.Fun).(*ast.SelectorExpr)
	if sel == nil {
		return false
	}
	if sel.Sel.Name == "LimitReader" {
		return goImportedSelector(sel, imports, "io")
	}
	if sel.Sel.Name == "MaxBytesReader" {
		return goImportedSelector(sel, imports, "net/http")
	}
	return false
}

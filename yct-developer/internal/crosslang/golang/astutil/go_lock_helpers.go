package astutil

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// IntersectLockSlice returns items present in both a and b.
func IntersectLockSlice(a, b []string) []string {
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

// HasDirectBreakStmt reports whether stmts contains an unlabeled break statement.
func HasDirectBreakStmt(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		if br, ok := st.(*ast.BranchStmt); ok && br.Tok == token.BREAK && br.Label == nil {
			return true
		}
	}
	return false
}

// AppendUniqueStr appends v to dst if not already present.
func AppendUniqueStr(dst []string, v string) []string {
	for _, item := range dst {
		if item == v {
			return dst
		}
	}
	return append(dst, v)
}

// OnlyFlockLocks reports whether every lock name in held is an flock: lock.
func OnlyFlockLocks(held []string) bool {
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

// GoLockCall extracts (lockName, method) for a lock/unlock call statement.
func GoLockCall(fset *token.FileSet, src string, stmt ast.Stmt) (string, string) {
	lockName, method, _ := GoLockCallEx(fset, src, stmt)
	return lockName, method
}

var goFlockPackages = map[string]bool{"syscall": true, "unix": true}

func extractStmtLockCall(stmt ast.Stmt) (*ast.SelectorExpr, *ast.CallExpr) {
	sel, call := GoStatementSelector(stmt)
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

// GoLockCallEx extracts (lockName, method, isTry) for a lock/unlock/trylock statement.
func GoLockCallEx(fset *token.FileSet, src string, stmt ast.Stmt) (string, string, bool) {
	sel, call := extractStmtLockCall(stmt)
	if call == nil || sel == nil {
		return "", "", false
	}
	if len(call.Args) == 0 {
		return zeroArgLockMethod(fset, src, sel)
	}
	if sel.Sel.Name == "Flock" && len(call.Args) == 2 && goFlockPackages[protocol.GoExprIdent(sel.X)] {
		return goFlockCallEx(fset, src, call)
	}
	return "", "", false
}

func zeroArgLockMethod(fset *token.FileSet, src string, sel *ast.SelectorExpr) (string, string, bool) {
	switch sel.Sel.Name {
	case "Lock", "Unlock", "RLock", "RUnlock":
		return protocol.GoNodeText(fset, src, ast.Unparen(sel.X)), sel.Sel.Name, false
	case "TryLock":
		return protocol.GoNodeText(fset, src, ast.Unparen(sel.X)), "Lock", true
	case "TryRLock":
		return protocol.GoNodeText(fset, src, ast.Unparen(sel.X)), "RLock", true
	}
	return "", "", false
}

func goFlockCallEx(fset *token.FileSet, src string, call *ast.CallExpr) (string, string, bool) {
	fd := protocol.GoNodeText(fset, src, call.Args[0])
	mode := protocol.GoNodeText(fset, src, call.Args[1])
	if strings.Contains(mode, "LOCK_UN") {
		return "flock:" + fd, "Unlock", false
	}
	if strings.Contains(mode, "LOCK_EX") || strings.Contains(mode, "LOCK_SH") {
		return "flock:" + fd, "Lock", strings.Contains(mode, "LOCK_NB")
	}
	return "", "", false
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
	if sleep == nil || len(sleepCall.Args) != 1 || sleep.Sel.Name != "Sleep" || !GoImportedSelector(sleep, imports, "time") {
		return false
	}
	unit, _ := ast.Unparen(sleepCall.Args[0]).(*ast.SelectorExpr)
	return unit != nil && GoImportedSelector(unit, imports, "time") && sleepTimeUnits[unit.Sel.Name]
}

// DirectSleepAfterMutexLock recognizes a sync.Mutex/RWMutex lock followed immediately by time.Sleep.
func DirectSleepAfterMutexLock(previous, current ast.Stmt, imports map[string]string) bool {
	lock, lockCall := GoStatementSelector(previous)
	sleep, sleepCall := GoStatementSelector(current)
	if lock == nil || len(lockCall.Args) != 0 || !isTimeSleepUnitCall(sleep, sleepCall, imports) {
		return false
	}
	mutex := resolveLockExprMutexType(lock.X)
	if mutex == nil || !GoImportedSelector(mutex, imports, "sync") {
		return false
	}
	return (lock.Sel.Name == "Lock" && (mutex.Sel.Name == "Mutex" || mutex.Sel.Name == "RWMutex")) ||
		(lock.Sel.Name == "RLock" && mutex.Sel.Name == "RWMutex")
}

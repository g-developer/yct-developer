package astutil

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
)

// GoHTTPResponseFact tracks an HTTP response variable's body, close, and drain lines.
type GoHTTPResponseFact struct {
	Obj       *ast.Object
	Response  ast.Node
	BodyLine  int
	CloseLine int
	DrainLine int
	Bounded   bool
}

// GoFileAddFn appends a HighLevelSignal from a Go detector.
type GoFileAddFn func(sigID string, dom protocol.Domain, sym string, lStart, lEnd int, sev, conf, detail, action string)

// GoInspectEnv carries per-function inspection context for Go detectors.
type GoInspectEnv struct {
	RelPath     string
	Fset        *token.FileSet
	Pf          *ast.File
	Src         string
	Fn          *ast.FuncDecl
	Sym         string
	BodyText    string
	BodyLow     string
	Imports     map[string]string
	TypesInfo   *types.Info
	PkgSQL      sql.FileSQLBindings
	HTTPHelpers any
	Add         func(string, protocol.Domain, string, int, int, string, string, string, string)
	Mark        func(string, func(*protocol.HighLevelSignal))
}

// Decorate invokes Mark with an empty capability key to attach typed evidence to the last signal.
func (e GoInspectEnv) Decorate(apply func(*protocol.HighLevelSignal)) {
	if e.Mark != nil {
		e.Mark("", apply)
	}
}

var goDurationUnitMap = map[string]time.Duration{
	"Nanosecond":  time.Nanosecond,
	"Microsecond": time.Microsecond,
	"Millisecond": time.Millisecond,
	"Second":      time.Second,
	"Minute":      time.Minute,
	"Hour":        time.Hour,
}

// ParseGoDurationExpr evaluates simple positive Go time.Duration constant expressions.
func ParseGoDurationExpr(expr ast.Expr) (time.Duration, bool) {
	return ParseGoDurationWithPackage(expr, func(id *ast.Ident) bool { return id.Name == "time" })
}

func parseGoDurationBinary(e *ast.BinaryExpr, isTimePackage func(*ast.Ident) bool) (time.Duration, bool) {
	if e.Op == token.MUL {
		if n, ok := ParseGoIntLit(e.X); ok {
			if d, ok := ParseGoDurationWithPackage(e.Y, isTimePackage); ok {
				return time.Duration(n) * d, true
			}
		}
		if n, ok := ParseGoIntLit(e.Y); ok {
			if d, ok := ParseGoDurationWithPackage(e.X, isTimePackage); ok {
				return time.Duration(n) * d, true
			}
		}
	}
	if e.Op == token.ADD {
		if d1, ok1 := ParseGoDurationWithPackage(e.X, isTimePackage); ok1 {
			if d2, ok2 := ParseGoDurationWithPackage(e.Y, isTimePackage); ok2 {
				return d1 + d2, true
			}
		}
	}
	return 0, false
}

// ParseGoDurationWithPackage evaluates simple duration expressions using isTimePackage to identify the time import.
func ParseGoDurationWithPackage(expr ast.Expr, isTimePackage func(*ast.Ident) bool) (time.Duration, bool) {
	if expr == nil {
		return 0, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		id, ok := ast.Unparen(e.X).(*ast.Ident)
		if !ok || !isTimePackage(id) {
			return 0, false
		}
		d, ok := goDurationUnitMap[e.Sel.Name]
		return d, ok
	case *ast.BinaryExpr:
		return parseGoDurationBinary(e, isTimePackage)
	case *ast.BasicLit:
		if e.Kind == token.INT && e.Value == "0" {
			return 0, true
		}
	}
	return 0, false
}

// ParseGoIntLit evaluates simple integer literals and negated integer literals.
func ParseGoIntLit(expr ast.Expr) (int64, bool) {
	if expr == nil {
		return 0, false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v, err := strconv.ParseInt(strings.ReplaceAll(e.Value, "_", ""), 0, 64)
			return v, err == nil
		}
	case *ast.UnaryExpr:
		if e.Op == token.SUB {
			if v, ok := ParseGoIntLit(e.X); ok {
				return -v, true
			}
		}
	}
	return 0, false
}

// CompositeFieldExpr looks up a named field inside a struct CompositeLit.
func CompositeFieldExpr(lit *ast.CompositeLit, field string) (ast.Expr, token.Pos, bool) {
	if lit == nil {
		return nil, token.NoPos, false
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
			return kv.Value, kv.Pos(), true
		}
	}
	return nil, token.NoPos, false
}

// UnwrapCompositeLit unwraps &T{...} or (T{...}) into *ast.CompositeLit.
func UnwrapCompositeLit(expr ast.Expr) *ast.CompositeLit {
	if expr == nil {
		return nil
	}
	e := ast.Unparen(expr)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	lit, _ := e.(*ast.CompositeLit)
	return lit
}

// GoImportedSelector reports whether sel refers to an imported package symbol at path.
func GoImportedSelector(sel *ast.SelectorExpr, imports map[string]string, path string) bool {
	id, _ := ast.Unparen(sel.X).(*ast.Ident)
	return id != nil && id.Obj == nil && imports[id.Name] == path
}

// GoStatementSelector extracts (*ast.SelectorExpr, *ast.CallExpr) from an expression statement.
func GoStatementSelector(stmt ast.Stmt) (*ast.SelectorExpr, *ast.CallExpr) {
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

// GoReadAllHasBoundedReader reports whether an io.ReadAll argument is directly bounded.
func GoReadAllHasBoundedReader(call *ast.CallExpr, imports map[string]string, body *ast.BlockStmt) bool {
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
		return GoImportedSelector(sel, imports, "io")
	}
	if sel.Sel.Name == "MaxBytesReader" {
		return GoImportedSelector(sel, imports, "net/http")
	}
	return false
}

// GoTypeLooksLikeTx reports whether typeName ends in Tx.
func GoTypeLooksLikeTx(typeName string) bool {
	trimmed := strings.TrimSpace(strings.TrimLeft(typeName, "*"))
	if trimmed == "" {
		return false
	}
	if dot := strings.LastIndex(trimmed, "."); dot >= 0 {
		trimmed = trimmed[dot+1:]
	}
	return trimmed == "Tx" || strings.HasSuffix(trimmed, "Tx")
}

// AnchorFor creates an archfacts.Anchor for file and line/column.
func AnchorFor(file string, line, col int) archfacts.Anchor {
	return archfacts.Anchor{File: file, Line: line, Column: col}
}

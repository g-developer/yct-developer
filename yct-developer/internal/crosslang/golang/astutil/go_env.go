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

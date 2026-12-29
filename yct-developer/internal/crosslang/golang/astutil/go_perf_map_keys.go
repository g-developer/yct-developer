package astutil

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"
)

func GoKnownRangeSource(fset *token.FileSet, src string, loop *ast.RangeStmt) string {
	if loop == nil || loop.X == nil {
		return ""
	}
	name := strings.TrimSpace(protocol.GoNodeText(fset, src, loop.X))
	if name == "" {
		return ""
	}
	low := strings.ToLower(name)
	if loop.Value == nil && (strings.HasSuffix(low, "ch") || strings.HasSuffix(low, "chan") || strings.HasSuffix(low, "channel") || strings.Contains(low, "msgs") || strings.Contains(low, "events")) {
		return ""
	}
	if _, isInt := ParseGoIntLit(loop.X); isInt {
		return ""
	}
	return name
}

func extractLenCallArg(fset *token.FileSet, src string, expr ast.Expr) string {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return ""
	}
	fnID, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || fnID.Name != "len" {
		return ""
	}
	return strings.TrimSpace(protocol.GoNodeText(fset, src, call.Args[0]))
}

func isGoLoopBoundOp(op token.Token) bool {
	return op == token.LSS || op == token.LEQ || op == token.GTR || op == token.NEQ
}

func GoKnownForLenSource(fset *token.FileSet, src string, loop *ast.ForStmt) string {
	if loop == nil || loop.Cond == nil {
		return ""
	}
	bin, ok := ast.Unparen(loop.Cond).(*ast.BinaryExpr)
	if !ok || !isGoLoopBoundOp(bin.Op) {
		return ""
	}
	if arg := extractLenCallArg(fset, src, bin.Y); arg != "" {
		return arg
	}
	if bin.Op == token.GTR || bin.Op == token.NEQ {
		if value, known := ParseGoIntLit(bin.Y); known && value == 0 {
			return extractLenCallArg(fset, src, bin.X)
		}
	}
	return ""
}

var reducedStringMethods = map[string]bool{
	"Cut": true, "Split": true, "SplitN": true, "Fields": true, "TrimPrefix": true, "TrimSuffix": true,
}

var reducedTimeMethods = map[string]bool{
	"Year": true, "Month": true, "Weekday": true, "Hour": true, "Truncate": true, "Format": true,
}

func isReducedMapCall(x *ast.CallExpr, imports map[string]string, loop ast.Stmt) bool {
	sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if pkg, ok := ast.Unparen(sel.X).(*ast.Ident); ok && pkg.Obj == nil && imports[pkg.Name] != "" {
		imp := imports[pkg.Name]
		if imp == "strings" {
			return reducedStringMethods[sel.Sel.Name]
		}
		return (imp == "path" || imp == "path/filepath") && sel.Sel.Name == "Dir"
	}
	return reducedTimeMethods[sel.Sel.Name] && isGoTimeMapReceiver(sel.X, imports, loop)
}

func IsReducedMapKey(expr ast.Expr, bindings map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return x.Obj != nil && bindings[x.Obj]
	case *ast.SliceExpr:
		return x.High != nil || IsReducedMapKey(x.X, bindings, imports, loop)
	case *ast.CallExpr:
		return isReducedMapCall(x, imports, loop)
	default:
		return isReducedCompositeKey(x, bindings, imports, loop)
	}
}

func isReducedCompositeKey(expr ast.Expr, bindings map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) bool {
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		return IsReducedMapKey(sel.X, bindings, imports, loop)
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		return IsReducedMapKey(idx.X, bindings, imports, loop)
	}
	return false
}

func goMapKeyDeclaredType(expr ast.Expr) ast.Expr {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil
	}
	switch decl := id.Obj.Decl.(type) {
	case *ast.Field:
		return decl.Type
	case *ast.ValueSpec:
		return decl.Type
	}
	return nil
}

func matchRangeSourceType(source ast.Expr, obj *ast.Object, key, value *ast.Ident) ast.Expr {
	if arr, ok := source.(*ast.ArrayType); ok {
		if value != nil && value.Obj == obj {
			return arr.Elt
		}
		return nil
	}
	if mp, ok := source.(*ast.MapType); ok {
		if key != nil && key.Obj == obj {
			return mp.Key
		}
		if value != nil && value.Obj == obj {
			return mp.Value
		}
	}
	return nil
}

func resolveRangeElemType(expr ast.Expr, loop ast.Stmt) ast.Expr {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	rng, isRange := loop.(*ast.RangeStmt)
	if !ok || id.Obj == nil || !isRange || rng.Tok != token.DEFINE {
		return nil
	}
	key, _ := rng.Key.(*ast.Ident)
	value, _ := rng.Value.(*ast.Ident)
	return matchRangeSourceType(ast.Unparen(goMapKeyDeclaredType(rng.X)), id.Obj, key, value)
}

func isGoTimeMapReceiver(expr ast.Expr, imports map[string]string, loop ast.Stmt) bool {
	typ := goMapKeyDeclaredType(expr)
	if typ == nil {
		typ = resolveRangeElemType(expr, loop)
	}
	if ptr, ok := ast.Unparen(typ).(*ast.StarExpr); ok {
		typ = ptr.X
	}
	sel, ok := ast.Unparen(typ).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Time" {
		return false
	}
	pkg, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && pkg.Obj == nil && imports[pkg.Name] == "time"
}

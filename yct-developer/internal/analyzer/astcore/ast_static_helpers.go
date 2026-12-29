package astcore

import (
	"go/ast"
	"go/token"
	"strings"
)

type staticStringCallHandler func(*ast.CallExpr, map[string]bool, map[string]bool, func(ast.Expr, map[string]bool, map[string]bool) bool) bool

var staticStringCallHandlers = map[string]staticStringCallHandler{
	"strconv.Itoa": func(x *ast.CallExpr, constVars, _ map[string]bool, _ func(ast.Expr, map[string]bool, map[string]bool) bool) bool {
		return len(x.Args) == 1 && constVars[ExprTextApprox(x.Args[0])]
	},
	"fmt.Sprintf": func(x *ast.CallExpr, constVars, staticMaps map[string]bool, checkStatic func(ast.Expr, map[string]bool, map[string]bool) bool) bool {
		if len(x.Args) == 0 {
			return false
		}
		for _, arg := range x.Args {
			if !checkStatic(arg, ConstStrVarsNilSafe(constVars), staticMaps) {
				return false
			}
		}
		return true
	},
	"strings.Join": func(x *ast.CallExpr, constVars, staticMaps map[string]bool, checkStatic func(ast.Expr, map[string]bool, map[string]bool) bool) bool {
		if len(x.Args) != 2 || !checkStatic(x.Args[1], ConstStrVarsNilSafe(constVars), staticMaps) {
			return false
		}
		cl, ok := x.Args[0].(*ast.CompositeLit)
		if !ok {
			return false
		}
		for _, elt := range cl.Elts {
			if !checkStatic(elt, ConstStrVarsNilSafe(constVars), staticMaps) {
				return false
			}
		}
		return true
	},
}

// IsStaticStringExpr reports whether e evaluates deterministically from static literals/constants/maps.
func IsStaticStringExpr(e ast.Expr, constVars, staticMaps map[string]bool) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.Ident:
		return constVars[x.Name]
	case *ast.SelectorExpr:
		return constVars[ExprName(x)]
	case *ast.ParenExpr:
		return IsStaticStringExpr(x.X, constVars, staticMaps)
	}
	return isStaticStringCompoundExpr(e, constVars, staticMaps)
}

func isStaticStringCompoundExpr(e ast.Expr, constVars, staticMaps map[string]bool) bool {
	switch x := e.(type) {
	case *ast.IndexExpr:
		return staticMaps[ExprName(x.X)]
	case *ast.BinaryExpr:
		return x.Op == token.ADD && IsStaticStringExpr(x.X, constVars, staticMaps) && IsStaticStringExpr(x.Y, constVars, staticMaps)
	case *ast.CallExpr:
		callee := ExprName(x.Fun)
		if strings.HasSuffix(callee, ".Sanitize") {
			return true
		}
		if handler, ok := staticStringCallHandlers[callee]; ok {
			return handler(x, constVars, staticMaps, IsStaticStringExpr)
		}
	}
	return false
}

func isStaticStringMapValueExpr(e ast.Expr, consts map[string]bool) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind == token.STRING
	case *ast.Ident:
		if consts != nil && consts[v.Name] {
			return true
		}
		return token.IsExported(v.Name)
	case *ast.SelectorExpr:
		return token.IsExported(v.Sel.Name)
	default:
		return false
	}
}

// IsStaticStringMapExpr reports whether e is a non-empty static map[K]string or []string literal.
func IsStaticStringMapExpr(e ast.Expr) bool {
	return IsStaticStringMapExprWithConsts(e, nil)
}

// IsStaticStringMapExprWithConsts is like IsStaticStringMapExpr using known string constants.
func IsStaticStringMapExprWithConsts(e ast.Expr, consts map[string]bool) bool {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	if mt, ok := cl.Type.(*ast.MapType); ok {
		return isStaticStringMapLit(mt, cl.Elts, consts)
	}
	if at, ok := cl.Type.(*ast.ArrayType); ok {
		return isStaticStringSliceLit(at, cl.Elts, consts)
	}
	return false
}

func isStaticStringMapLit(mt *ast.MapType, elts []ast.Expr, consts map[string]bool) bool {
	valIdent, ok := mt.Value.(*ast.Ident)
	if !ok || valIdent.Name != "string" || len(elts) == 0 {
		return false
	}
	for _, elt := range elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok || !isStaticStringMapValueExpr(kv.Value, consts) {
			return false
		}
	}
	return true
}

func isStaticStringSliceLit(at *ast.ArrayType, elts []ast.Expr, consts map[string]bool) bool {
	elemIdent, ok := at.Elt.(*ast.Ident)
	if !ok || elemIdent.Name != "string" || len(elts) == 0 {
		return false
	}
	for _, elt := range elts {
		if !isStaticStringMapValueExpr(elt, consts) {
			return false
		}
	}
	return true
}

// BodySelectorBaseIdent extracts the root identifier when x selects a .Body field.
func BodySelectorBaseIdent(x *ast.SelectorExpr) string {
	if x.Sel == nil || x.Sel.Name != "Body" {
		return ""
	}
	cur := ast.Unparen(x.X)
	for {
		sel, ok := cur.(*ast.SelectorExpr)
		if !ok {
			break
		}
		cur = ast.Unparen(sel.X)
	}
	if id, ok := cur.(*ast.Ident); ok && id.Name != "" && id.Name != "_" {
		return id.Name
	}
	return ""
}

var wrapperConstructorExactCallees = map[string]bool{
	"io.NopCloser": true, "io.LimitReader": true, "io.TeeReader": true, "io.MultiReader": true,
	"bufio.NewReader": true, "bufio.NewReaderSize": true, "bufio.NewScanner": true,
	"gzip.NewReader": true, "zlib.NewReader": true, "json.NewDecoder": true, "csv.NewReader": true,
}

// IsWrapperConstructorCallee reports whether callee constructs a resource-wrapping object.
func IsWrapperConstructorCallee(callee string) bool {
	if callee == "" {
		return false
	}
	if wrapperConstructorExactCallees[callee] {
		return true
	}
	base := callee
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		base = callee[dot+1:]
	}
	return strings.HasPrefix(base, "New") || strings.HasPrefix(base, "Wrap") || strings.HasPrefix(base, "wrap")
}

// SetHelperParamFlag marks (key, idx) in m, initializing inner maps as needed.
func SetHelperParamFlag(m map[string]map[int]bool, key string, idx int) {
	if m[key] == nil {
		m[key] = make(map[int]bool)
	}
	m[key][idx] = true
}

// CalleeMatchesHelperParam reports whether callee (or its unqualified method name) matches argIdx in m.
func CalleeMatchesHelperParam(callee string, argIdx int, m map[string]map[int]bool) bool {
	if callee == "" || argIdx < 0 || len(m) == 0 {
		return false
	}
	if pm, ok := m[callee]; ok && pm[argIdx] {
		return true
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		if pm, ok := m[callee[dot+1:]]; ok && pm[argIdx] {
			return true
		}
	}
	return false
}

// CalleeMatchesHelperMap reports whether callee (or its unqualified method name) is present in m.
func CalleeMatchesHelperMap(callee string, m map[string]bool) bool {
	if callee == "" || len(m) == 0 {
		return false
	}
	if m[callee] {
		return true
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		return m[callee[dot+1:]]
	}
	return false
}

// LookupPkgHelperFunc looks up callee (or its unqualified method name) in funcs.
func LookupPkgHelperFunc(callee string, funcs map[string]*ast.FuncDecl) *ast.FuncDecl {
	if callee == "" || len(funcs) == 0 {
		return nil
	}
	if fn, ok := funcs[callee]; ok {
		return fn
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		return funcs[callee[dot+1:]]
	}
	return nil
}

// BodyMentionsLimitReader reports whether body applies io.LimitReader / MaxBytesReader bounds.
func BodyMentionsLimitReader(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			c := ExprName(x.Fun)
			low := strings.ToLower(c)
			if c == "io.LimitReader" || c == "http.MaxBytesReader" ||
				strings.Contains(low, "readlimited") || strings.Contains(low, "limitreader") || strings.Contains(low, "maxbytes") {
				found = true
				return false
			}
		case *ast.CompositeLit:
			c := ExprName(x.Type)
			low := strings.ToLower(c)
			if c == "io.LimitedReader" || strings.HasSuffix(low, ".limitedreader") || low == "limitedreader" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

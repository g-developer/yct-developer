package astcore

import (
	"go/ast"
	"path"
	"path/filepath"
	"strings"
)

// ExprName returns the dotted symbol name for an AST expression when statically representable.
func ExprName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return "*" + ExprName(x.X)
	case *ast.SelectorExpr:
		prefix := ExprName(x.X)
		if prefix == "" {
			return x.Sel.Name
		}
		return prefix + "." + x.Sel.Name
	default:
		return exprIndexedOrCallName(e)
	}
}

func exprIndexedOrCallName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.IndexExpr:
		return ExprName(x.X)
	case *ast.IndexListExpr:
		return ExprName(x.X)
	case *ast.CallExpr:
		return ExprName(x.Fun)
	}
	return ""
}

// ExprTextApprox renders a lightweight approximate string representation of an expression.
func ExprTextApprox(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.BasicLit:
		return x.Value
	case *ast.SelectorExpr:
		return ExprTextApprox(x.X) + "." + x.Sel.Name
	case *ast.ParenExpr:
		return ExprTextApprox(x.X)
	}
	return exprTextCompoundApprox(e)
}

func exprTextCompoundApprox(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CallExpr:
		args := make([]string, 0, len(x.Args))
		for _, a := range x.Args {
			args = append(args, ExprTextApprox(a))
		}
		return ExprTextApprox(x.Fun) + "(" + strings.Join(args, ",") + ")"
	case *ast.BinaryExpr:
		return ExprTextApprox(x.X) + " " + x.Op.String() + " " + ExprTextApprox(x.Y)
	}
	return ""
}

// IsNilIdent reports whether e is the predeclared nil identifier.
func IsNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// UnwrapParens strips enclosing parenthesized expressions.
func UnwrapParens(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// CompositeHasKey reports whether a composite literal contains the given key identifier.
func CompositeHasKey(cl *ast.CompositeLit, key string) bool {
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return true
			}
		}
	}
	return false
}

// ContainsAnySub reports whether s contains any of subs.
func ContainsAnySub(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ReceiverTypeName extracts the base type identifier from a method receiver field list.
func ReceiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	t := recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// SplitIdentTokens splits camel/snake/path identifiers into lowercase tokens.
func SplitIdentTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range s {
		if r == '_' || r == '-' || r == '.' || r == '/' {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
			flush()
		}
		cur.WriteRune(r)
	}
	flush()
	return toks
}

// IsMoneyDomainName reports whether a path or symbol name indicates a monetary domain.
func IsMoneyDomainName(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"/money/", "/ledger/", "/settlement/", "/billing/", "/payment/", "ledgerentry", "cashpool", "settlement"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// IsFinancialIdentifier reports whether name appears to represent a monetary value.
func IsFinancialIdentifier(name string) bool {
	toks := SplitIdentTokens(name)
	if len(toks) == 0 {
		return false
	}
	for _, t := range toks {
		switch t {
		case "ratio", "pct", "percent", "score", "weight", "latency", "elapsed", "duration", "seconds", "ms", "timeout":
			return false
		}
	}
	for _, t := range toks {
		switch t {
		case "amount", "amt", "price", "fee", "fees", "balance", "commission", "pnl", "cash", "capital", "principal", "currency", "money", "cents":
			return true
		}
	}
	return false
}

// IsFloatTypeExpr reports whether e is float32 or float64.
func IsFloatTypeExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && (id.Name == "float64" || id.Name == "float32")
}

// LayerSegmentMatch reports whether normPath contains ruleMatch as a slash-delimited segment.
func LayerSegmentMatch(normPath, ruleMatch string) bool {
	if ruleMatch == "" {
		return false
	}
	cleanRule := strings.Trim(filepath.ToSlash(ruleMatch), "/")
	if cleanRule == "" {
		return false
	}
	return strings.Contains(normPath, "/"+cleanRule+"/") || strings.HasSuffix(normPath, "/"+cleanRule)
}

// QualifiedFnName returns Receiver.Name for methods or Name for functions.
func QualifiedFnName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		return strings.TrimPrefix(ExprName(fn.Recv.List[0].Type), "*") + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// FlattenFuncParamIndices maps each named parameter in ft to its 0-based positional index.
func FlattenFuncParamIndices(ft *ast.FuncType) map[string]int {
	out := make(map[string]int)
	if ft == nil || ft.Params == nil {
		return out
	}
	idx := 0
	for _, field := range ft.Params.List {
		if len(field.Names) == 0 {
			idx++
			continue
		}
		for _, nm := range field.Names {
			if nm != nil && nm.Name != "" && nm.Name != "_" {
				out[nm.Name] = idx
			}
			idx++
		}
	}
	return out
}

// IsRowsCollectorHelperCall reports whether callee is a pgx-style rows collector helper.
func IsRowsCollectorHelperCall(callee string) bool {
	return callee == "pgx.CollectRows" || callee == "pgx.CollectOneRow" || callee == "pgx.CollectExactlyOneRow" ||
		callee == "pgx.ForEachRow" || strings.HasSuffix(callee, ".CollectRows") ||
		strings.HasSuffix(callee, ".CollectOneRow") || strings.HasSuffix(callee, ".CollectExactlyOneRow") ||
		strings.HasSuffix(callee, ".ForEachRow")
}

// GoFileImports extracts local import-name -> import-path mappings from a single Go AST file.
// 单文件入口只依据当前源码中的导入和声明，不为推断接收者启动外部命令。
func GoFileImports(file *ast.File) map[string]string {
	imports := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		pkg := strings.Trim(imp.Path.Value, `"`)
		if u, err := UnquoteGoStringLitStrict(imp.Path.Value); err == nil {
			pkg = u
		}
		name := path.Base(pkg)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		imports[name] = pkg
	}
	return imports
}

// ConstStrVarsNilSafe returns m or a fresh empty map when m is nil.
func ConstStrVarsNilSafe(m map[string]bool) map[string]bool {
	if m == nil {
		return map[string]bool{}
	}
	return m
}

// CopyBoolMap returns a shallow copy of in.
func CopyBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

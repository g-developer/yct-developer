package astcore

import (
	"go/ast"
	"go/token"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"unicode"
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

// BlockContainsReturn reports whether b contains at least one return statement.
func BlockContainsReturn(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if _, ok := n.(*ast.ReturnStmt); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

// BlockContainsReturnError reports whether b contains a return returning a likely error value.
func BlockContainsReturnError(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if rs, ok := n.(*ast.ReturnStmt); ok {
			for _, res := range rs.Results {
				if IsNilIdent(res) {
					continue
				}
				if IsLikelyErrorExpr(res) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

var likelyErrorHelperNames = map[string]bool{
	"block": true, "fail": true, "reject": true, "deny": true, "abort": true,
	"error": true, "errorf": true, "wrap": true, "wrapf": true, "newerror": true,
	"unauthorized": true, "forbidden": true, "badrequest": true, "conflict": true, "invalid": true,
}

func isLikelyErrorCompositeLit(x *ast.CompositeLit) bool {
	if tLow := strings.ToLower(ExprName(x.Type)); strings.Contains(tLow, "err") || strings.Contains(tLow, "fault") {
		return true
	}
	for _, elt := range x.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && strings.EqualFold(id.Name, "Code") {
			if bl, ok := kv.Value.(*ast.BasicLit); ok && bl.Kind == token.STRING && strings.HasPrefix(strings.Trim(bl.Value, `"`), "ERR_") {
				return true
			}
		}
		if IsLikelyErrorExpr(kv.Value) {
			return true
		}
	}
	return false
}

func isLikelyErrorCallExpr(x *ast.CallExpr) bool {
	base := ExprName(x.Fun)
	if idx := strings.LastIndex(base, "."); idx >= 0 {
		base = base[idx+1:]
	}
	if likelyErrorHelperNames[strings.ToLower(base)] {
		return true
	}
	for _, a := range x.Args {
		if IsLikelyErrorExpr(a) {
			return true
		}
	}
	return false
}

// IsLikelyErrorExpr reports whether e appears to evaluate to an error value.
func IsLikelyErrorExpr(e ast.Expr) bool {
	if e == nil {
		return false
	}
	low := strings.ToLower(ExprTextApprox(e))
	if strings.Contains(low, "err") || strings.Contains(low, "error") || strings.Contains(low, "errors.new") || strings.Contains(low, "fmt.errorf") {
		return true
	}
	switch x := e.(type) {
	case *ast.Ident:
		return strings.HasPrefix(x.Name, "Err")
	case *ast.SelectorExpr:
		return strings.HasPrefix(x.Sel.Name, "Err")
	case *ast.UnaryExpr:
		return IsLikelyErrorExpr(x.X)
	case *ast.CompositeLit:
		return isLikelyErrorCompositeLit(x)
	}
	if ce, ok := e.(*ast.CallExpr); ok {
		return isLikelyErrorCallExpr(ce)
	}
	return false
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

// NormalizeGuardKey strips underscores, hyphens, and whitespace and lowercases name.
func NormalizeGuardKey(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
}

var guardDeclSkipParentTypes = map[reflect.Type]bool{
	reflect.TypeOf((*ast.Field)(nil)):       true,
	reflect.TypeOf((*ast.TypeSpec)(nil)):    true,
	reflect.TypeOf((*ast.BranchStmt)(nil)):  true,
	reflect.TypeOf((*ast.LabeledStmt)(nil)): true,
}

// GuardReferenceName extracts a non-declaration guard identifier/selector name from n.
func GuardReferenceName(n ast.Node, parents []ast.Node) string {
	if len(parents) == 0 {
		return ""
	}
	name := extractGuardNodeName(n)
	if name == "" {
		return ""
	}
	parent := parents[len(parents)-1]
	if guardDeclSkipParentTypes[reflect.TypeOf(parent)] {
		return ""
	}
	if isGuardDeclLHS(n, parent) {
		return ""
	}
	return name
}

func extractGuardNodeName(n ast.Node) string {
	switch x := n.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return ""
}

func isGuardDeclLHS(n, parent ast.Node) bool {
	if sel, ok := parent.(*ast.SelectorExpr); ok {
		return sel.Sel == n
	}
	switch x := parent.(type) {
	case *ast.ValueSpec:
		for _, v := range x.Values {
			if v == n {
				return false
			}
		}
		return true
	case *ast.AssignStmt:
		for _, v := range x.Lhs {
			if v == n {
				return true
			}
		}
	case *ast.RangeStmt:
		return x.Key == n || x.Value == n
	case *ast.KeyValueExpr:
		return x.Key == n
	}
	return false
}

type ownershipTransferCtx struct {
	transfersParam map[string]map[int]bool
	add            func(string)
	walk           func(ast.Expr)
}

var getOwnershipTransferHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Expr, *ownershipTransferCtx) {
	return map[reflect.Type]func(ast.Expr, *ownershipTransferCtx){
		reflect.TypeOf((*ast.Ident)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.add(cur.(*ast.Ident).Name)
		},
		reflect.TypeOf((*ast.ParenExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.ParenExpr).X)
		},
		reflect.TypeOf((*ast.UnaryExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			if x := cur.(*ast.UnaryExpr); x.Op == token.AND {
				ctx.walk(x.X)
			}
		},
		reflect.TypeOf((*ast.StarExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.StarExpr).X)
		},
		reflect.TypeOf((*ast.SelectorExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			if id, ok := cur.(*ast.SelectorExpr).X.(*ast.Ident); ok {
				ctx.add(id.Name)
			}
		},
		reflect.TypeOf((*ast.TypeAssertExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.TypeAssertExpr).X)
		},
		reflect.TypeOf((*ast.CompositeLit)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			for _, elt := range cur.(*ast.CompositeLit).Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					ctx.walk(kv.Value)
				} else {
					ctx.walk(elt)
				}
			}
		},
		reflect.TypeOf((*ast.FuncLit)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ast.Inspect(cur.(*ast.FuncLit).Body, func(sub ast.Node) bool {
				if id, ok := sub.(*ast.Ident); ok {
					ctx.add(id.Name)
				}
				return true
			})
		},
		reflect.TypeOf((*ast.CallExpr)(nil)): walkCallOwnershipTransfer,
	}
})

func walkCallOwnershipTransfer(cur ast.Expr, ctx *ownershipTransferCtx) {
	x, ok := cur.(*ast.CallExpr)
	if !ok {
		return
	}
	callee := ExprName(x.Fun)
	if IsWrapperConstructorCallee(callee) {
		for _, arg := range x.Args {
			ctx.walk(arg)
		}
		return
	}
	if len(ctx.transfersParam) > 0 {
		for idx, arg := range x.Args {
			if CalleeMatchesHelperParam(callee, idx, ctx.transfersParam) {
				ctx.walk(arg)
			}
		}
	}
}

// CollectOwnershipTransferIdents extracts resource variable names whose ownership is genuinely
// aliased or transferred by expression e (direct ref, composite wrapper, closure, or transfer helper),
// avoiding false propagation through arbitrary non-wrapping function calls or error variables.
func CollectOwnershipTransferIdents(e ast.Expr, transfersParam map[string]map[int]bool) []string {
	if e == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	handlers := getOwnershipTransferHandlers()
	ctx := &ownershipTransferCtx{
		transfersParam: transfersParam,
		add: func(nm string) {
			if nm == "" || nm == "_" || nm == "nil" || seen[nm] {
				return
			}
			seen[nm] = true
			out = append(out, nm)
		},
	}
	ctx.walk = func(cur ast.Expr) {
		if cur == nil {
			return
		}
		if h := handlers[reflect.TypeOf(cur)]; h != nil {
			h(cur, ctx)
		}
	}
	ctx.walk(e)
	return out
}

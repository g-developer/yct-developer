package astcore

import (
	"go/ast"
	"go/token"
	"reflect"
	"strings"
	"sync"
	"unicode"
)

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

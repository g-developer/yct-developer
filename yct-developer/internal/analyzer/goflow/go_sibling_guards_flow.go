package goflow

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

type siblingExprEvalCtx struct {
	a     *SiblingGuardAnalysis
	env   siblingGuardEnv
	sum   *SiblingSummary
	path  map[*ast.FuncDecl]bool
	depth int
}

func siblingExpr(a *SiblingGuardAnalysis, e ast.Expr, env siblingGuardEnv, sum *SiblingSummary, path map[*ast.FuncDecl]bool, depth int) siblingGuardValue {
	if e == nil {
		return siblingGuardValue{}
	}
	ctx := siblingExprEvalCtx{a: a, env: env, sum: sum, path: path, depth: depth}
	unp := ast.Unparen(e)
	if v, ok := evalSiblingSimpleExpr(unp, ctx); ok {
		return v
	}
	return evalSiblingCompoundExpr(unp, ctx)
}

func evalSiblingSimpleExpr(unp ast.Expr, ctx siblingExprEvalCtx) (siblingGuardValue, bool) {
	switch x := unp.(type) {
	case *ast.Ident:
		return ctx.env[siblingBinding(ctx.a, x)], true
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			return siblingGuardValue{sql: astcore.UnquoteGoStringLit(x.Value)}, true
		}
		return siblingGuardValue{}, true
	case *ast.SelectorExpr:
		base := siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
		return siblingSelectField(base, x.Sel.Name), true
	case *ast.StarExpr:
		return siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth), true
	}
	return siblingGuardValue{}, false
}

func evalSiblingCompoundExpr(unp ast.Expr, ctx siblingExprEvalCtx) siblingGuardValue {
	switch x := unp.(type) {
	case *ast.UnaryExpr:
		v := siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
		if x.Op == token.NOT {
			return siblingGuardValue{condNonEmptyKeys: v.condEmptyKeys, condEmptyKeys: v.condNonEmptyKeys}
		}
		return v
	case *ast.BinaryExpr:
		return evalSiblingBinaryExpr(x, ctx)
	case *ast.IndexExpr:
		base := siblingResolveSlice(siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth), ctx.env)
		index, exact := siblingConstantIndex(ctx.a, x.Index)
		if exact && base.sliceOffset >= 0 {
			index += base.sliceOffset
		} else {
			exact = false
		}
		return siblingIndexValue(base, index, exact)
	case *ast.SliceExpr:
		base := siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
		return siblingSliceExprValue(ctx.a, x, base, ctx.env)
	default:
		return evalSiblingLiteralOrCallExpr(unp, ctx)
	}
}

func isSliceCompositeType(a *SiblingGuardAnalysis, x *ast.CompositeLit) (isContainer, isSlice bool) {
	if arr, ok := ast.Unparen(x.Type).(*ast.ArrayType); ok {
		return true, arr.Len == nil
	}
	if a != nil && a.info != nil {
		if t := a.info.TypeOf(x); t != nil {
			switch t.Underlying().(type) {
			case *types.Slice:
				return true, true
			case *types.Array:
				return true, false
			}
		}
	}
	return false, false
}

func evalSiblingContainerLit(x *ast.CompositeLit, isSlice bool, ctx siblingExprEvalCtx) siblingGuardValue {
	elemJoin := siblingGuardValue{}
	indexed := make(map[int64]siblingGuardValue, len(x.Elts))
	var nextIdx int64
	for _, element := range x.Elts {
		var val siblingGuardValue
		idx := nextIdx
		hasExact := true
		if kv, ok := element.(*ast.KeyValueExpr); ok {
			if ci, okIdx := siblingConstantIndex(ctx.a, kv.Key); okIdx {
				idx = ci
			} else {
				hasExact = false
			}
			val = siblingExpr(ctx.a, kv.Value, ctx.env, ctx.sum, ctx.path, ctx.depth)
		} else {
			val = siblingExpr(ctx.a, element, ctx.env, ctx.sum, ctx.path, ctx.depth)
		}
		if hasExact {
			indexed[idx] = val
			nextIdx = idx + 1
		}
		if len(indexed) == 1 && hasExact {
			elemJoin = val
		} else {
			elemJoin = siblingJoinValue(elemJoin, val, siblingGuardValue{})
		}
	}
	if len(x.Elts) == 0 {
		elemJoin = siblingGuardValue{}
	}
	v := siblingGuardValue{
		typeName: strings.TrimPrefix(astcore.ExprName(x.Type), "*"),
		element:  &elemJoin,
		indexed:  indexed,
		isSlice:  isSlice,
	}
	if isSlice {
		key := &sliceBackingKey{}
		v.sliceKey = key
		ctx.env[key] = v
	}
	return v
}

func evalSiblingLiteralOrCallExpr(unp ast.Expr, ctx siblingExprEvalCtx) siblingGuardValue {
	switch x := unp.(type) {
	case *ast.CompositeLit:
		if isContainer, isSlice := isSliceCompositeType(ctx.a, x); isContainer {
			return evalSiblingContainerLit(x, isSlice, ctx)
		}
		v := siblingGuardValue{typeName: strings.TrimPrefix(astcore.ExprName(x.Type), "*"), fields: map[string]siblingGuardValue{}}
		for _, element := range x.Elts {
			if kv, ok := element.(*ast.KeyValueExpr); ok {
				if id, ok := kv.Key.(*ast.Ident); ok {
					v.fields[id.Name] = siblingExpr(ctx.a, kv.Value, ctx.env, ctx.sum, ctx.path, ctx.depth)
				}
			}
		}
		return v
	case *ast.FuncLit:
		return siblingGuardValue{closure: x, capturedEnv: ctx.env}
	case *ast.CallExpr:
		return siblingCall(ctx.a, x, ctx.env, ctx.sum, ctx.path, ctx.depth)
	}
	return siblingGuardValue{}
}

func evalSiblingBinaryExpr(x *ast.BinaryExpr, ctx siblingExprEvalCtx) siblingGuardValue {
	if x.Op == token.EQL || x.Op == token.NEQ || x.Op == token.GTR || x.Op == token.LSS {
		return evalSiblingCompareExpr(x, ctx)
	}
	left := siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
	right := siblingExpr(ctx.a, x.Y, ctx.env, ctx.sum, ctx.path, ctx.depth)
	if x.Op == token.LAND || x.Op == token.LOR {
		return siblingGuardValue{
			condNonEmptyKeys: siblingKeySet(left.condNonEmptyKeys, right.condNonEmptyKeys, x.Op == token.LOR),
			condEmptyKeys:    siblingKeySet(left.condEmptyKeys, right.condEmptyKeys, x.Op == token.LAND),
		}
	}
	if x.Op == token.ADD {
		v := siblingMergeValue(left, right)
		v.sql = left.sql + right.sql
		return v
	}
	if isSiblingArithOrBitOp(x.Op) {
		return siblingMergeValue(left, right)
	}
	return siblingGuardValue{}
}

func isSiblingArithOrBitOp(op token.Token) bool {
	return op == token.SUB || op == token.MUL || op == token.QUO || op == token.REM ||
		op == token.XOR || op == token.AND || op == token.OR || op == token.SHL || op == token.SHR
}

func siblingLenOperand(e ast.Expr, ctx siblingExprEvalCtx) (siblingGuardValue, bool) {
	if call, ok := ast.Unparen(e).(*ast.CallExpr); ok && siblingBuiltin(ctx.a, call.Fun, "len") && len(call.Args) == 1 {
		return siblingExpr(ctx.a, call.Args[0], ctx.env, ctx.sum, ctx.path, ctx.depth), true
	}
	return siblingExpr(ctx.a, e, ctx.env, ctx.sum, ctx.path, ctx.depth), false
}

func isSiblingLiteral(e ast.Expr, kind token.Token, value string) bool {
	lit, ok := ast.Unparen(e).(*ast.BasicLit)
	if !ok || lit.Kind != kind {
		return false
	}
	if kind == token.STRING {
		return astcore.UnquoteGoStringLit(lit.Value) == value
	}
	return lit.Value == value
}

func evalSiblingCompareExpr(x *ast.BinaryExpr, ctx siblingExprEvalCtx) siblingGuardValue {
	left, leftLen := siblingLenOperand(x.X, ctx)
	right, rightLen := siblingLenOperand(x.Y, ctx)
	keys := matchEmptyStringCompareKeys(x, left, right, leftLen, rightLen)
	if keys == nil {
		keys = matchLenZeroCompareKeys(x, left, right, leftLen, rightLen)
	}
	if x.Op == token.NEQ || x.Op == token.GTR || x.Op == token.LSS {
		return siblingGuardValue{condNonEmptyKeys: keys}
	}
	return siblingGuardValue{condEmptyKeys: keys}
}

func matchEmptyStringCompareKeys(x *ast.BinaryExpr, left, right siblingGuardValue, leftLen, rightLen bool) map[string]bool {
	if leftLen || rightLen || (x.Op != token.EQL && x.Op != token.NEQ) {
		return nil
	}
	if isSiblingLiteral(x.Y, token.STRING, "") {
		return left.keys
	}
	if isSiblingLiteral(x.X, token.STRING, "") {
		return right.keys
	}
	return nil
}

func matchLenZeroCompareKeys(x *ast.BinaryExpr, left, right siblingGuardValue, leftLen, rightLen bool) map[string]bool {
	if leftLen && isSiblingLiteral(x.Y, token.INT, "0") && (x.Op == token.GTR || x.Op == token.EQL) {
		return left.keys
	}
	if rightLen && isSiblingLiteral(x.X, token.INT, "0") && (x.Op == token.LSS || x.Op == token.EQL) {
		return right.keys
	}
	return nil
}

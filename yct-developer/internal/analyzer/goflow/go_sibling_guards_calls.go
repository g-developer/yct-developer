package goflow

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func siblingCall(a *SiblingGuardAnalysis, call *ast.CallExpr, env siblingGuardEnv, sum *SiblingSummary, path map[*ast.FuncDecl]bool, depth int) siblingGuardValue {
	target := siblingCallTarget(call.Fun)
	name := astcore.ExprName(target)
	fn := siblingHelper(a, call.Fun, env)
	if fn == nil && siblingDiagnostic(name) {
		return siblingGuardValue{}
	}
	args := make([]siblingGuardValue, len(call.Args))
	for i, arg := range call.Args {
		args[i] = siblingExpr(a, arg, env, sum, path, depth)
	}
	low := strings.ToLower(name)
	knownGuard := astcore.ContainsAnySub(low, "validatecommandauth", "verifyreceipt", "checkidempotency", "assertcommandauth")
	if knownGuard {
		sum.Guards["command_auth_or_receipt"] = true
	}
	ctx := siblingExprEvalCtx{a: a, env: env, sum: sum, path: path, depth: depth}
	if fn != nil {
		return siblingInvokeHelperFn(a, fn, target, args, ctx)
	}
	return siblingEvalExternalCall(a, siblingExtCall{
		call: call, target: target, name: name, low: low, knownGuard: knownGuard, args: args,
	}, ctx)
}

type siblingExtCall struct {
	call       *ast.CallExpr
	target     ast.Expr
	name       string
	low        string
	knownGuard bool
	args       []siblingGuardValue
}

func siblingInvokeHelperFn(
	a *SiblingGuardAnalysis,
	fn *ast.FuncDecl,
	target ast.Expr,
	args []siblingGuardValue,
	ctx siblingExprEvalCtx,
) siblingGuardValue {
	if !enterSiblingHelperVisit(a, fn, ctx) {
		return siblingGuardValue{}
	}
	child := siblingCopyEnv(a.globals)
	for key := range a.globals {
		if value, exists := ctx.env[key]; exists {
			child[key] = value
		}
	}
	for key, value := range ctx.env {
		if _, isSlice := key.(*sliceBackingKey); isSlice {
			child[key] = value
		}
	}
	bindSiblingFnParams(a, fn, args, child)
	bindSiblingReceiver(a, fn, target, ctx, child)
	ctx.path[fn] = true
	value := siblingBlock(a, fn.Body, child, ctx.sum, ctx.path, ctx.depth+1)
	delete(ctx.path, fn)
	for key, updated := range child {
		if _, isSlice := key.(*sliceBackingKey); isSlice {
			if _, existed := ctx.env[key]; existed || siblingValueUsesSliceKey(value, key) {
				ctx.env[key] = updated
			}
		}
	}
	return value
}

func siblingValueUsesSliceKey(v siblingGuardValue, key any) bool {
	if v.sliceKey == key {
		return true
	}
	for _, f := range v.fields {
		if siblingValueUsesSliceKey(f, key) {
			return true
		}
	}
	return v.element != nil && siblingValueUsesSliceKey(*v.element, key)
}

func enterSiblingHelperVisit(a *SiblingGuardAnalysis, fn *ast.FuncDecl, ctx siblingExprEvalCtx) bool {
	const (
		maxSiblingHelperDepth = 6
		maxSiblingHelperSteps = 64
		maxPerHelperVisits    = 4
	)
	if ctx.depth >= maxSiblingHelperDepth || ctx.path[fn] {
		return false
	}
	if a.helperSteps >= maxSiblingHelperSteps || a.helperCounts[fn] >= maxPerHelperVisits {
		return false
	}
	a.helperSteps++
	if a.helperCounts != nil {
		a.helperCounts[fn]++
	}
	return true
}

func bindSiblingReceiver(
	a *SiblingGuardAnalysis,
	fn *ast.FuncDecl,
	target ast.Expr,
	ctx siblingExprEvalCtx,
	child siblingGuardEnv,
) {
	sel, ok := target.(*ast.SelectorExpr)
	if !ok || fn.Recv == nil {
		return
	}
	for _, field := range fn.Recv.List {
		for _, id := range field.Names {
			child[siblingBinding(a, id)] = siblingExpr(a, sel.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
		}
	}
}

func bindSiblingFnParams(a *SiblingGuardAnalysis, fn *ast.FuncDecl, args []siblingGuardValue, child siblingGuardEnv) {
	paramIdx := astcore.FlattenFuncParamIndices(fn.Type)
	if fn.Type.Params == nil {
		return
	}
	for _, field := range fn.Type.Params.List {
		for _, id := range field.Names {
			if i, ok := paramIdx[id.Name]; ok && i < len(args) {
				child[siblingBinding(a, id)] = args[i]
			}
		}
	}
}

func siblingEvalExternalCall(a *SiblingGuardAnalysis, ext siblingExtCall, ctx siblingExprEvalCtx) siblingGuardValue {
	short := ext.name[strings.LastIndexByte(ext.name, '.')+1:]
	siblingRecordGuardAndPersistenceCall(a, ext.name, short, ext.knownGuard, ext.args, ctx.sum)
	if sel, ok := ext.target.(*ast.SelectorExpr); ok && sel.Sel.Name == "Scan" {
		if siblingExpr(a, sel.X, ctx.env, ctx.sum, ctx.path, ctx.depth).read {
			siblingMarkScanAddrArgs(a, ext.call.Args, ctx.env)
		}
		return siblingGuardValue{}
	}
	if astcore.ContainsAnySub(ext.low, "runappwritetx", "runwritetx", "withwritetx", "runapptx", "runledgertx", ".transaction", ".withtx") {
		if !astcore.ContainsAnySub(strings.ToLower(short), "readonly", "read_only") {
			ctx.sum.IsMutating = true
		}
		for _, arg := range ext.args {
			siblingInvokeClosure(arg, nil, ctx)
		}
	}
	if closure := siblingExprClosure(a, ext.call.Fun, ctx.env); closure.closure != nil {
		return siblingInvokeClosure(closure, ext.args, ctx)
	}
	if ext.name == "len" || ext.name == "cap" {
		return siblingGuardValue{}
	}
	if ext.name == "make" && len(ext.call.Args) >= 1 {
		if arr, ok := ast.Unparen(ext.call.Args[0]).(*ast.ArrayType); ok && arr.Len == nil {
			key := &sliceBackingKey{}
			elem := siblingGuardValue{}
			sv := siblingGuardValue{sliceKey: key, isSlice: true, element: &elem}
			ctx.env[key] = sv
			return sv
		}
	}
	_, read, sink := siblingPersistence(ext.name, ext.args)
	return siblingMergeUnhandledCallResult(a, ext.target, read, sink, ext.args, ctx)
}

func siblingRecordGuardAndPersistenceCall(a *SiblingGuardAnalysis, name, short string, knownGuard bool, args []siblingGuardValue, sum *SiblingSummary) {
	guardCall := knownGuard || astcore.ContainsAnySub(strings.ToLower(short), "authorize", "authenticate", "conflict")
	normal := astcore.NormalizeGuardKey(short)
	for _, prefix := range []string{"verify", "check", "assert", "guard"} {
		if strings.HasPrefix(normal, prefix) {
			if matched := a.keys[strings.TrimPrefix(normal, prefix)]; len(matched) > 0 {
				guardCall = true
				for _, key := range matched {
					sum.Guards[key] = true
				}
			}
		}
	}
	if guardCall {
		for _, arg := range args {
			siblingMarkKeys(arg, sum)
		}
	}
	write, _, sink := siblingPersistence(name, args)
	if sink {
		sum.IsMutating = sum.IsMutating || write
		for _, arg := range args {
			siblingMarkKeys(arg, sum)
			siblingSQLEvidence(a, arg.sql, sum)
		}
	}
}

func siblingMarkScanAddrArgs(a *SiblingGuardAnalysis, args []ast.Expr, env siblingGuardEnv) {
	for _, dest := range args {
		if addr, ok := dest.(*ast.UnaryExpr); ok && addr.Op == token.AND {
			siblingAssign(a, addr.X, siblingGuardValue{read: true}, env)
		}
	}
}

func siblingMergeUnhandledCallResult(
	a *SiblingGuardAnalysis,
	target ast.Expr,
	read, sink bool,
	args []siblingGuardValue,
	ctx siblingExprEvalCtx,
) siblingGuardValue {
	value := siblingGuardValue{read: read}
	if sink {
		return value
	}
	for _, arg := range args {
		value = siblingMergeValue(value, arg)
	}
	if sel, ok := target.(*ast.SelectorExpr); ok {
		value = siblingMergeValue(value, siblingExpr(a, sel.X, ctx.env, ctx.sum, ctx.path, ctx.depth))
	}
	return value
}

func siblingExprClosure(a *SiblingGuardAnalysis, e ast.Expr, env siblingGuardEnv) siblingGuardValue {
	switch x := ast.Unparen(e).(type) {
	case *ast.FuncLit:
		return siblingGuardValue{closure: x, capturedEnv: env}
	case *ast.Ident:
		return env[siblingBinding(a, x)]
	}
	return siblingGuardValue{}
}

func siblingInvokeClosure(v siblingGuardValue, args []siblingGuardValue, ctx siblingExprEvalCtx) siblingGuardValue {
	if v.closure == nil || ctx.depth >= 6 {
		return siblingGuardValue{}
	}
	// 捕获映射保持活跃；分支视图覆盖捕获绑定，避免跨臂写入。
	child, destinations := siblingPrepareClosureScope(ctx.a, v, ctx.env)
	bindClosureArgs(ctx.a, v.closure, args, child)
	value := siblingBlock(ctx.a, v.closure.Body, child, ctx.sum, ctx.path, ctx.depth+1)
	for key, destination := range destinations {
		destination[key] = child[key]
	}
	return value
}

func siblingPrepareClosureScope(a *SiblingGuardAnalysis, v siblingGuardValue, env siblingGuardEnv) (siblingGuardEnv, map[any]siblingGuardEnv) {
	child := siblingCopyEnv(v.capturedEnv)
	destinations := make(map[any]siblingGuardEnv, len(v.capturedEnv))
	for key := range v.capturedEnv {
		destinations[key] = v.capturedEnv
		if value, exists := env[key]; exists {
			child[key], destinations[key] = value, env
			continue
		}
		siblingResolveBranchCapture(a, key, child, destinations)
	}
	return child, destinations
}

func siblingResolveBranchCapture(a *SiblingGuardAnalysis, key any, child siblingGuardEnv, destinations map[any]siblingGuardEnv) {
	for i := len(a.branchViews) - 1; i >= 0; i-- {
		if value, exists := a.branchViews[i][key]; exists {
			child[key], destinations[key] = value, a.branchViews[i]
			return
		}
	}
}

func bindClosureArgs(a *SiblingGuardAnalysis, fn *ast.FuncLit, args []siblingGuardValue, child siblingGuardEnv) {
	if fn.Type.Params == nil {
		return
	}
	i := 0
	for _, field := range fn.Type.Params.List {
		for _, id := range field.Names {
			value := siblingGuardValue{typeName: strings.TrimPrefix(astcore.ExprName(field.Type), "*")}
			if i < len(args) {
				value = args[i]
			}
			child[siblingBinding(a, id)] = value
			i++
		}
		if len(field.Names) == 0 {
			i++
		}
	}
}

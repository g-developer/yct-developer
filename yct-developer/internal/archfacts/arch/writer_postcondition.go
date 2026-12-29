package arch

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func standardWriterMethod(src model.FunctionSource, forward fieldForward) bool {
	named := model.NamedType(forward.field.Type())
	if named == nil || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "io" ||
		named.Obj().Pkg().Scope().Lookup("Writer") != named.Obj() {
		return false
	}
	iface, ok := named.Underlying().(*types.Interface)
	if !ok || iface.NumExplicitMethods() != 1 || iface.ExplicitMethod(0) != forward.method {
		return false
	}
	// 从同一次类型加载确认声明来自标准库，排除同路径的模块。
	standard := false
	packages.Visit([]*packages.Package{src.Pkg}, func(pkg *packages.Package) bool {
		if pkg.Types == named.Obj().Pkg() {
			standard = pkg.Module == nil && !pkg.IllTyped
		}
		return !standard
	}, nil)
	return standard
}

type writerLength uint8

const (
	writerEmpty writerLength = 1 << iota
	writerNonempty
	writerAnyLength = writerEmpty | writerNonempty
)

func writerInputArgument(entry model.FunctionSource, call *ast.CallExpr, wrapper model.FunctionSource, forward *ast.CallExpr) (model.FunctionSource, ast.Expr) {
	if len(forward.Args) != 1 || forward.Ellipsis.IsValid() {
		return wrapper, nil
	}
	arg := forward.Args[0]
	params := wrapper.Fn.Signature().Params()
	if !wrapper.Fn.Signature().Variadic() && !call.Ellipsis.IsValid() && len(call.Args) == params.Len() {
		object := model.IdentObject(wrapper, arg)
		for i := 0; i < params.Len(); i++ {
			if params.At(i) == object {
				return entry, call.Args[i]
			}
		}
	}
	return wrapper, arg
}

func writerArgumentLength(src model.FunctionSource, expr ast.Expr) writerLength {
	if expr == nil {
		return 0
	}
	if model.IdentObject(src, expr) == types.Universe.Lookup("nil") {
		return writerEmpty
	}
	info := src.Pkg.TypesInfo
	if !isByteSliceType(info.TypeOf(expr)) {
		return 0
	}
	switch arg := ast.Unparen(expr).(type) {
	case *ast.CompositeLit:
		return writerCompositeLitLength(info, arg)
	case *ast.CallExpr:
		return writerConversionLength(src, info, arg)
	}
	return 0
}

func isByteSliceType(typ types.Type) bool {
	if typ == nil {
		return false
	}
	slice, ok := typ.Underlying().(*types.Slice)
	return ok && types.Identical(slice.Elem(), types.Typ[types.Uint8])
}

func writerCompositeLitLength(info *types.Info, arg *ast.CompositeLit) writerLength {
	for _, elt := range arg.Elts {
		if keyed, ok := elt.(*ast.KeyValueExpr); ok {
			elt = keyed.Value
		}
		if info.Types[elt].Value == nil {
			return 0
		}
	}
	if len(arg.Elts) == 0 {
		return writerEmpty
	}
	return writerNonempty
}

func writerConversionLength(src model.FunctionSource, info *types.Info, arg *ast.CallExpr) writerLength {
	if len(arg.Args) != 1 || arg.Ellipsis.IsValid() || !info.Types[arg.Fun].IsType() {
		return 0
	}
	if model.IdentObject(src, arg.Args[0]) == types.Universe.Lookup("nil") {
		return writerEmpty
	}
	value := info.Types[arg.Args[0]].Value
	if value == nil || value.Kind() != constant.String {
		return 0
	}
	if constant.StringVal(value) == "" {
		return writerEmpty
	}
	return writerNonempty
}

func writerPostcondition(root string, src model.FunctionSource, length writerLength) model.WriterPostcondition {
	input := src.Fn.Signature().Params().At(0)
	body := src.Decl.Body.List
	if len(body) == 0 || !model.StableVariable(src, input) {
		return model.WriterPostcondition{Reason: "unproven_writer_path"}
	}
	reachable := length
	if reachable == 0 {
		reachable = writerAnyLength
	}
	if len(body) == 1 {
		if ret, ok := body[0].(*ast.ReturnStmt); ok {
			return singleReturnPostcondition(src, input, reachable, ret)
		}
	}
	guard, ok := body[0].(*ast.IfStmt)
	if !ok || guard.Init != nil || len(guard.Body.List) != 1 {
		return model.WriterPostcondition{Reason: "unproven_writer_path"}
	}
	truth := writerGuard(src, input, guard.Cond)
	then, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if truth == 0 || !ok {
		return model.WriterPostcondition{Reason: "unproven_writer_path"}
	}
	return evalGuardedWriterPaths(guardedWriterPathEval{
		root: root, src: src, input: input, length: length, reachable: reachable,
		guard: guard, truth: truth, then: then, fallback: writerFallbackReturn(guard, body),
	})
}

func singleReturnPostcondition(src model.FunctionSource, input *types.Var, reachable writerLength, ret *ast.ReturnStmt) model.WriterPostcondition {
	reason := writerReturnReason(src, input, reachable, ret)
	if reason == "short_write_without_error" {
		reason = "unproven_writer_path"
	}
	return model.WriterPostcondition{Reason: reason}
}

func writerFallbackReturn(guard *ast.IfStmt, body []ast.Stmt) *ast.ReturnStmt {
	if guard.Else == nil && len(body) == 2 {
		fallback, _ := body[1].(*ast.ReturnStmt)
		return fallback
	}
	if len(body) == 1 {
		if block, ok := guard.Else.(*ast.BlockStmt); ok && len(block.List) == 1 {
			fallback, _ := block.List[0].(*ast.ReturnStmt)
			return fallback
		}
	}
	return nil
}

type guardedWriterPathEval struct {
	root      string
	src       model.FunctionSource
	input     *types.Var
	length    writerLength
	reachable writerLength
	guard     *ast.IfStmt
	truth     writerLength
	then      *ast.ReturnStmt
	fallback  *ast.ReturnStmt
}

func evalGuardedWriterPaths(in guardedWriterPathEval) model.WriterPostcondition {
	paths := []struct {
		length writerLength
		ret    *ast.ReturnStmt
	}{{in.truth, in.then}, {writerAnyLength ^ in.truth, in.fallback}}
	var reason string
	for _, path := range paths {
		pathLength := path.length & in.reachable
		if pathLength == 0 {
			continue
		}
		if path.ret == nil {
			reason = "unproven_writer_path"
			continue
		}
		if why := writerReturnReason(in.src, in.input, pathLength, path.ret); why != "" {
			if why == "short_write_without_error" {
				if in.length != 0 {
					return model.WriterPostcondition{Guard: model.ExprAnchor(in.root, in.src, in.guard.Cond), Return: model.ExprAnchor(in.root, in.src, path.ret)}
				}
				why = "unproven_writer_length"
			}
			reason = why
		}
	}
	return model.WriterPostcondition{Reason: reason}
}

// 只在 guard 把原始参数分成空和非空时取证。
func writerGuard(src model.FunctionSource, input *types.Var, expr ast.Expr) writerLength {
	cmp, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return 0
	}
	left := writerInputLength(src, input, cmp.X) && writerZero(src, cmp.Y)
	right := writerInputLength(src, input, cmp.Y) && writerZero(src, cmp.X)
	if !left && !right {
		return 0
	}
	return matchWriterGuardOp(cmp.Op, left, right)
}

func matchWriterGuardOp(op token.Token, left, right bool) writerLength {
	if op == token.EQL || (op == token.LEQ && left) || (op == token.GEQ && right) {
		return writerEmpty
	}
	if op == token.NEQ || (op == token.GTR && left) || (op == token.LSS && right) {
		return writerNonempty
	}
	return 0
}

func writerReturnReason(src model.FunctionSource, input *types.Var, length writerLength, ret *ast.ReturnStmt) string {
	if len(ret.Results) != 2 {
		return "unproven_writer_results"
	}
	count, err := ret.Results[0], ret.Results[1]
	if writerInputLength(src, input, count) {
		return ""
	}
	if !writerZero(src, count) {
		return "unproven_writer_count"
	}
	if length == writerEmpty {
		return ""
	}
	if model.IdentObject(src, err) != types.Universe.Lookup("nil") {
		return "unproven_writer_error"
	}
	if length == writerNonempty {
		return "short_write_without_error"
	}
	return "unproven_writer_length"
}

func writerInputLength(src model.FunctionSource, input *types.Var, expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	return ok && len(call.Args) == 1 && !call.Ellipsis.IsValid() &&
		model.IdentObject(src, call.Fun) == types.Universe.Lookup("len") && model.IdentObject(src, call.Args[0]) == input
}

func writerZero(src model.FunctionSource, expr ast.Expr) bool {
	value := src.Pkg.TypesInfo.Types[ast.Unparen(expr)].Value
	return value != nil && value.Kind() == constant.Int && constant.Sign(value) == 0
}

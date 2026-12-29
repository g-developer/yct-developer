package design

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// PatternEvidence aliases astcore.PatternEvidence for design-pattern extractors.
type PatternEvidence = astcore.PatternEvidence

// CollectPatternEvidence extracts Strategy, Factory, and FSM evidence from file using package-local types.
func CollectPatternEvidence(fset *token.FileSet, file *ast.File, pkgFiles []*ast.File) []PatternEvidence {
	// 编辑中的包可能缺依赖。仅使用能在本包解析的类型，不导入或执行外部包。
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Error: func(error) {}}
	pkg, err := conf.Check(file.Name.Name, fset, pkgFiles, info)
	if err != nil && pkg == nil {
		return nil
	}
	var evidence []PatternEvidence
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ev := functionPatterns(fn, info, pkg)
		if ev.Symbol != "" && (ev.Strategy || ev.Factory || ev.FSM) {
			evidence = append(evidence, ev)
		}
	}
	return evidence
}

type patternInspectCtx struct {
	fn       *ast.FuncDecl
	info     *types.Info
	pkg      *types.Package
	result   ast.Expr
	products map[string]bool
	ev       *PatternEvidence
}

func functionPatterns(fn *ast.FuncDecl, info *types.Info, pkg *types.Package) PatternEvidence {
	ev := PatternEvidence{Symbol: astcore.ComplexitySymbol(fn)}
	var result ast.Expr
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		result = fn.Type.Results.List[0].Type
	}
	ctx := &patternInspectCtx{
		fn: fn, info: info, pkg: pkg, result: result, products: map[string]bool{}, ev: &ev,
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		return inspectFunctionPatternNode(n, ctx)
	})
	ev.Factory = ev.Factory || (len(ctx.products) > 1 && objectResult(result, info))
	return ev
}

func inspectFunctionPatternNode(n ast.Node, ctx *patternInspectCtx) bool {
	if _, isLit := n.(*ast.FuncLit); isLit {
		return false
	}
	switch x := n.(type) {
	case *ast.CallExpr:
		updateCallPatternEvidence(x, ctx.info, ctx.pkg, ctx.ev)
	case *ast.ReturnStmt:
		updateReturnPatternEvidence(x, ctx.info, ctx.result, ctx.products, ctx.ev)
	case *ast.SwitchStmt, *ast.IndexExpr, *ast.BinaryExpr:
		updateFSMPatternEvidence(x, ctx.fn, ctx.info, ctx.ev)
	}
	return true
}

func updateCallPatternEvidence(x *ast.CallExpr, info *types.Info, pkg *types.Package, ev *PatternEvidence) {
	if dispatchedMap(x, info) {
		ev.Strategy = true
	}
	if sel, ok := x.Fun.(*ast.SelectorExpr); ok && !ev.Strategy {
		ev.Strategy = implementedInterfaceCall(info.Selections[sel], pkg)
	}
}

func updateReturnPatternEvidence(x *ast.ReturnStmt, info *types.Info, result ast.Expr, products map[string]bool, ev *PatternEvidence) {
	if len(x.Results) == 0 || result == nil || astcore.ExprName(result) == "error" {
		return
	}
	expr := ast.Unparen(x.Results[0])
	if call, ok := expr.(*ast.CallExpr); ok && dispatchedMap(call, info) && objectResult(result, info) {
		ev.Factory = true
	}
	if product := constructedType(expr); product != "" {
		products[product] = true
		ev.Factory = ev.Factory || constructsInterface(info.TypeOf(expr), info.TypeOf(result))
	}
}

func updateFSMPatternEvidence(n ast.Node, fn *ast.FuncDecl, info *types.Info, ev *PatternEvidence) {
	switch x := n.(type) {
	case *ast.SwitchStmt:
		ev.FSM = ev.FSM || transitionSwitch(x, fn, info)
	case *ast.IndexExpr:
		ev.FSM = ev.FSM || transitionLookup(x, info)
	case *ast.BinaryExpr:
		ev.FSM = ev.FSM || transitionGuard(x, fn)
	}
}

func constructsInterface(actual, result types.Type) bool {
	if actual == nil || result == nil || types.IsInterface(actual) {
		return false
	}
	iface, ok := result.Underlying().(*types.Interface)
	return ok && iface.NumMethods() > 0 && types.Implements(actual, iface)
}

func dispatchedMap(call *ast.CallExpr, info *types.Info) bool {
	fun := ast.Unparen(call.Fun)
	if id, ok := fun.(*ast.Ident); ok && id.Obj != nil {
		if assign, ok := id.Obj.Decl.(*ast.AssignStmt); ok && len(assign.Rhs) == 1 && astcore.ExprName(assign.Lhs[0]) == id.Name {
			fun = ast.Unparen(assign.Rhs[0])
		}
	}
	index, ok := fun.(*ast.IndexExpr)
	if !ok || info.TypeOf(index.X) == nil {
		return false
	}
	m, ok := info.TypeOf(index.X).Underlying().(*types.Map)
	if !ok {
		return false
	}
	_, callable := m.Elem().Underlying().(*types.Signature)
	return callable
}

func implementedInterfaceCall(sel *types.Selection, pkg *types.Package) bool {
	if sel == nil || sel.Kind() != types.MethodVal || pkg == nil {
		return false
	}
	iface, ok := sel.Recv().Underlying().(*types.Interface)
	if !ok || iface.NumMethods() == 0 {
		return false
	}
	for _, name := range pkg.Scope().Names() {
		obj, ok := pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || types.IsInterface(obj.Type()) {
			continue
		}
		if types.Implements(types.NewPointer(obj.Type()), iface) {
			return true
		}
	}
	return false
}

func objectResult(result ast.Expr, info *types.Info) bool {
	switch result.(type) {
	case *ast.StarExpr, *ast.StructType, *ast.InterfaceType:
		return true
	}
	if typ := info.TypeOf(result); typ != nil {
		switch typ.Underlying().(type) {
		case *types.Struct, *types.Interface:
			return true
		}
	}
	return false
}

func constructedType(expr ast.Expr) string {
	if ptr, ok := expr.(*ast.UnaryExpr); ok && ptr.Op == token.AND {
		expr = ast.Unparen(ptr.X)
	}
	switch x := expr.(type) {
	case *ast.CompositeLit:
		return astcore.ExprName(x.Type)
	case *ast.CallExpr:
		name := astcore.ExprName(x.Fun)
		if name == "new" && len(x.Args) == 1 {
			return astcore.ExprName(x.Args[0])
		}
		short := name[strings.LastIndex(name, ".")+1:]
		if strings.HasPrefix(short, "New") || strings.HasPrefix(short, "new") || strings.HasPrefix(short, "Create") {
			return name
		}
	}
	return ""
}

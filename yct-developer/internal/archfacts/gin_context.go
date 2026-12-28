package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// GinContextFlowFact records a request-boundary context misuse with source anchors.
type GinContextFlowFact struct {
	Kind           string `json:"kind"`
	Function       string `json:"function"`
	ContextAt      Anchor `json:"context_at"`
	OperationAt    Anchor `json:"operation_at"`
	DownstreamAt   Anchor `json:"downstream_at,omitempty"`
	ContextName    string `json:"context_name"`
	FrameworkState string `json:"framework_state"`
}

func collectGinContextFlows(root string, files []goSourceFile, functions map[string]functionSource) []GinContextFlowFact {
	var out []GinContextFlowFact
	for _, src := range orderedFunctions(functions) {
		param := ginContextParam(src.fn, src.pkg)
		if param == nil || src.decl.Body == nil {
			continue
		}
		at := func(pos token.Pos) Anchor { return anchor(root, src.pkg.Fset, pos) }
		out = append(out, collectGinAsyncEscapes(src, param, at)...)
		out = append(out, collectGinBackgroundFlows(src, at)...)
	}
	return out
}

func collectGinAsyncEscapes(src functionSource, param *types.Var, at func(token.Pos) Anchor) []GinContextFlowFact {
	var out []GinContextFlowFact
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		goStmt, ok := node.(*ast.GoStmt)
		if !ok || !callUsesVar(src.pkg.TypesInfo, goStmt.Call, param) {
			return true
		}
		out = append(out, GinContextFlowFact{
			Kind:           "ctx_async_goroutine_escape",
			Function:       src.fn.FullName(),
			ContextAt:      at(param.Pos()),
			OperationAt:    at(goStmt.Go),
			ContextName:    param.Name(),
			FrameworkState: "gin_request_boundary",
		})
		return true
	})
	return out
}

func callUsesVar(info *types.Info, call ast.Expr, target *types.Var) bool {
	uses := false
	ast.Inspect(call, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if ok && info.Uses[id] == target {
			uses = true
			return false
		}
		return true
	})
	return uses
}

func collectGinBackgroundFlows(src functionSource, at func(token.Pos) Anchor) []GinContextFlowFact {
	var out []GinContextFlowFact
	background := make(map[*types.Var]Anchor)
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.DeclStmt:
			recordGinBackgroundDecl(src.pkg.TypesInfo, n, background, at)
		case *ast.AssignStmt:
			recordGinBackgroundAssign(src.pkg.TypesInfo, n, background, at)
		case *ast.CallExpr:
			out = append(out, inspectGinBackgroundCall(src, n, background, at)...)
		}
		return true
	})
	return out
}

func recordGinBackgroundDecl(info *types.Info, declStmt *ast.DeclStmt, background map[*types.Var]Anchor, at func(token.Pos) Anchor) {
	decl, ok := declStmt.Decl.(*ast.GenDecl)
	if !ok || decl.Tok != token.VAR {
		return
	}
	for _, spec := range decl.Specs {
		value, ok := spec.(*ast.ValueSpec)
		if !ok || len(value.Names) != 1 || len(value.Values) != 1 || !isContextBackgroundCall(info, value.Values[0]) {
			continue
		}
		if variable, ok := info.Defs[value.Names[0]].(*types.Var); ok {
			background[variable] = at(value.Values[0].Pos())
		}
	}
}

func recordGinBackgroundAssign(info *types.Info, assign *ast.AssignStmt, background map[*types.Var]Anchor, at func(token.Pos) Anchor) {
	if len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || !isContextBackgroundCall(info, assign.Rhs[0]) {
		return
	}
	id, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return
	}
	v, ok := info.Defs[id].(*types.Var)
	if !ok {
		v, ok = info.Uses[id].(*types.Var)
	}
	if ok {
		background[v] = at(assign.Rhs[0].Pos())
	}
}

func inspectGinBackgroundCall(src functionSource, call *ast.CallExpr, background map[*types.Var]Anchor, at func(token.Pos) Anchor) []GinContextFlowFact {
	info := src.pkg.TypesInfo
	if isContextBackgroundCall(info, call) {
		return nil
	}
	for index, arg := range call.Args {
		if isContextBackgroundCall(info, arg) && isDownstreamContextArgument(src, call, index) {
			atCall := at(call.Pos())
			return []GinContextFlowFact{{Kind: "background_ctx_drops_request_cancel", Function: src.fn.FullName(), ContextAt: at(arg.Pos()), OperationAt: atCall, DownstreamAt: atCall, ContextName: "context.Background/TODO", FrameworkState: "gin_request_boundary"}}
		}
	}
	for index, arg := range call.Args {
		id, ok := ast.Unparen(arg).(*ast.Ident)
		if !ok {
			continue
		}
		v, _ := info.Uses[id].(*types.Var)
		if bg, ok := background[v]; ok && isDownstreamContextArgument(src, call, index) {
			atCall := at(call.Pos())
			return []GinContextFlowFact{{Kind: "background_ctx_drops_request_cancel", Function: src.fn.FullName(), ContextAt: bg, OperationAt: atCall, DownstreamAt: atCall, ContextName: id.Name, FrameworkState: "gin_request_boundary"}}
		}
	}
	return nil
}

func isDownstreamContextArgument(src functionSource, call *ast.CallExpr, index int) bool {
	if index < 0 || index >= len(call.Args) || src.pkg.TypesInfo == nil || isContextPackageCall(src.pkg.TypesInfo, call) {
		return false
	}
	argType := src.pkg.TypesInfo.TypeOf(call.Args[index])
	contextObj, contextType := contextInterfaceType(src.pkg)
	if argType == nil || contextObj == nil {
		return false
	}
	return types.Implements(argType, contextType) || (types.IsInterface(argType) && types.AssignableTo(argType, contextObj.Type()))
}

func isContextPackageCall(info *types.Info, call *ast.CallExpr) bool {
	selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	fn, ok := info.Uses[selector.Sel].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == "context"
}

func contextInterfaceType(pkg *packages.Package) (*types.TypeName, *types.Interface) {
	contextPkg := pkg.Imports["context"]
	if contextPkg == nil || contextPkg.Types == nil {
		return nil, nil
	}
	contextObj, _ := contextPkg.Types.Scope().Lookup("Context").(*types.TypeName)
	if contextObj == nil {
		return nil, nil
	}
	contextType, ok := contextObj.Type().Underlying().(*types.Interface)
	if !ok {
		return nil, nil
	}
	return contextObj, contextType
}

func ginContextParam(fn *types.Func, pkg *packages.Package) *types.Var {
	params := fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		v := params.At(i)
		t := v.Type()
		if p, ok := t.(*types.Pointer); ok {
			t = p.Elem()
		}
		named, ok := t.(*types.Named)
		if ok && named.Obj().Name() == "Context" && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "github.com/gin-gonic/gin" {
			return v
		}
	}
	_ = pkg
	return nil
}

func isContextBackgroundCall(info *types.Info, expr ast.Expr) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
		return false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == "context"
}

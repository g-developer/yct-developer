package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"
)

type BoundaryEntity struct {
	Kind, Name, Package string
}

type BoundaryFact struct {
	Kind, Scope, Rule, Reason string
	FrameworkOrigin           string
	Source, Target            BoundaryEntity
	Anchors                   []Anchor
}

func boundaryFunction(src functionSource) BoundaryEntity {
	return BoundaryEntity{functionKind(src.fn), src.fn.FullName(), src.pkg.PkgPath}
}

func directCallIndex(calls []callSource) map[*ast.CallExpr]callSource {
	out := make(map[*ast.CallExpr]callSource, len(calls))
	for _, call := range calls {
		if call.fn != nil && (call.Kind == "direct" || call.Kind == "concrete_io") {
			out[call.expr] = call
		}
	}
	return out
}

func exprAnchor(root string, src functionSource, expr ast.Node) Anchor {
	return anchor(root, src.pkg.Fset, expr.Pos())
}

func pointerTo(t types.Type, pkg, name string) bool {
	if t == nil {
		return false
	}
	ptr, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return false
	}
	named := namedType(ptr.Elem())
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg &&
		named.Obj().Pkg().Scope().Lookup(name) == named.Obj()
}

func methodReceiver(call callSource, pkg, name string) ast.Expr {
	if call.fn == nil || call.fn.Pkg().Path() != pkg {
		return nil
	}
	recv := call.fn.Signature().Recv()
	if recv == nil || !pointerTo(recv.Type(), pkg, name) {
		return nil
	}
	selector, ok := ast.Unparen(call.expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	info := call.source.pkg.TypesInfo
	sel := info.Selections[selector]
	if sel == nil || sel.Kind() != types.MethodVal || len(sel.Index()) != 1 ||
		!types.Identical(info.TypeOf(selector.X), recv.Type()) {
		return nil
	}
	return selector.X
}

func emptyLocalDeclaration(stmt ast.Stmt) bool {
	decl, ok := stmt.(*ast.DeclStmt)
	if !ok {
		return false
	}
	group, ok := decl.Decl.(*ast.GenDecl)
	return ok && group.Tok == token.VAR && !slices.ContainsFunc(group.Specs, func(spec ast.Spec) bool {
		return len(spec.(*ast.ValueSpec).Values) != 0
	})
}

func linearEntry(src functionSource) bool {
	// 跳转可绕过同一函数中的定义。此处只跟踪词法顺序可证明的片段。
	valid := true
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.LabeledStmt:
			valid = false
		}
		return valid
	})
	return valid
}

func checkedErrorObject(src functionSource, guard *ast.IfStmt) types.Object {
	result := returningErrorGuard(src, guard)
	if result == nil || !stableVariable(src, result) {
		return nil
	}
	return result
}

func returningErrorGuard(src functionSource, guard *ast.IfStmt) *types.Var {
	cond, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	if _, ok := guard.Body.List[0].(*ast.ReturnStmt); !ok {
		return nil
	}
	result, ok := identObject(src, cond.X).(*types.Var)
	if !ok || !types.Identical(result.Type(), types.Universe.Lookup("error").Type()) ||
		identObject(src, cond.Y) != types.Universe.Lookup("nil") {
		return nil
	}
	return result
}

func sourceVariable(src functionSource, expr ast.Expr) *types.Var {
	for {
		switch e := ast.Unparen(expr).(type) {
		case *ast.SelectorExpr:
			expr = e.X
		default:
			v, _ := identObject(src, expr).(*types.Var)
			return v
		}
	}
}

func recordEscapedLocal(src functionSource, allowed map[*ast.UnaryExpr]bool, bad map[*types.Var]bool, node ast.Node, stack []ast.Node) bool {
	switch e := node.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND && !allowed[e] {
			bad[sourceVariable(src, e.X)] = true
		}
	case *ast.Ident:
		if slicesContainsFuncLit(stack) {
			v, _ := src.pkg.TypesInfo.Uses[e].(*types.Var)
			bad[v] = true
		}
	}
	return true
}

func slicesContainsFuncLit(stack []ast.Node) bool {
	for _, parent := range stack {
		if _, ok := parent.(*ast.FuncLit); ok {
			return true
		}
	}
	return false
}

func unescapedLocals(src functionSource, allowed map[*ast.UnaryExpr]bool) func(ast.Expr) types.Object {
	bad := make(map[*types.Var]bool)
	ast.PreorderStack(src.decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		return recordEscapedLocal(src, allowed, bad, node, stack)
	})
	return func(expr ast.Expr) types.Object {
		v, ok := identObject(src, expr).(*types.Var)
		if !ok || v.Pkg() != src.pkg.Types || v.Pos() <= src.decl.Pos() || v.Pos() >= src.decl.End() || bad[v] {
			return nil
		}
		return v
	}
}

func boundaryObject(root string, src functionSource, expr ast.Expr, kind, name string) BoundaryEntity {
	at := exprAnchor(root, src, expr)
	return BoundaryEntity{kind, name + "@" + at.File + ":" + strconv.Itoa(at.Line) + ":" + strconv.Itoa(at.Column), src.pkg.PkgPath}
}

func hasShortCircuit(stmt ast.Stmt) bool {
	found := false
	ast.Inspect(stmt, func(node ast.Node) bool {
		switch expr := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			found = expr.Op == token.LAND || expr.Op == token.LOR
		}
		return !found
	})
	return found
}

func visitEvaluatedCalls(node ast.Node, visit func(*ast.CallExpr)) {
	ast.Inspect(node, func(child ast.Node) bool {
		switch e := child.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			visitEvaluatedCalls(e.Fun, visit)
			for _, arg := range e.Args {
				visitEvaluatedCalls(arg, visit)
			}
			visit(e)
			return false
		}
		return true
	})
}

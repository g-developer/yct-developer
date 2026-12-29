package model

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

func BoundaryFunction(src FunctionSource) BoundaryEntity {
	return BoundaryEntity{FunctionKind(src.Fn), src.Fn.FullName(), src.Pkg.PkgPath}
}

func DirectCallIndex(calls []CallSource) map[*ast.CallExpr]CallSource {
	out := make(map[*ast.CallExpr]CallSource, len(calls))
	for _, call := range calls {
		if call.Fn != nil && (call.Kind == "direct" || call.Kind == "concrete_io") {
			out[call.Expr] = call
		}
	}
	return out
}

func ExprAnchor(root string, src FunctionSource, expr ast.Node) Anchor {
	return AnchorAt(root, src.Pkg.Fset, expr.Pos())
}

func PointerTo(t types.Type, pkg, name string) bool {
	if t == nil {
		return false
	}
	ptr, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return false
	}
	named := NamedType(ptr.Elem())
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg &&
		named.Obj().Pkg().Scope().Lookup(name) == named.Obj()
}

func MethodReceiver(call CallSource, pkg, name string) ast.Expr {
	if call.Fn == nil || call.Fn.Pkg().Path() != pkg {
		return nil
	}
	recv := call.Fn.Signature().Recv()
	if recv == nil || !PointerTo(recv.Type(), pkg, name) {
		return nil
	}
	selector, ok := ast.Unparen(call.Expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	info := call.Source.Pkg.TypesInfo
	sel := info.Selections[selector]
	if sel == nil || sel.Kind() != types.MethodVal || len(sel.Index()) != 1 ||
		!types.Identical(info.TypeOf(selector.X), recv.Type()) {
		return nil
	}
	return selector.X
}

func EmptyLocalDeclaration(stmt ast.Stmt) bool {
	decl, ok := stmt.(*ast.DeclStmt)
	if !ok {
		return false
	}
	group, ok := decl.Decl.(*ast.GenDecl)
	return ok && group.Tok == token.VAR && !slices.ContainsFunc(group.Specs, func(spec ast.Spec) bool {
		return len(spec.(*ast.ValueSpec).Values) != 0
	})
}

func LinearEntry(src FunctionSource) bool {
	// 跳转可绕过同一函数中的定义。此处只跟踪词法顺序可证明的片段。
	valid := true
	ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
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

func CheckedErrorObject(src FunctionSource, guard *ast.IfStmt) types.Object {
	result := ReturningErrorGuard(src, guard)
	if result == nil || !StableVariable(src, result) {
		return nil
	}
	return result
}

func ReturningErrorGuard(src FunctionSource, guard *ast.IfStmt) *types.Var {
	cond, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || guard.Else != nil || len(guard.Body.List) != 1 {
		return nil
	}
	if _, ok := guard.Body.List[0].(*ast.ReturnStmt); !ok {
		return nil
	}
	result, ok := IdentObject(src, cond.X).(*types.Var)
	if !ok || !types.Identical(result.Type(), types.Universe.Lookup("error").Type()) ||
		IdentObject(src, cond.Y) != types.Universe.Lookup("nil") {
		return nil
	}
	return result
}

func sourceVariable(src FunctionSource, expr ast.Expr) *types.Var {
	for {
		switch e := ast.Unparen(expr).(type) {
		case *ast.SelectorExpr:
			expr = e.X
		default:
			v, _ := IdentObject(src, expr).(*types.Var)
			return v
		}
	}
}

func recordEscapedLocal(src FunctionSource, allowed map[*ast.UnaryExpr]bool, bad map[*types.Var]bool, node ast.Node, stack []ast.Node) bool {
	switch e := node.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND && !allowed[e] {
			bad[sourceVariable(src, e.X)] = true
		}
	case *ast.Ident:
		if slicesContainsFuncLit(stack) {
			v, _ := src.Pkg.TypesInfo.Uses[e].(*types.Var)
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

func UnescapedLocals(src FunctionSource, allowed map[*ast.UnaryExpr]bool) func(ast.Expr) types.Object {
	bad := make(map[*types.Var]bool)
	ast.PreorderStack(src.Decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		return recordEscapedLocal(src, allowed, bad, node, stack)
	})
	return func(expr ast.Expr) types.Object {
		v, ok := IdentObject(src, expr).(*types.Var)
		if !ok || v.Pkg() != src.Pkg.Types || v.Pos() <= src.Decl.Pos() || v.Pos() >= src.Decl.End() || bad[v] {
			return nil
		}
		return v
	}
}

func BoundaryObject(root string, src FunctionSource, expr ast.Expr, kind, name string) BoundaryEntity {
	at := ExprAnchor(root, src, expr)
	return BoundaryEntity{kind, name + "@" + at.File + ":" + strconv.Itoa(at.Line) + ":" + strconv.Itoa(at.Column), src.Pkg.PkgPath}
}

func HasShortCircuit(stmt ast.Stmt) bool {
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

func VisitEvaluatedCalls(node ast.Node, visit func(*ast.CallExpr)) {
	ast.Inspect(node, func(child ast.Node) bool {
		switch e := child.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			VisitEvaluatedCalls(e.Fun, visit)
			for _, arg := range e.Args {
				VisitEvaluatedCalls(arg, visit)
			}
			visit(e)
			return false
		}
		return true
	})
}

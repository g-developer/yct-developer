package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

type ConcreteUse struct {
	Type        string `json:"type"`
	Declaration Anchor `json:"declaration"`
	Use         Anchor `json:"use"`
	Call        Call   `json:"-"`
}

func concreteUses(root string, calls []callSource, declarations map[*types.TypeName]Anchor, ports []Binding) []ConcreteUse {
	assembly := make(map[string]bool, len(ports))
	for _, port := range ports {
		assembly[port.Assembly.From] = true
	}
	var out []ConcreteUse
	for _, call := range calls {
		if use, ok := concreteUseFromCall(root, call, declarations, assembly); ok {
			out = append(out, use)
		}
	}
	return out
}

func concreteUseFromCall(root string, call callSource, declarations map[*types.TypeName]Anchor, assembly map[string]bool) (ConcreteUse, bool) {
	src := call.source
	if !eligibleConcreteUseCall(call, assembly) {
		return ConcreteUse{}, false
	}
	method, ok := ast.Unparen(call.expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return ConcreteUse{}, false
	}
	named, decl, use, ok := concreteMethodDeclAndPos(src, method, declarations)
	if !ok {
		return ConcreteUse{}, false
	}
	return ConcreteUse{typeID(named), decl, anchor(root, src.pkg.Fset, use), call.Call}, true
}

func eligibleConcreteUseCall(call callSource, assembly map[string]bool) bool {
	src := call.source
	return call.Kind == "direct" && call.Package != src.pkg.PkgPath && call.guard != nil &&
		src.pkg.Name != "main" && !assembly[call.From] && decisionInputGuard(src, call.guard)
}

func concreteMethodDeclAndPos(src functionSource, method *ast.SelectorExpr, declarations map[*types.TypeName]Anchor) (*types.Named, Anchor, token.Pos, bool) {
	selection := src.pkg.TypesInfo.Selections[method]
	if selection == nil || selection.Kind() != types.MethodVal || len(selection.Index()) != 1 {
		return nil, Anchor{}, token.NoPos, false
	}
	named := objectType(selection.Recv())
	if named == nil {
		return nil, Anchor{}, token.NoPos, false
	}
	decl, ok := declarations[named.Obj()]
	if !ok {
		return nil, Anchor{}, token.NoPos, false
	}
	use := concreteUseReceiverPos(src, method.X)
	return named, decl, use, use.IsValid()
}

func concreteUseReceiverPos(src functionSource, recvExpr ast.Expr) token.Pos {
	switch expr := ast.Unparen(recvExpr).(type) {
	case *ast.Ident:
		if param := inputParameter(src, expr); param != nil && stableVariable(src, param) {
			return param.Pos()
		}
	case *ast.SelectorExpr:
		if field := src.pkg.TypesInfo.Selections[expr]; field != nil && field.Kind() == types.FieldVal {
			return expr.Pos()
		}
	}
	return token.NoPos
}

func inputParameter(src functionSource, expr ast.Expr) *types.Var {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	params := src.fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if p := params.At(i); src.pkg.TypesInfo.Uses[id] == p {
			return p
		}
	}
	return nil
}

func decisionInputGuard(src functionSource, guard ast.Expr) bool {
	// 只采集直接判断稳定入参的分支。资源空值检查和 I/O 返回值不提供决策方角色证据。
	testedInput := func(expr ast.Expr) bool {
		param := inputParameter(src, expr)
		return param != nil && stableVariable(src, param)
	}
	switch expr := ast.Unparen(guard).(type) {
	case *ast.Ident:
		return testedInput(expr)
	case *ast.BinaryExpr:
		switch expr.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			info := src.pkg.TypesInfo
			return (info.Types[expr.X].Value != nil && testedInput(expr.Y)) ||
				(info.Types[expr.Y].Value != nil && testedInput(expr.X))
		}
	}
	return false
}

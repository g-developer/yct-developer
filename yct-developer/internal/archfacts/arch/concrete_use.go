package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func ConcreteUses(root string, calls []model.CallSource, declarations map[*types.TypeName]model.Anchor, ports []model.Binding) []model.ConcreteUse {
	assembly := make(map[string]bool, len(ports))
	for _, port := range ports {
		assembly[port.Assembly.From] = true
	}
	var out []model.ConcreteUse
	for _, call := range calls {
		if use, ok := concreteUseFromCall(root, call, declarations, assembly); ok {
			out = append(out, use)
		}
	}
	return out
}

func concreteUseFromCall(root string, call model.CallSource, declarations map[*types.TypeName]model.Anchor, assembly map[string]bool) (model.ConcreteUse, bool) {
	src := call.Source
	if !eligibleConcreteUseCall(call, assembly) {
		return model.ConcreteUse{}, false
	}
	method, ok := ast.Unparen(call.Expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return model.ConcreteUse{}, false
	}
	named, decl, use, ok := concreteMethodDeclAndPos(src, method, declarations)
	if !ok {
		return model.ConcreteUse{}, false
	}
	return model.ConcreteUse{Type: model.TypeID(named), Declaration: decl, Use: model.AnchorAt(root, src.Pkg.Fset, use), Call: call.Call}, true
}

func eligibleConcreteUseCall(call model.CallSource, assembly map[string]bool) bool {
	src := call.Source
	return call.Kind == "direct" && call.Package != src.Pkg.PkgPath && call.GuardExpr != nil &&
		src.Pkg.Name != "main" && !assembly[call.From] && decisionInputGuard(src, call.GuardExpr)
}

func concreteMethodDeclAndPos(src model.FunctionSource, method *ast.SelectorExpr, declarations map[*types.TypeName]model.Anchor) (*types.Named, model.Anchor, token.Pos, bool) {
	selection := src.Pkg.TypesInfo.Selections[method]
	if selection == nil || selection.Kind() != types.MethodVal || len(selection.Index()) != 1 {
		return nil, model.Anchor{}, token.NoPos, false
	}
	named := model.ObjectType(selection.Recv())
	if named == nil {
		return nil, model.Anchor{}, token.NoPos, false
	}
	decl, ok := declarations[named.Obj()]
	if !ok {
		return nil, model.Anchor{}, token.NoPos, false
	}
	use := concreteUseReceiverPos(src, method.X)
	return named, decl, use, use.IsValid()
}

func concreteUseReceiverPos(src model.FunctionSource, recvExpr ast.Expr) token.Pos {
	switch expr := ast.Unparen(recvExpr).(type) {
	case *ast.Ident:
		if param := inputParameter(src, expr); param != nil && model.StableVariable(src, param) {
			return param.Pos()
		}
	case *ast.SelectorExpr:
		if field := src.Pkg.TypesInfo.Selections[expr]; field != nil && field.Kind() == types.FieldVal {
			return expr.Pos()
		}
	}
	return token.NoPos
}

func inputParameter(src model.FunctionSource, expr ast.Expr) *types.Var {
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok {
		return nil
	}
	params := src.Fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if p := params.At(i); src.Pkg.TypesInfo.Uses[id] == p {
			return p
		}
	}
	return nil
}

func decisionInputGuard(src model.FunctionSource, guard ast.Expr) bool {
	// 只采集直接判断稳定入参的分支。资源空值检查和 I/O 返回值不提供决策方角色证据。
	testedInput := func(expr ast.Expr) bool {
		param := inputParameter(src, expr)
		return param != nil && model.StableVariable(src, param)
	}
	switch expr := ast.Unparen(guard).(type) {
	case *ast.Ident:
		return testedInput(expr)
	case *ast.BinaryExpr:
		switch expr.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			info := src.Pkg.TypesInfo
			return (info.Types[expr.X].Value != nil && testedInput(expr.Y)) ||
				(info.Types[expr.Y].Value != nil && testedInput(expr.X))
		}
	}
	return false
}

package arch

import (
	"go/ast"
	"go/constant"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

const (
	transactionBoundary = "arch.boundary.transaction_handle_to_domain"
	repositoryBoundary  = "arch.boundary.repository_impl_to_domain"
)

type txValue struct {
	object  model.BoundaryEntity
	begin   model.Anchor
	pending types.Object
	checked model.Anchor
}

type txRepository struct {
	object model.BoundaryEntity
	tx     txValue
	field  *types.Var
	at     model.Anchor
	init   model.Anchor
}

type fieldParameter struct {
	field *types.Var
	index int
	at    model.Anchor
}

func returnedFieldParameters(root string, src model.FunctionSource) []fieldParameter {
	lit := singleReturnedStructLit(src)
	if lit == nil {
		return nil
	}
	params := src.Fn.Signature().Params()
	var fields []fieldParameter
	for _, el := range lit.Elts {
		if fp, ok := matchReturnedFieldParam(root, src, params, el); ok {
			fields = append(fields, fp)
		}
	}
	return fields
}

func singleReturnedStructLit(src model.FunctionSource) *ast.CompositeLit {
	if src.Fn == nil || src.Fn.Signature().Results().Len() != 1 {
		return nil
	}
	result := src.Fn.Signature().Results().At(0).Type()
	owner := model.ObjectType(result)
	if owner == nil {
		return nil
	}
	return returnedStructLiteral(src, 0, result, owner)
}

func matchReturnedFieldParam(root string, src model.FunctionSource, params *types.Tuple, el ast.Expr) (fieldParameter, bool) {
	pair, ok := el.(*ast.KeyValueExpr)
	if !ok {
		return fieldParameter{}, false
	}
	field, ok := model.IdentObject(src, pair.Key).(*types.Var)
	param := inputParameter(src, pair.Value)
	if !ok || !field.IsField() || param == nil || !types.Identical(field.Type(), param.Type()) || !model.StableVariable(src, param) {
		return fieldParameter{}, false
	}
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == param {
			return fieldParameter{field.Origin(), i, model.ExprAnchor(root, src, pair)}, true
		}
	}
	return fieldParameter{}, false
}

type portUse struct {
	call      model.CallSource
	iface     *types.Named
	at        model.Anchor
	reachable bool
}

func reachablePortCalls(src model.FunctionSource) map[*ast.CallExpr]bool {
	calls := make(map[*ast.CallExpr]bool)
	if !model.LinearEntry(src) {
		return calls
	}
	var walk func(ast.Node) bool
	walk = func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BlockStmt:
			for _, stmt := range model.StatementsThroughReturn(node.List) {
				ast.Inspect(stmt, walk)
			}
			return false
		case *ast.IfStmt:
			return walkConstBranch(src, node, walk)
		case *ast.CallExpr:
			calls[node] = true
		}
		return true
	}
	ast.Inspect(src.Decl.Body, walk)
	return calls
}

func walkConstBranch(src model.FunctionSource, node *ast.IfStmt, walk func(ast.Node) bool) bool {
	value := src.Pkg.TypesInfo.Types[node.Cond].Value
	if value == nil || value.Kind() != constant.Bool {
		return true
	}
	if node.Init != nil {
		ast.Inspect(node.Init, walk)
	}
	if constant.BoolVal(value) {
		ast.Inspect(node.Body, walk)
	} else if node.Else != nil {
		ast.Inspect(node.Else, walk)
	}
	return false
}

func localPortUses(root string, calls []model.CallSource, declarations map[*types.TypeName]model.Anchor, coverage map[string]model.CoverageState) map[*types.Package][]portUse {
	out := make(map[*types.Package][]portUse)
	reachable := make(map[*ast.FuncDecl]map[*ast.CallExpr]bool)
	for _, call := range calls {
		if call.Kind != "interface" || call.Fn == nil {
			continue
		}
		use, _, ok := interfaceConsumerCall(root, call, coverage)
		if !ok || use.UnknownReason != "" || use.UnknownReceiver || use.ConsumerModule != use.InterfaceModule {
			continue
		}
		sel := ast.Unparen(call.Expr.Fun).(*ast.SelectorExpr)
		iface := model.NamedType(call.Source.Pkg.TypesInfo.Selections[sel].Recv())
		if at := declarations[iface.Obj()]; at.File != "" {
			pkg := call.Source.Pkg.Types
			observed, ok := reachable[call.Source.Decl]
			if !ok {
				observed = reachablePortCalls(call.Source)
				reachable[call.Source.Decl] = observed
			}
			out[pkg] = append(out[pkg], portUse{call, iface, at, observed[call.Expr]})
		}
	}
	return out
}

type txMethod struct {
	field *types.Var
	io    model.Anchor
}

var sqlTxExecMethodNames = map[string]bool{
	"Exec":            true,
	"ExecContext":     true,
	"Query":           true,
	"QueryContext":    true,
	"QueryRow":        true,
	"QueryRowContext": true,
	"Prepare":         true,
	"PrepareContext":  true,
}

func txMethodIO(calls []model.CallSource) map[*types.Func][]txMethod {
	out := make(map[*types.Func][]txMethod)
	for _, call := range calls {
		field, ok := txMethodFieldForCall(call)
		if !ok {
			continue
		}
		if entryMatchesTxCall(call.Source, call.Expr) {
			out[call.Source.Fn] = append(out[call.Source.Fn], txMethod{field.Origin(), call.At})
		}
	}
	return out
}

func txMethodFieldForCall(call model.CallSource) (*types.Var, bool) {
	if call.Fn == nil || !sqlTxExecMethodNames[call.Fn.Name()] {
		return nil, false
	}
	recv := model.MethodReceiver(call, "database/sql", "Tx")
	src := call.Source
	if recv == nil {
		return nil, false
	}
	field, ok := ast.Unparen(recv).(*ast.SelectorExpr)
	if !ok || src.Fn.Signature().Recv() == nil || model.IdentObject(src, field.X) != src.Fn.Signature().Recv() {
		return nil, false
	}
	selection := src.Pkg.TypesInfo.Selections[field]
	if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
		return nil, false
	}
	v, ok := selection.Obj().(*types.Var)
	return v, ok
}

func entryMatchesTxCall(src model.FunctionSource, expr *ast.CallExpr) bool {
	for _, stmt := range src.Decl.Body.List {
		if model.EmptyLocalDeclaration(stmt) {
			continue
		}
		results := stmtDirectExprs(stmt)
		return len(results) == 1 && ast.Unparen(results[0]) == expr
	}
	return false
}

func stmtDirectExprs(stmt ast.Stmt) []ast.Expr {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		return s.Rhs
	case *ast.ReturnStmt:
		return s.Results
	case *ast.ExprStmt:
		return []ast.Expr{s.X}
	}
	return nil
}

package archfacts

import (
	"go/ast"
	"go/constant"
	"go/types"
)

const (
	transactionBoundary = "arch.boundary.transaction_handle_to_domain"
	repositoryBoundary  = "arch.boundary.repository_impl_to_domain"
)

type txValue struct {
	object  BoundaryEntity
	begin   Anchor
	pending types.Object
	checked Anchor
}

type txRepository struct {
	object BoundaryEntity
	tx     txValue
	field  *types.Var
	at     Anchor
	init   Anchor
}

type fieldParameter struct {
	field *types.Var
	index int
	at    Anchor
}

func returnedFieldParameters(root string, src functionSource) []fieldParameter {
	lit := singleReturnedStructLit(src)
	if lit == nil {
		return nil
	}
	params := src.fn.Signature().Params()
	var fields []fieldParameter
	for _, el := range lit.Elts {
		if fp, ok := matchReturnedFieldParam(root, src, params, el); ok {
			fields = append(fields, fp)
		}
	}
	return fields
}

func singleReturnedStructLit(src functionSource) *ast.CompositeLit {
	if src.fn == nil || src.fn.Signature().Results().Len() != 1 {
		return nil
	}
	result := src.fn.Signature().Results().At(0).Type()
	owner := objectType(result)
	if owner == nil {
		return nil
	}
	return returnedStructLiteral(src, 0, result, owner)
}

func matchReturnedFieldParam(root string, src functionSource, params *types.Tuple, el ast.Expr) (fieldParameter, bool) {
	pair, ok := el.(*ast.KeyValueExpr)
	if !ok {
		return fieldParameter{}, false
	}
	field, ok := identObject(src, pair.Key).(*types.Var)
	param := inputParameter(src, pair.Value)
	if !ok || !field.IsField() || param == nil || !types.Identical(field.Type(), param.Type()) || !stableVariable(src, param) {
		return fieldParameter{}, false
	}
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == param {
			return fieldParameter{field.Origin(), i, exprAnchor(root, src, pair)}, true
		}
	}
	return fieldParameter{}, false
}

type portUse struct {
	call      callSource
	iface     *types.Named
	at        Anchor
	reachable bool
}

func reachablePortCalls(src functionSource) map[*ast.CallExpr]bool {
	calls := make(map[*ast.CallExpr]bool)
	if !linearEntry(src) {
		return calls
	}
	var walk func(ast.Node) bool
	walk = func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BlockStmt:
			for _, stmt := range statementsThroughReturn(node.List) {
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
	ast.Inspect(src.decl.Body, walk)
	return calls
}

func walkConstBranch(src functionSource, node *ast.IfStmt, walk func(ast.Node) bool) bool {
	value := src.pkg.TypesInfo.Types[node.Cond].Value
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

func statementsThroughReturn(stmts []ast.Stmt) []ast.Stmt {
	for i, stmt := range stmts {
		if _, returns := stmt.(*ast.ReturnStmt); returns {
			return stmts[:i+1]
		}
	}
	return stmts
}

func localPortUses(root string, calls []callSource, declarations map[*types.TypeName]Anchor, coverage map[string]CoverageState) map[*types.Package][]portUse {
	out := make(map[*types.Package][]portUse)
	reachable := make(map[*ast.FuncDecl]map[*ast.CallExpr]bool)
	for _, call := range calls {
		if call.Kind != "interface" || call.fn == nil {
			continue
		}
		use, _, ok := interfaceConsumerCall(root, call, coverage)
		if !ok || use.UnknownReason != "" || use.UnknownReceiver || use.ConsumerModule != use.InterfaceModule {
			continue
		}
		sel := ast.Unparen(call.expr.Fun).(*ast.SelectorExpr)
		iface := namedType(call.source.pkg.TypesInfo.Selections[sel].Recv())
		if at := declarations[iface.Obj()]; at.File != "" {
			pkg := call.source.pkg.Types
			observed, ok := reachable[call.source.decl]
			if !ok {
				observed = reachablePortCalls(call.source)
				reachable[call.source.decl] = observed
			}
			out[pkg] = append(out[pkg], portUse{call, iface, at, observed[call.expr]})
		}
	}
	return out
}

type txMethod struct {
	field *types.Var
	io    Anchor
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

func txMethodIO(calls []callSource) map[*types.Func][]txMethod {
	out := make(map[*types.Func][]txMethod)
	for _, call := range calls {
		field, ok := txMethodFieldForCall(call)
		if !ok {
			continue
		}
		if entryMatchesTxCall(call.source, call.expr) {
			out[call.source.fn] = append(out[call.source.fn], txMethod{field.Origin(), call.At})
		}
	}
	return out
}

func txMethodFieldForCall(call callSource) (*types.Var, bool) {
	if call.fn == nil || !sqlTxExecMethodNames[call.fn.Name()] {
		return nil, false
	}
	recv := methodReceiver(call, "database/sql", "Tx")
	src := call.source
	if recv == nil {
		return nil, false
	}
	field, ok := ast.Unparen(recv).(*ast.SelectorExpr)
	if !ok || src.fn.Signature().Recv() == nil || identObject(src, field.X) != src.fn.Signature().Recv() {
		return nil, false
	}
	selection := src.pkg.TypesInfo.Selections[field]
	if selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 {
		return nil, false
	}
	v, ok := selection.Obj().(*types.Var)
	return v, ok
}

func entryMatchesTxCall(src functionSource, expr *ast.CallExpr) bool {
	for _, stmt := range src.decl.Body.List {
		if emptyLocalDeclaration(stmt) {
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

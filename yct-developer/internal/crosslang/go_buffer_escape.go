package crosslang

import (
	"go/ast"
	"go/token"
)

func isNewBytesBufferCall(expr ast.Expr) *ast.CallExpr {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil
	}
	if fnID, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && fnID.Name == "new" && isSelectorType(call.Args[0], "bytes", "Buffer") {
		return call
	}
	return nil
}

func isBufBytesCall(expr ast.Expr, bufName string) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Bytes" {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && id.Name == bufName
}

func compositeRetainsBufBacking(e *ast.CompositeLit, bufName string, aliases map[string]bool) bool {
	for _, elt := range e.Elts {
		val := elt
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			val = kv.Value
		}
		if exprRetainsBufBacking(val, bufName, aliases) {
			return true
		}
	}
	return false
}

func exprRetainsBufBacking(expr ast.Expr, bufName string, aliases map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return aliases[e.Name]
	case *ast.SliceExpr:
		return exprRetainsBufBacking(e.X, bufName, aliases)
	case *ast.UnaryExpr:
		return exprRetainsBufBacking(e.X, bufName, aliases)
	default:
		return exprCallOrLitRetainsBuf(e, bufName, aliases)
	}
}

func exprCallOrLitRetainsBuf(e ast.Expr, bufName string, aliases map[string]bool) bool {
	if call, ok := e.(*ast.CallExpr); ok {
		return isBufBytesCall(call, bufName)
	}
	if lit, ok := e.(*ast.CompositeLit); ok {
		return compositeRetainsBufBacking(lit, bufName, aliases)
	}
	return false
}

func collectLoopHeaderVars(loop ast.Stmt) map[string]bool {
	loopLocalVars := make(map[string]bool)
	if lp, ok := loop.(*ast.RangeStmt); ok && lp.Tok == token.DEFINE {
		for _, expr := range []ast.Expr{lp.Key, lp.Value} {
			if id, ok := expr.(*ast.Ident); ok && id.Name != "_" {
				loopLocalVars[id.Name] = true
			}
		}
		return loopLocalVars
	}
	if lp, ok := loop.(*ast.ForStmt); ok {
		if as, ok := lp.Init.(*ast.AssignStmt); ok && as.Tok == token.DEFINE {
			recordDefineLHSNames(as, loopLocalVars)
		}
	}
	return loopLocalVars
}

func recordBufVarInit(name string, rhs ast.Expr, bufVarNodes map[string][]ast.Node) {
	if lit := unwrapCompositeLit(rhs); lit != nil && isSelectorType(lit.Type, "bytes", "Buffer") {
		bufVarNodes[name] = append(bufVarNodes[name], lit)
	} else if call := isNewBytesBufferCall(rhs); call != nil {
		bufVarNodes[name] = append(bufVarNodes[name], call)
	}
}

func recordBufValueSpec(vs *ast.ValueSpec, loopLocalVars map[string]bool, bufVarNodes map[string][]ast.Node) {
	for i, nm := range vs.Names {
		if nm.Name == "_" {
			continue
		}
		loopLocalVars[nm.Name] = true
		if isSelectorType(vs.Type, "bytes", "Buffer") {
			bufVarNodes[nm.Name] = append(bufVarNodes[nm.Name], vs)
		}
		if i < len(vs.Values) {
			recordBufVarInit(nm.Name, vs.Values[i], bufVarNodes)
		}
	}
}

func collectBodyBufVarDecls(x *ast.GenDecl, loopLocalVars map[string]bool, bufVarNodes map[string][]ast.Node) {
	if x.Tok != token.VAR {
		return
	}
	for _, sp := range x.Specs {
		if vs, ok := sp.(*ast.ValueSpec); ok {
			recordBufValueSpec(vs, loopLocalVars, bufVarNodes)
		}
	}
}

func collectBodyBufAssignDecls(x *ast.AssignStmt, loopLocalVars map[string]bool, bufVarNodes map[string][]ast.Node) {
	if x.Tok == token.DEFINE {
		recordDefineLHSNames(x, loopLocalVars)
	}
	if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
		return
	}
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			continue
		}
		if id, ok := ast.Unparen(x.Lhs[i]).(*ast.Ident); ok && id.Name != "_" {
			recordBufVarInit(id.Name, rhs, bufVarNodes)
		}
	}
}

// findEscapingBufferNodes identifies loop-local bytes.Buffer declarations whose `.Bytes()` slice
// is retained without copying (e.g. stored in a struct field, map/slice element, outer variable,
// returned, or appended as a slice element), where hoisting and calling Reset() would corrupt data.
func findEscapingBufferNodes(loop ast.Stmt, body *ast.BlockStmt) map[ast.Node]bool {
	escaping := make(map[ast.Node]bool)
	if body == nil {
		return escaping
	}
	loopLocalVars := collectLoopHeaderVars(loop)
	bufVarNodes := make(map[string][]ast.Node)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit, *ast.ForStmt, *ast.RangeStmt:
			return false
		case *ast.GenDecl:
			collectBodyBufVarDecls(x, loopLocalVars, bufVarNodes)
		case *ast.AssignStmt:
			collectBodyBufAssignDecls(x, loopLocalVars, bufVarNodes)
		}
		return true
	})
	for bufName, nodes := range bufVarNodes {
		if bufferBackingEscapes(body, bufName, loopLocalVars) {
			for _, nd := range nodes {
				escaping[nd] = true
			}
		}
	}
	return escaping
}

func stepBufAliasAssign(lhs, rhs ast.Expr, bufName string, loopLocalVars, aliases map[string]bool) bool {
	id, ok := ast.Unparen(lhs).(*ast.Ident)
	if !ok || !loopLocalVars[id.Name] || aliases[id.Name] || !exprRetainsBufBacking(rhs, bufName, aliases) {
		return false
	}
	aliases[id.Name] = true
	return true
}

func stepBufAliasNode(n ast.Node, bufName string, loopLocalVars, aliases map[string]bool) bool {
	changed := false
	if x, ok := n.(*ast.AssignStmt); ok {
		for i, rhs := range x.Rhs {
			if i < len(x.Lhs) && stepBufAliasAssign(x.Lhs[i], rhs, bufName, loopLocalVars, aliases) {
				changed = true
			}
		}
		return changed
	}
	if x, ok := n.(*ast.ValueSpec); ok {
		for i, rhs := range x.Values {
			if i < len(x.Names) && stepBufAliasAssign(x.Names[i], rhs, bufName, loopLocalVars, aliases) {
				changed = true
			}
		}
	}
	return changed
}

func propagateBufAliases(body *ast.BlockStmt, bufName string, loopLocalVars map[string]bool) map[string]bool {
	aliases := make(map[string]bool)
	changed := true
	for changed {
		changed = false
		ast.Inspect(body, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			if stepBufAliasNode(n, bufName, loopLocalVars, aliases) {
				changed = true
			}
			return true
		})
	}
	return aliases
}

func assignRetainsBufEscape(x *ast.AssignStmt, bufName string, loopLocalVars, aliases map[string]bool) bool {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) || !exprRetainsBufBacking(rhs, bufName, aliases) {
			continue
		}
		switch lhs := ast.Unparen(x.Lhs[i]).(type) {
		case *ast.SelectorExpr, *ast.IndexExpr, *ast.StarExpr:
			return true
		case *ast.Ident:
			if lhs.Name != "_" && !loopLocalVars[lhs.Name] {
				return true
			}
		}
	}
	return false
}

func exprSliceRetainsBuf(exprs []ast.Expr, bufName string, aliases map[string]bool) bool {
	for _, e := range exprs {
		if exprRetainsBufBacking(e, bufName, aliases) {
			return true
		}
	}
	return false
}

func compositeUnkeyedRetainsBuf(elts []ast.Expr, bufName string, aliases map[string]bool) bool {
	for _, elt := range elts {
		if _, isKV := elt.(*ast.KeyValueExpr); !isKV && exprRetainsBufBacking(elt, bufName, aliases) {
			return true
		}
	}
	return false
}

func callOrLitEscapesBuf(n ast.Node, bufName string, aliases map[string]bool) bool {
	switch x := n.(type) {
	case *ast.KeyValueExpr:
		return exprRetainsBufBacking(x.Value, bufName, aliases)
	case *ast.CompositeLit:
		return compositeUnkeyedRetainsBuf(x.Elts, bufName, aliases)
	case *ast.ReturnStmt:
		return exprSliceRetainsBuf(x.Results, bufName, aliases)
	case *ast.SendStmt:
		return exprRetainsBufBacking(x.Value, bufName, aliases)
	}
	if call, ok := n.(*ast.CallExpr); ok {
		if fnID, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && fnID.Name == "append" && !call.Ellipsis.IsValid() && len(call.Args) >= 2 {
			return exprSliceRetainsBuf(call.Args[1:], bufName, aliases)
		}
	}
	return false
}

func bufferBackingEscapes(body *ast.BlockStmt, bufName string, loopLocalVars map[string]bool) bool {
	aliases := propagateBufAliases(body, bufName, loopLocalVars)
	bufEscapes := false
	ast.Inspect(body, func(n ast.Node) bool {
		if bufEscapes {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if as, ok := n.(*ast.AssignStmt); ok {
			if assignRetainsBufEscape(as, bufName, loopLocalVars, aliases) {
				bufEscapes = true
				return false
			}
			return true
		}
		if callOrLitEscapesBuf(n, bufName, aliases) {
			bufEscapes = true
			return false
		}
		return true
	})
	return bufEscapes
}

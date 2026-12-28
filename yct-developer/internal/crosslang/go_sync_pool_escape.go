package crosslang

import (
	"go/ast"
	"go/token"
)

func collectDeferredPoolCalls(body *ast.BlockStmt) map[*ast.CallExpr]bool {
	deferred := make(map[*ast.CallExpr]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		ds, ok := n.(*ast.DeferStmt)
		if !ok || ds.Call == nil {
			return true
		}
		deferred[ds.Call] = true
		lit, ok := ast.Unparen(ds.Call.Fun).(*ast.FuncLit)
		if !ok || lit.Body == nil {
			return true
		}
		ast.Inspect(lit.Body, func(inner ast.Node) bool {
			if c, ok := inner.(*ast.CallExpr); ok {
				if sel, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "Put" {
					deferred[c] = true
				}
			}
			return true
		})
		return true
	})
	return deferred
}

func extractPoolGetReceiver(rhs ast.Expr) (ast.Expr, token.Pos, bool) {
	call := ast.Unparen(rhs)
	if ta, ok := call.(*ast.TypeAssertExpr); ok {
		call = ast.Unparen(ta.X)
	}
	get, ok := call.(*ast.CallExpr)
	if !ok || len(get.Args) != 0 {
		return nil, token.NoPos, false
	}
	sel, ok := ast.Unparen(get.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Get" {
		return nil, token.NoPos, false
	}
	return sel.X, get.Pos(), true
}

func checkSameBlockDoublePut(tr *syncPoolTracker, body *ast.BlockStmt) {
	seenPut := map[*syncPoolLifecycle]bool{}
	for _, stmt := range body.List {
		es, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := es.X.(*ast.CallExpr)
		if !ok || tr.deferredCalls[call] || len(call.Args) != 1 {
			continue
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		p := tr.ensurePoolExpr(sel.X)
		if p == nil {
			continue
		}
		if sel.Sel.Name == "Put" {
			if seenPut[p] {
				p.flags |= syncPoolDoublePut | syncPoolUsedAfter
				p.usePos = call.Pos()
			}
			seenPut[p] = true
		} else if sel.Sel.Name == "Get" {
			seenPut[p] = false
		}
	}
}

func poolBytesCallRecv(expr ast.Expr) *ast.Object {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Bytes" {
		return nil
	}
	recvID, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok {
		return nil
	}
	return recvID.Obj
}

func extractPoolBytesAssignAlias(objectToPool map[*ast.Object]*syncPoolLifecycle, as *ast.AssignStmt) (*ast.Object, *syncPoolLifecycle) {
	if len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return nil, nil
	}
	lhsID, ok := ast.Unparen(as.Lhs[0]).(*ast.Ident)
	if !ok || lhsID.Obj == nil {
		return nil, nil
	}
	recvObj := poolBytesCallRecv(as.Rhs[0])
	if recvObj == nil {
		return nil, nil
	}
	p := objectToPool[recvObj]
	if p == nil || (p.flags&syncPoolPut) == 0 {
		return nil, nil
	}
	return lhsID.Obj, p
}

func collectPoolBytesAliases(objectToPool map[*ast.Object]*syncPoolLifecycle, body *ast.BlockStmt) map[*ast.Object]*syncPoolLifecycle {
	aliases := map[*ast.Object]*syncPoolLifecycle{}
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			if obj, p := extractPoolBytesAssignAlias(objectToPool, as); obj != nil {
				aliases[obj] = p
			}
		}
		return true
	})
	return aliases
}

func checkAsyncPoolCapture(objectToPool map[*ast.Object]*syncPoolLifecycle, gs *ast.GoStmt) {
	if gs == nil || gs.Call == nil {
		return
	}
	ast.Inspect(gs.Call, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || id.Obj == nil {
			return true
		}
		if p := objectToPool[id.Obj]; p != nil && (p.flags&syncPoolDeferredPut) != 0 {
			p.flags |= syncPoolAsyncCapture | syncPoolUsedAfter
			p.usePos = gs.Pos()
			return false
		}
		return true
	})
}

func checkPoolBytesAndAsyncEscape(objectToPool map[*ast.Object]*syncPoolLifecycle, body *ast.BlockStmt) {
	aliases := collectPoolBytesAliases(objectToPool, body)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if id, ok := ast.Unparen(r).(*ast.Ident); ok && id.Obj != nil {
					if p := aliases[id.Obj]; p != nil {
						p.flags |= syncPoolUsedAfter
						p.usePos = x.Pos()
					}
				}
			}
		case *ast.GoStmt:
			checkAsyncPoolCapture(objectToPool, x)
		}
		return true
	})
}

package goflow

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func resolveValByFieldPath(v ownershipVal, fp string, st *ownershipState) ownershipVal {
	if fp == "" {
		return v
	}
	for _, seg := range strings.Split(fp, ".") {
		if v.cell == nil {
			return ownershipVal{}
		}
		v = st.cells[v.cell].fields[seg]
	}
	return v
}

func (c *ownershipAnalysisCtx) markClosed(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.Closed = true
		if out.ClosePos == 0 {
			out.ClosePos = pos
		}
	}
}

func (c *ownershipAnalysisCtx) markErrChecked(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.ErrChecked = true
		if out.ErrCheckPos == 0 {
			out.ErrCheckPos = pos
		}
	}
}

func (c *ownershipAnalysisCtx) markBounded(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.Bounded = true
		out.DrainPos = pos
	}
}

func (c *ownershipAnalysisCtx) markReturned(v ownershipVal, st *ownershipState, seen map[*ownershipCell]bool) {
	if v.resPos != 0 {
		if out := c.outcomes[v.resPos]; out != nil {
			out.Returned = true
		}
	}
	if v.cell == nil || seen[v.cell] {
		return
	}
	seen[v.cell] = true
	for _, fv := range st.cells[v.cell].fields {
		c.markReturned(fv, st, seen)
	}
}

func (c *ownershipAnalysisCtx) applyHelperRecv(sel *ast.SelectorExpr, pos token.Pos, st *ownershipState) {
	if sel == nil || sel.Sel == nil {
		return
	}
	recvVal := c.evalExpr(sel.X, st)
	if recvVal.cell == nil || recvVal.cellType == "" {
		return
	}
	key := recvVal.cellType + "." + sel.Sel.Name
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.ClosesParamFields) {
		c.markClosed(resolveValByFieldPath(recvVal, fp, st), pos)
	}
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.ErrChecksParamFields) {
		c.markErrChecked(resolveValByFieldPath(recvVal, fp, st), pos)
	}
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.BoundedParamFields) {
		c.markBounded(resolveValByFieldPath(recvVal, fp, st), pos)
	}
}

func (c *ownershipAnalysisCtx) inspectCall(call *ast.CallExpr, st *ownershipState) {
	if call == nil {
		return
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "Close" {
			c.markClosed(c.evalExpr(sel.X, st), call.Pos())
		} else if sel.Sel.Name == "Err" {
			c.markErrChecked(c.evalExpr(sel.X, st), call.Pos())
		}
		c.applyHelperRecv(sel, call.Pos(), st)
	}
	if c.helpers.IsBoundedDrain != nil && c.helpers.IsBoundedDrain(call) {
		for _, arg := range call.Args {
			ast.Inspect(arg, func(sub ast.Node) bool {
				if expr, ok := sub.(ast.Expr); ok {
					c.markBounded(c.evalExpr(expr, st), call.Pos())
				}
				return true
			})
		}
	}
	callee := astcore.ExprName(call.Fun)
	if c.helpers.IsRowsCollector != nil && c.helpers.IsRowsCollector(callee) {
		for _, arg := range call.Args {
			v := c.evalExpr(arg, st)
			c.markClosed(v, call.Pos())
			c.markErrChecked(v, call.Pos())
		}
	}
	args := make([]ownershipVal, len(call.Args))
	for i, arg := range call.Args {
		args[i] = c.evalExpr(arg, st)
	}
	c.applyHelperArgs(callee, args, call.Pos(), st)
	if v := c.evalExpr(call.Fun, st); v.fnLit != nil {
		c.walkIsolatedFuncLit(v.fnLit, st)
	}
	for _, arg := range call.Args {
		switch a := ast.Unparen(arg).(type) {
		case *ast.CallExpr:
			c.inspectCall(a, st)
		case *ast.FuncLit:
			// Inspect callback closure body with callable fnLit bindings only, keeping outer resources isolated.
			c.walkIsolatedFuncLit(a, st.cloneForCallback())
		}
	}
}

func (c *ownershipAnalysisCtx) walkIsolatedFuncLit(fl *ast.FuncLit, cbSt *ownershipState) {
	if fl == nil || fl.Body == nil || cbSt == nil || c.activeFuncLits[fl] {
		return
	}
	if c.activeFuncLits == nil {
		c.activeFuncLits = make(map[*ast.FuncLit]bool)
	}
	c.activeFuncLits[fl] = true
	outerDeferred := c.deferred
	c.deferred = nil
	defer func() {
		c.deferred = outerDeferred
		delete(c.activeFuncLits, fl)
	}()
	_, stops := c.walkBlock(fl.Body, cbSt)
	if !stops {
		c.applyDeferred(cbSt)
	}
}

func (c *ownershipAnalysisCtx) applyHelperArgs(callee string, args []ownershipVal, pos token.Pos, st *ownershipState) {
	for argIdx, argVal := range args {
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.ClosesParamFields) {
			c.markClosed(resolveValByFieldPath(argVal, fp, st), pos)
		}
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.ErrChecksParamFields) {
			c.markErrChecked(resolveValByFieldPath(argVal, fp, st), pos)
		}
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.BoundedParamFields) {
			c.markBounded(resolveValByFieldPath(argVal, fp, st), pos)
		}
	}
}

func (c *ownershipAnalysisCtx) handleDeferStmt(ds *ast.DeferStmt, st *ownershipState) {
	if ds == nil || ds.Call == nil {
		return
	}
	call := ds.Call
	if v := c.evalExpr(call.Fun, st); v.fnLit != nil {
		c.deferred = append(c.deferred, deferredOwnershipAction{kind: "closure", fnLit: v.fnLit, callPos: call.Pos()})
		return
	}
	// Direct receiver close/err/drain evaluates its receiver and args at the defer statement,
	// whereas a wrapper method call (defer w.Close()) evaluates w at defer and reads fields at return.
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && (sel.Sel.Name == "Close" || sel.Sel.Name == "Err") {
		recvVal := c.evalExpr(sel.X, st)
		if recvVal.cell != nil && recvVal.cellType != "" {
			key := recvVal.cellType + "." + sel.Sel.Name
			if len(matchingParamFieldPaths(key, -1, c.helpers.ClosesParamFields)) > 0 ||
				len(matchingParamFieldPaths(key, -1, c.helpers.ErrChecksParamFields)) > 0 {
				c.deferred = append(c.deferred, deferredOwnershipAction{kind: "recv", callee: key, args: []ownershipVal{recvVal}, callPos: call.Pos()})
				return
			}
		}
		c.inspectCall(call, st)
		return
	}
	if c.helpers.IsBoundedDrain != nil && c.helpers.IsBoundedDrain(call) {
		c.inspectCall(call, st)
		return
	}
	callee := astcore.ExprName(call.Fun)
	args := make([]ownershipVal, len(call.Args))
	for i, arg := range call.Args {
		args[i] = c.evalExpr(arg, st)
	}
	c.deferred = append(c.deferred, deferredOwnershipAction{kind: "helper", callee: callee, args: args, callPos: call.Pos()})
}

func (c *ownershipAnalysisCtx) applyDeferred(st *ownershipState) {
	for i := len(c.deferred) - 1; i >= 0; i-- {
		d := c.deferred[i]
		if d.kind == "closure" && d.fnLit != nil {
			c.walkBlock(d.fnLit.Body, st)
			continue
		}
		if d.kind == "recv" && len(d.args) == 1 {
			for fp := range matchingParamFieldPaths(d.callee, -1, c.helpers.ClosesParamFields) {
				c.markClosed(resolveValByFieldPath(d.args[0], fp, st), d.callPos)
			}
			for fp := range matchingParamFieldPaths(d.callee, -1, c.helpers.ErrChecksParamFields) {
				c.markErrChecked(resolveValByFieldPath(d.args[0], fp, st), d.callPos)
			}
			continue
		}
		c.applyHelperArgs(d.callee, d.args, d.callPos, st)
	}
}

func (c *ownershipAnalysisCtx) inspectExprCalls(e ast.Expr, st *ownershipState) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(sub ast.Node) bool {
		if _, isFn := sub.(*ast.FuncLit); isFn {
			return false
		}
		if call, ok := sub.(*ast.CallExpr); ok {
			c.inspectCall(call, st)
			return false
		}
		return true
	})
}

func (c *ownershipAnalysisCtx) stepAssign(x *ast.AssignStmt, st *ownershipState) {
	if _, isOrigin := c.originsByPos[x.Pos()]; isOrigin && len(x.Lhs) > 0 {
		for _, rhs := range x.Rhs {
			if call, ok := ast.Unparen(rhs).(*ast.CallExpr); ok {
				c.inspectCall(call, st)
			}
		}
		c.assignExpr(x.Lhs[0], ownershipVal{resPos: x.Pos()}, st)
		return
	}
	rhsVals := make([]ownershipVal, len(x.Rhs))
	for i, rhs := range x.Rhs {
		c.inspectExprCalls(rhs, st)
		rhsVals[i] = c.evalExpr(rhs, st)
	}
	for i, lhs := range x.Lhs {
		var val ownershipVal
		if i < len(rhsVals) {
			val = rhsVals[i]
		}
		c.assignExpr(lhs, val, st)
	}
}

func (c *ownershipAnalysisCtx) stepDeclStmt(x *ast.DeclStmt, st *ownershipState) {
	gd, ok := x.Decl.(*ast.GenDecl)
	if !ok || (gd.Tok != token.VAR && gd.Tok != token.CONST) {
		return
	}
	for _, spec := range gd.Specs {
		vs, okVS := spec.(*ast.ValueSpec)
		if !okVS {
			continue
		}
		for i, nm := range vs.Names {
			if nm == nil || nm.Name == "_" {
				continue
			}
			if i < len(vs.Values) {
				c.inspectExprCalls(vs.Values[i], st)
				c.assignExpr(nm, c.evalExpr(vs.Values[i], st), st)
			} else if vs.Type != nil {
				_, isPtr := ast.Unparen(vs.Type).(*ast.StarExpr)
				c.ensureIdentCell(nm, st, isPtr)
			}
		}
	}
}

func (c *ownershipAnalysisCtx) stepIfStmt(x *ast.IfStmt, st *ownershipState) bool {
	if x.Init != nil {
		c.stepStmt(x.Init, st)
	}
	c.inspectExprCalls(x.Cond, st)
	savedDeferred := len(c.deferred)
	thenSt := st.clone()
	elseSt := st.clone()
	_, thenStops := c.walkBlock(x.Body, thenSt)
	c.deferred = c.deferred[:savedDeferred]
	elseStops := false
	if x.Else != nil {
		_, elseStops = c.walkStmtAsBlock(x.Else, elseSt)
		c.deferred = c.deferred[:savedDeferred]
	}
	switch {
	case thenStops && !elseStops:
		*st = *elseSt
	case elseStops && !thenStops:
		*st = *thenSt
	default:
		*st = *thenSt
	}
	return thenStops && elseStops
}

func (c *ownershipAnalysisCtx) walkStmtAsBlock(stmt ast.Stmt, st *ownershipState) (ownershipVal, bool) {
	if bs, ok := stmt.(*ast.BlockStmt); ok {
		return c.walkBlock(bs, st)
	}
	return c.walkBlock(&ast.BlockStmt{List: []ast.Stmt{stmt}}, st)
}

func (c *ownershipAnalysisCtx) stepBranchStmt(stmt ast.Stmt, st *ownershipState) (handled, stops bool) {
	switch x := stmt.(type) {
	case *ast.IfStmt:
		return true, c.stepIfStmt(x, st)
	case *ast.SwitchStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		if x.Body != nil {
			for _, cl := range x.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					branch := st.clone()
					savedDef := len(c.deferred)
					c.walkBlock(&ast.BlockStmt{List: cc.Body}, branch)
					c.deferred = c.deferred[:savedDef]
				}
			}
		}
		return true, false
	case *ast.TypeSwitchStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		if x.Assign != nil {
			c.stepStmt(x.Assign, st)
		}
		if x.Body != nil {
			for _, cl := range x.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					branch := st.clone()
					savedDef := len(c.deferred)
					c.walkBlock(&ast.BlockStmt{List: cc.Body}, branch)
					c.deferred = c.deferred[:savedDef]
				}
			}
		}
		return true, false
	case *ast.ForStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		c.walkBlock(x.Body, st)
		if x.Post != nil {
			c.stepStmt(x.Post, st)
		}
		return true, false
	case *ast.GoStmt:
		if x.Call != nil {
			c.inspectCall(x.Call, st.cloneForCallback())
		}
		return true, false
	case *ast.RangeStmt:
		c.walkBlock(x.Body, st)
		return true, false
	}
	return false, false
}

func (c *ownershipAnalysisCtx) stepStmt(stmt ast.Stmt, st *ownershipState) bool {
	if stmt == nil {
		return false
	}
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		c.stepAssign(x, st)
		return false
	case *ast.DeclStmt:
		c.stepDeclStmt(x, st)
		return false
	case *ast.ExprStmt:
		c.inspectExprCalls(x.X, st)
		return false
	case *ast.DeferStmt:
		c.handleDeferStmt(x, st)
		return false
	case *ast.ReturnStmt:
		for _, res := range x.Results {
			c.inspectExprCalls(res, st)
		}
		exitSt := st.clone()
		c.applyDeferred(exitSt)
		seen := make(map[*ownershipCell]bool)
		for _, res := range x.Results {
			c.markReturned(c.evalExpr(res, exitSt), exitSt, seen)
		}
		return true
	case *ast.BlockStmt:
		_, stops := c.walkBlock(x, st)
		return stops
	}
	_, stops := c.stepBranchStmt(stmt, st)
	return stops
}

func (c *ownershipAnalysisCtx) walkBlock(body *ast.BlockStmt, st *ownershipState) (ownershipVal, bool) {
	if body == nil {
		return ownershipVal{}, false
	}
	for _, stmt := range body.List {
		if c.stepStmt(stmt, st) {
			return ownershipVal{}, true
		}
	}
	return ownershipVal{}, false
}

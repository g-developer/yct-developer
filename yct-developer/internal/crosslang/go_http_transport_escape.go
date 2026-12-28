package crosslang

import (
	"go/ast"
	"go/token"
)

func isSelectorType(expr ast.Expr, pkg, name string) bool {
	sel, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && id.Name == pkg
}

func exprContainsNode(root, target ast.Node) bool {
	if root == nil || target == nil {
		return false
	}
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if found {
			return false
		}
		if n == target {
			found = true
			return false
		}
		return true
	})
	return found
}

func compositeLitEscapesTracked(e *ast.CompositeLit, tracked map[string]bool) bool {
	for _, elt := range e.Elts {
		val := elt
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			val = kv.Value
		}
		if exprEscapesTrackedVar(val, tracked) {
			return true
		}
	}
	return false
}

func callArgsEscapeTracked(e *ast.CallExpr, tracked map[string]bool) bool {
	for _, arg := range e.Args {
		if exprEscapesTrackedVar(arg, tracked) {
			return true
		}
	}
	return false
}

// exprEscapesTrackedVar reports whether expr exposes any variable in tracked as a value
// (direct identifier, pointer, composite literal element, call argument, or `.Transport` selector)
// rather than merely invoking a method on it such as `client.Do(req)`.
func exprEscapesTrackedVar(expr ast.Expr, tracked map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return tracked[e.Name]
	case *ast.UnaryExpr:
		return exprEscapesTrackedVar(e.X, tracked)
	case *ast.CompositeLit:
		return compositeLitEscapesTracked(e, tracked)
	default:
		return exprCallOrTransportEscapes(e, tracked)
	}
}

func exprCallOrTransportEscapes(e ast.Expr, tracked map[string]bool) bool {
	if call, ok := e.(*ast.CallExpr); ok {
		return callArgsEscapeTracked(call, tracked)
	}
	if sel, ok := e.(*ast.SelectorExpr); ok {
		id, ok := ast.Unparen(sel.X).(*ast.Ident)
		return ok && tracked[id.Name] && sel.Sel.Name == "Transport"
	}
	return false
}

type oneShotTransportState struct {
	tr               *ast.CompositeLit
	localVars        map[string]bool
	trackedVars      map[string]bool
	owningClientSet  map[*ast.CompositeLit]bool
	owningClientLits []*ast.CompositeLit
	directEscape     bool
	hasCloseIdle     bool
	escaped          bool
}

func collectLocalVarNames(body *ast.BlockStmt) map[string]bool {
	localVars := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GenDecl:
			if x.Tok == token.VAR {
				recordVarDeclNames(x, localVars)
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				recordDefineLHSNames(x, localVars)
			}
		}
		return true
	})
	return localVars
}

func recordVarDeclNames(gd *ast.GenDecl, localVars map[string]bool) {
	for _, sp := range gd.Specs {
		vs, ok := sp.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, nm := range vs.Names {
			if nm.Name != "_" {
				localVars[nm.Name] = true
			}
		}
	}
}

func recordDefineLHSNames(as *ast.AssignStmt, localVars map[string]bool) {
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
			localVars[id.Name] = true
		}
	}
}

func (st *oneShotTransportState) trackLHS(lhs ast.Expr, allowDirectEscape bool) bool {
	if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && st.localVars[id.Name] {
		st.trackedVars[id.Name] = true
		return true
	}
	if allowDirectEscape {
		st.directEscape = true
	}
	return false
}

func (st *oneShotTransportState) seedPair(lhs ast.Expr, rhs ast.Expr, allowDirectEscape bool) {
	cl := unwrapCompositeLit(rhs)
	if cl == st.tr {
		st.trackLHS(lhs, allowDirectEscape)
		return
	}
	if cl == nil || !isSelectorType(cl.Type, "http", "Client") {
		return
	}
	if trExpr, _, ok := compositeFieldExpr(cl, "Transport"); ok && unwrapCompositeLit(trExpr) == st.tr {
		if st.trackLHS(lhs, allowDirectEscape) {
			st.owningClientLits = append(st.owningClientLits, cl)
		}
	}
}

func (st *oneShotTransportState) seedFromBody(body *ast.BlockStmt) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if exprContainsNode(r, st.tr) {
					st.directEscape = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if i < len(x.Lhs) {
					st.seedPair(x.Lhs[i], rhs, true)
				}
			}
		case *ast.ValueSpec:
			for i, rhs := range x.Values {
				if i < len(x.Names) {
					st.seedPair(x.Names[i], rhs, false)
				}
			}
		}
		return true
	})
}

func (st *oneShotTransportState) markAliasIdent(lhs ast.Expr) bool {
	id, ok := ast.Unparen(lhs).(*ast.Ident)
	if !ok || !st.localVars[id.Name] {
		st.directEscape = true
		return false
	}
	if st.trackedVars[id.Name] {
		return false
	}
	st.trackedVars[id.Name] = true
	return true
}

func (st *oneShotTransportState) propagateClientAlias(lhs, rhs ast.Expr) bool {
	if cl := unwrapCompositeLit(rhs); cl != nil && isSelectorType(cl.Type, "http", "Client") {
		trExpr, _, ok := compositeFieldExpr(cl, "Transport")
		if !ok {
			return false
		}
		tid, ok := ast.Unparen(trExpr).(*ast.Ident)
		if !ok || !st.trackedVars[tid.Name] {
			return false
		}
		if st.markAliasIdent(lhs) {
			st.owningClientLits = append(st.owningClientLits, cl)
			return true
		}
		if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && st.localVars[id.Name] {
			st.owningClientLits = append(st.owningClientLits, cl)
		}
		return false
	}
	return st.propagateTransportFieldAlias(lhs, rhs)
}

func (st *oneShotTransportState) propagateTransportFieldAlias(lhs, rhs ast.Expr) bool {
	sel, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Transport" {
		return false
	}
	rid, ok := ast.Unparen(rhs).(*ast.Ident)
	if !ok || !st.trackedVars[rid.Name] {
		return false
	}
	return st.markAliasIdent(sel.X)
}

func (st *oneShotTransportState) propagateAliases(body *ast.BlockStmt) {
	changed := true
	for changed {
		changed = false
		ast.Inspect(body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, rhs := range as.Rhs {
				if i < len(as.Lhs) && st.propagateClientAlias(as.Lhs[i], rhs) {
					changed = true
				}
			}
			return true
		})
	}
}

func (st *oneShotTransportState) inspectCallEscape(x *ast.CallExpr) bool {
	if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "CloseIdleConnections" && len(x.Args) == 0 {
		if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && st.trackedVars[id.Name] {
			st.hasCloseIdle = true
		}
	}
	if fnID, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && fnID.Name == "append" && len(x.Args) >= 2 {
		for _, arg := range x.Args[1:] {
			if exprEscapesTrackedVar(arg, st.trackedVars) {
				st.escaped = true
				return false
			}
		}
	}
	return true
}

func (st *oneShotTransportState) lhsAssignEscapes(lhs ast.Expr) bool {
	switch l := ast.Unparen(lhs).(type) {
	case *ast.SelectorExpr:
		if l.Sel.Name == "Transport" {
			if cid, ok := ast.Unparen(l.X).(*ast.Ident); ok && st.trackedVars[cid.Name] {
				return false
			}
		}
		return true
	case *ast.IndexExpr, *ast.StarExpr:
		return true
	case *ast.Ident:
		return l.Name != "_" && !st.localVars[l.Name]
	}
	return false
}

func (st *oneShotTransportState) inspectAssignEscape(x *ast.AssignStmt) bool {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) || !exprEscapesTrackedVar(rhs, st.trackedVars) {
			continue
		}
		if cl := unwrapCompositeLit(rhs); cl != nil && st.owningClientSet[cl] {
			continue
		}
		if st.lhsAssignEscapes(x.Lhs[i]) {
			st.escaped = true
			return false
		}
	}
	return true
}

func (st *oneShotTransportState) returnResultsEscape(results []ast.Expr) bool {
	for _, r := range results {
		if exprEscapesTrackedVar(r, st.trackedVars) {
			st.escaped = true
			return true
		}
	}
	return false
}

func (st *oneShotTransportState) inspectEscapeNode(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.CallExpr:
		return st.inspectCallEscape(x)
	case *ast.ReturnStmt:
		return !st.returnResultsEscape(x.Results)
	case *ast.AssignStmt:
		return st.inspectAssignEscape(x)
	}
	if send, ok := n.(*ast.SendStmt); ok && exprEscapesTrackedVar(send.Value, st.trackedVars) {
		st.escaped = true
		return false
	}
	if cl, ok := n.(*ast.CompositeLit); ok && cl != st.tr && !st.owningClientSet[cl] && compositeLitEscapesTracked(cl, st.trackedVars) {
		st.escaped = true
		return false
	}
	return true
}

func (st *oneShotTransportState) inspectEscapes(body *ast.BlockStmt) {
	ast.Inspect(body, func(n ast.Node) bool {
		if st.escaped {
			return false
		}
		return st.inspectEscapeNode(n)
	})
}

// isOneShotLocalTransport reports whether tr is a function-local http.Transport that explicitly
// closes its idle connections in the same function (e.g. `defer tr.CloseIdleConnections()`) and
// neither the transport nor any local http.Client wrapping it escapes via return, receiver/struct
// field, map/slice/channel, or package-level assignment.
func isOneShotLocalTransport(fn *ast.FuncDecl, tr *ast.CompositeLit) bool {
	if fn == nil || fn.Body == nil || tr == nil {
		return false
	}
	st := &oneShotTransportState{
		tr:          tr,
		localVars:   collectLocalVarNames(fn.Body),
		trackedVars: make(map[string]bool),
	}
	st.seedFromBody(fn.Body)
	if st.directEscape || len(st.trackedVars) == 0 {
		return false
	}
	st.propagateAliases(fn.Body)
	if st.directEscape {
		return false
	}
	st.owningClientSet = make(map[*ast.CompositeLit]bool, len(st.owningClientLits))
	for _, cl := range st.owningClientLits {
		st.owningClientSet[cl] = true
	}
	st.inspectEscapes(fn.Body)
	return st.hasCloseIdle && !st.escaped
}

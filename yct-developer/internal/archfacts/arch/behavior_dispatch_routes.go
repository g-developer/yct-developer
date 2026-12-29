package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func switchDispatch(d dispatchSource, sw *ast.SwitchStmt) *model.BehavioralDispatch {
	if sw.Tag == nil || sw.Init != nil || model.MayFallthrough(sw) || model.ValueMapping(d.src.Pkg.TypesInfo, sw) {
		return nil
	}
	tagVar, allowField := resolveSwitchTag(d, sw.Tag)
	site, typ := d.site(tagVar, sw, "switch", allowField)
	if site == nil {
		return nil
	}
	for _, stmt := range sw.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		if !appendSwitchClause(d, site, clause, typ) {
			return nil
		}
	}
	if len(site.Routes) == 0 {
		return nil
	}
	return site
}

func resolveSwitchTag(d dispatchSource, tag ast.Expr) (*types.Var, bool) {
	if tagVar := d.stable(tag); tagVar != nil {
		return tagVar, false
	}
	tagVar := d.fieldDiscriminator(tag)
	return tagVar, tagVar != nil
}

func appendSwitchClause(d dispatchSource, site *model.BehavioralDispatch, clause *ast.CaseClause, typ *types.Named) bool {
	if len(clause.List) == 0 {
		site.Default = true
		return len(clause.Body) == 0 || plainDispatchReturn(clause.Body)
	}
	return d.addBranch(site, clause.List, clause.Body, typ)
}

func ifDispatch(d dispatchSource, first *ast.IfStmt) *model.BehavioralDispatch {
	input, key := enumEquality(d, first)
	site, typ := d.site(input, first, "if_else_if", input != nil && !model.IsParameter(d.src.Fn, input))
	if site == nil || !d.addBranch(site, []ast.Expr{key}, first.Body.List, typ) {
		return nil
	}
	for branch := first; branch.Else != nil; {
		switch next := branch.Else.(type) {
		case *ast.IfStmt:
			inputAgain, key := enumEquality(d, next)
			if inputAgain != input || !d.addBranch(site, []ast.Expr{key}, next.Body.List, typ) {
				return nil
			}
			branch = next
		case *ast.BlockStmt:
			if !plainDispatchReturn(next.List) {
				return nil
			}
			return site
		}
	}
	return site
}

func enumEquality(d dispatchSource, branch *ast.IfStmt) (*types.Var, ast.Expr) {
	binary, ok := ast.Unparen(branch.Cond).(*ast.BinaryExpr)
	if branch.Init != nil || !ok || binary.Op != token.EQL {
		return nil, nil
	}
	if input := d.stable(binary.X); input != nil {
		return input, binary.Y
	}
	if input := d.stable(binary.Y); input != nil {
		return input, binary.X
	}
	if field := d.fieldDiscriminator(binary.X); field != nil {
		return field, binary.Y
	}
	return d.fieldDiscriminator(binary.Y), binary.X
}

func plainDispatchReturn(body []ast.Stmt) bool {
	if len(body) != 1 {
		return false
	}
	ret, ok := body[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	for _, result := range ret.Results {
		switch ast.Unparen(result).(type) {
		case *ast.Ident, *ast.BasicLit:
		default:
			return false
		}
	}
	return true
}

func nilHandlerGuard(d dispatchSource, guard *ast.IfStmt) *types.Var {
	if guard.Init != nil || guard.Else != nil || !plainDispatchReturn(guard.Body.List) {
		return nil
	}
	cond, ok := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.EQL || model.IdentObject(d.src, cond.Y) != types.Universe.Lookup("nil") {
		return nil
	}
	handler := d.stable(cond.X)
	if handler == nil {
		return nil
	}
	_, ok = d.inits[handler].(*ast.IndexExpr)
	_, callable := handler.Type().Underlying().(*types.Signature)
	if !ok || !callable {
		return nil
	}
	return handler
}

func tableDispatch(d dispatchSource, expr *ast.CallExpr) *model.BehavioralDispatch {
	index, call, ok := resolveTableLookup(d, expr)
	if !ok {
		return nil
	}
	mapType, ok := d.src.Pkg.TypesInfo.TypeOf(index.X).Underlying().(*types.Map)
	if !ok {
		return nil
	}
	site, typ := d.site(d.stable(index.Index), index, "table", false)
	if site == nil || !types.Identical(typ, mapType.Key()) {
		return nil
	}
	site.LookupAt, site.CallAt = model.ExprAnchor(d.root, d.src, index), call.At
	table := d.stable(index.X)
	literal, ok := d.inits[table].(*ast.CompositeLit)
	if table == nil || d.uses[table] != 1 || !ok {
		site.Reason = "unproven_behavior_table_source"
		return site
	}
	populateTableRoutes(d, site, literal, typ, call.At)
	if len(site.Routes) == 0 && site.Reason == "" {
		return nil
	}
	return site
}

func resolveTableLookup(d dispatchSource, expr *ast.CallExpr) (*ast.IndexExpr, model.CallSource, bool) {
	call, ok := d.calls[expr]
	if !ok || call.Kind != "unresolved" || call.Fn != nil {
		return nil, model.CallSource{}, false
	}
	if index, ok := ast.Unparen(expr.Fun).(*ast.IndexExpr); ok {
		return index, call, true
	}
	handler := d.stable(expr.Fun)
	if handler == nil {
		return nil, model.CallSource{}, false
	}
	index, ok := d.inits[handler].(*ast.IndexExpr)
	return index, call, ok
}

func populateTableRoutes(d dispatchSource, site *model.BehavioralDispatch, literal *ast.CompositeLit, typ *types.Named, callAt model.Anchor) {
	for _, elt := range literal.Elts {
		pair, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			site.Reason = "unresolved_behavior_table_entry"
			break
		}
		target := model.CalledFunction(d.src.Pkg.TypesInfo, pair.Value)
		if target == nil || target.Signature().Recv() != nil {
			site.Reason = "unresolved_behavior_table_entry"
			break
		}
		route, ok := d.route(pair.Key, typ, target, callAt)
		if !ok {
			site.Reason = "unresolved_behavior_table_entry"
			break
		}
		site.Routes = append(site.Routes, route)
	}
	if site.Reason != "" {
		site.Routes = nil
	}
}

package goflow

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

type siblingBlockCtx struct {
	a      *SiblingGuardAnalysis
	env    siblingGuardEnv
	sum    *SiblingSummary
	path   map[*ast.FuncDecl]bool
	depth  int
	result siblingGuardValue
}

func siblingBlock(a *SiblingGuardAnalysis, body *ast.BlockStmt, env siblingGuardEnv, sum *SiblingSummary, path map[*ast.FuncDecl]bool, depth int) siblingGuardValue {
	value, _ := siblingBlockFlow(a, body, env, sum, path, depth)
	return value
}

func siblingBlockFlow(a *SiblingGuardAnalysis, body *ast.BlockStmt, env siblingGuardEnv, sum *SiblingSummary, path map[*ast.FuncDecl]bool, depth int) (siblingGuardValue, bool) {
	if body == nil {
		return siblingGuardValue{}, false
	}
	a.branchViews = append(a.branchViews, env)
	defer func() { a.branchViews = a.branchViews[:len(a.branchViews)-1] }()
	ctx := &siblingBlockCtx{a: a, env: env, sum: sum, path: path, depth: depth}
	for _, stmt := range body.List {
		if ctx.stepStmt(stmt) {
			return ctx.result, true
		}
	}
	return ctx.result, false
}

func (ctx *siblingBlockCtx) stepStmt(stmt ast.Stmt) bool {
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		ctx.flowAssignStmt(x)
		return false
	case *ast.DeclStmt:
		ctx.flowDeclStmt(x)
		return false
	case *ast.ExprStmt:
		siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth)
		call, ok := ast.Unparen(x.X).(*ast.CallExpr)
		return ok && siblingBuiltin(ctx.a, call.Fun, "panic")
	case *ast.ReturnStmt:
		for _, e := range x.Results {
			ctx.result = siblingMergeValue(ctx.result, siblingExpr(ctx.a, e, ctx.env, ctx.sum, ctx.path, ctx.depth))
		}
		return true
	}
	return ctx.stepControlStmt(stmt)
}

func (ctx *siblingBlockCtx) stepBranchStmt(stmt ast.Stmt) (handled, stops bool) {
	switch x := stmt.(type) {
	case *ast.IfStmt:
		return true, ctx.flowIfStmt(x)
	case *ast.SwitchStmt:
		if x.Init != nil {
			ctx.stepStmt(x.Init)
		}
		siblingExpr(ctx.a, x.Tag, ctx.env, ctx.sum, ctx.path, ctx.depth)
		ctx.flowBranchClauses(x.Body)
		return true, false
	case *ast.TypeSwitchStmt:
		if x.Init != nil {
			ctx.stepStmt(x.Init)
		}
		ctx.stepStmt(x.Assign)
		ctx.flowBranchClauses(x.Body)
		return true, false
	case *ast.SelectStmt:
		ctx.flowBranchClauses(x.Body)
		return true, false
	}
	return false, false
}

func (ctx *siblingBlockCtx) stepControlStmt(stmt ast.Stmt) bool {
	if handled, stops := ctx.stepBranchStmt(stmt); handled {
		return stops
	}
	switch x := stmt.(type) {
	case *ast.BlockStmt:
		val, stops := siblingBlockFlow(ctx.a, x, ctx.env, ctx.sum, ctx.path, ctx.depth)
		ctx.result = siblingMergeValue(ctx.result, val)
		return stops
	case *ast.ForStmt:
		ctx.flowForStmt(x)
	case *ast.RangeStmt:
		ctx.flowRangeStmt(x)
	}
	return false
}

func (ctx *siblingBlockCtx) flowRangeStmt(x *ast.RangeStmt) {
	src := siblingResolveSlice(siblingExpr(ctx.a, x.X, ctx.env, ctx.sum, ctx.path, ctx.depth), ctx.env)
	value := siblingGuardValue{}
	if src.element != nil {
		value = siblingIndexValue(src, 0, false)
	}
	child := siblingCopyEnv(ctx.env)
	siblingAssign(ctx.a, x.Key, siblingGuardValue{}, child)
	siblingAssign(ctx.a, x.Value, value, child)
	siblingBlock(ctx.a, x.Body, child, ctx.sum, ctx.path, ctx.depth)
	siblingInvalidateWrites(ctx.a, x.Body, ctx.env)
	if x.Tok == token.ASSIGN {
		// Existing variables may retain their old value if the range is empty.
		siblingUpdateLocation(ctx.a, x.Key, ctx.env, func(old siblingGuardValue) siblingGuardValue {
			return siblingJoinValue(old, siblingGuardValue{}, siblingGuardValue{})
		})
		siblingUpdateLocation(ctx.a, x.Value, ctx.env, func(old siblingGuardValue) siblingGuardValue {
			return siblingJoinValue(old, value, siblingGuardValue{})
		})
	}
}

func (ctx *siblingBlockCtx) flowAssignStmt(x *ast.AssignStmt) {
	values := make([]siblingGuardValue, len(x.Rhs))
	for i, rhs := range x.Rhs {
		values[i] = siblingExpr(ctx.a, rhs, ctx.env, ctx.sum, ctx.path, ctx.depth)
	}
	for i, lhs := range x.Lhs {
		v := siblingGuardValue{}
		if i < len(values) {
			v = values[i]
		}
		if x.Tok == token.ADD_ASSIGN {
			old := siblingExpr(ctx.a, lhs, ctx.env, ctx.sum, ctx.path, ctx.depth)
			text := old.sql + v.sql
			v = siblingMergeValue(old, v)
			v.sql = text
		}
		siblingAssign(ctx.a, lhs, v, ctx.env)
	}
}

func (ctx *siblingBlockCtx) flowDeclStmt(x *ast.DeclStmt) {
	decl, ok := x.Decl.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, spec := range decl.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, id := range vs.Names {
			v := siblingGuardValue{typeName: strings.TrimPrefix(astcore.ExprName(vs.Type), "*")}
			if i < len(vs.Values) {
				v = siblingExpr(ctx.a, vs.Values[i], ctx.env, ctx.sum, ctx.path, ctx.depth)
			}
			siblingAssign(ctx.a, id, v, ctx.env)
		}
	}
}

func (ctx *siblingBlockCtx) flowIfStmt(x *ast.IfStmt) bool {
	local := siblingCopyEnv(ctx.env)
	if x.Init != nil {
		siblingBlock(ctx.a, &ast.BlockStmt{List: []ast.Stmt{x.Init}}, local, ctx.sum, ctx.path, ctx.depth)
	}
	ctx.a.branchViews = append(ctx.a.branchViews, local)
	cond := siblingExpr(ctx.a, x.Cond, local, ctx.sum, ctx.path, ctx.depth)
	siblingComparison(x.Cond, x.Body, siblingExprEvalCtx{a: ctx.a, env: local, sum: ctx.sum, path: ctx.path, depth: ctx.depth})
	ctx.a.branchViews = ctx.a.branchViews[:len(ctx.a.branchViews)-1]

	thenEnv, elseEnv := siblingCopyEnv(local), siblingCopyEnv(local)
	thenValue, thenStops := siblingBlockFlow(ctx.a, x.Body, thenEnv, ctx.sum, ctx.path, ctx.depth)
	var elseValue siblingGuardValue
	elseStops := false
	if x.Else != nil {
		elseValue, elseStops = siblingBlockFlow(ctx.a, &ast.BlockStmt{List: []ast.Stmt{x.Else}}, elseEnv, ctx.sum, ctx.path, ctx.depth)
	}
	ctx.result = siblingMergeValue(ctx.result, siblingMergeValue(thenValue, elseValue))
	mergeIfBranchEnvs(ctx.env, thenEnv, elseEnv, cond, thenStops, elseStops)
	return thenStops && elseStops
}

func mergeIfBranchEnvs(env, thenEnv, elseEnv siblingGuardEnv, cond siblingGuardValue, thenStops, elseStops bool) {
	for key := range env {
		switch {
		case thenStops && !elseStops:
			env[key] = elseEnv[key]
		case elseStops && !thenStops:
			env[key] = thenEnv[key]
		default:
			env[key] = siblingJoinValue(thenEnv[key], elseEnv[key], cond)
		}
	}
}

func (ctx *siblingBlockCtx) flowBranchClauses(body *ast.BlockStmt) {
	for _, stmt := range body.List {
		branch := siblingCopyEnv(ctx.env)
		var statements []ast.Stmt
		switch clause := stmt.(type) {
		case *ast.CaseClause:
			for _, expr := range clause.List {
				siblingExpr(ctx.a, expr, branch, ctx.sum, ctx.path, ctx.depth)
			}
			statements = clause.Body
		case *ast.CommClause:
			if clause.Comm != nil {
				siblingBlock(ctx.a, &ast.BlockStmt{List: []ast.Stmt{clause.Comm}}, branch, ctx.sum, ctx.path, ctx.depth)
			}
			statements = clause.Body
		}
		ctx.result = siblingMergeValue(ctx.result, siblingBlock(ctx.a, &ast.BlockStmt{List: statements}, branch, ctx.sum, ctx.path, ctx.depth))
	}
	siblingInvalidateWrites(ctx.a, body, ctx.env)
}

func (ctx *siblingBlockCtx) flowForStmt(x *ast.ForStmt) {
	if x.Init != nil {
		ctx.stepStmt(x.Init)
	}
	child := siblingCopyEnv(ctx.env)
	siblingBlock(ctx.a, x.Body, child, ctx.sum, ctx.path, ctx.depth)
	siblingInvalidateWrites(ctx.a, x.Body, ctx.env)
	if x.Post != nil {
		siblingInvalidateWrites(ctx.a, x.Post, ctx.env)
	}
}

func siblingInvalidateWrites(a *SiblingGuardAnalysis, node ast.Node, env siblingGuardEnv) {
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			siblingInvalidateAssignLHS(a, x.Lhs, env)
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				siblingInvalidateAssignLHS(a, []ast.Expr{x.Key, x.Value}, env)
			}
		}
		return true
	})
}

func siblingInvalidateAssignLHS(a *SiblingGuardAnalysis, lhsList []ast.Expr, env siblingGuardEnv) {
	for _, lhs := range lhsList {
		if root := conflictRoot(lhs); root != nil {
			if _, exists := env[siblingBinding(a, root)]; exists {
				siblingAssign(a, lhs, siblingGuardValue{}, env)
			}
		}
	}
}

func siblingCopyEnv(env siblingGuardEnv) siblingGuardEnv {
	out := make(siblingGuardEnv, len(env))
	for k, v := range env {
		out[k] = v
	}
	return out
}

func siblingMergeValue(a, b siblingGuardValue) siblingGuardValue {
	v := siblingGuardValue{
		keys:   make(map[string]bool, len(a.keys)+len(b.keys)),
		read:   a.read || b.read,
		fields: make(map[string]siblingGuardValue, len(a.fields)+len(b.fields)),
	}
	for k := range a.keys {
		v.keys[k] = true
	}
	for k := range b.keys {
		v.keys[k] = true
	}
	for k, field := range a.fields {
		v.fields[k] = field
	}
	for k, field := range b.fields {
		v.fields[k] = siblingMergeValue(v.fields[k], field)
	}
	if a.typeName == b.typeName || b.typeName == "" {
		v.typeName = a.typeName
	} else if a.typeName == "" {
		v.typeName = b.typeName
	}
	return v
}

func siblingKeySet(a, b map[string]bool, union bool) map[string]bool {
	keys := map[string]bool{}
	for k := range a {
		if union || b[k] {
			keys[k] = true
		}
	}
	if union {
		for k := range b {
			keys[k] = true
		}
	}
	return keys
}

// 分支合流只保留必然信息；谓词确定的带键路径可以选择其中一臂。
func siblingJoinValue(left, right, cond siblingGuardValue) siblingGuardValue {
	v := siblingGuardValue{
		keys:             siblingKeySet(left.keys, right.keys, false),
		fields:           make(map[string]siblingGuardValue, len(left.fields)+len(right.fields)),
		read:             left.read && right.read,
		condNonEmptyKeys: siblingKeySet(left.condNonEmptyKeys, right.condNonEmptyKeys, false),
		condEmptyKeys:    siblingKeySet(left.condEmptyKeys, right.condEmptyKeys, false),
	}
	applyCondKeyOverrides(v.keys, left.keys, right.keys, cond)
	joinSiblingFieldMaps(v.fields, left.fields, right.fields, cond)
	joinSiblingElements(&v, left, right)
	if left.typeName == right.typeName {
		v.typeName = left.typeName
	}
	if left.closure == right.closure {
		v.closure, v.capturedEnv = left.closure, left.capturedEnv
	}
	v.sql = selectJoinedSQL(left.sql, right.sql, cond)
	return v
}

func applyCondKeyOverrides(out, leftKeys, rightKeys map[string]bool, cond siblingGuardValue) {
	for k := range cond.condNonEmptyKeys {
		out[k] = leftKeys[k]
	}
	for k := range cond.condEmptyKeys {
		out[k] = rightKeys[k]
	}
	for k, present := range out {
		if !present {
			delete(out, k)
		}
	}
}

func joinSiblingFieldMaps(out, leftFields, rightFields map[string]siblingGuardValue, cond siblingGuardValue) {
	for k, field := range leftFields {
		out[k] = siblingJoinValue(field, rightFields[k], cond)
	}
	for k, field := range rightFields {
		if _, exists := leftFields[k]; !exists {
			out[k] = siblingJoinValue(siblingGuardValue{}, field, cond)
		}
	}
}

func selectJoinedSQL(leftSQL, rightSQL string, cond siblingGuardValue) string {
	if len(cond.condNonEmptyKeys) > 0 && len(cond.condEmptyKeys) == 0 {
		return leftSQL
	}
	if len(cond.condEmptyKeys) > 0 && len(cond.condNonEmptyKeys) == 0 {
		return rightSQL
	}
	return siblingSQLPrefix(leftSQL, rightSQL)
}

func siblingComparison(cond ast.Expr, branch *ast.BlockStmt, ctx siblingExprEvalCtx) {
	bin, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok {
		return
	}
	if bin.Op == token.LOR || bin.Op == token.LAND {
		siblingComparison(bin.X, branch, ctx)
		siblingComparison(bin.Y, branch, ctx)
		return
	}
	if !branchTriggersConflictOrNil(bin.Op, branch) {
		return
	}
	left, right := siblingExpr(ctx.a, bin.X, ctx.env, ctx.sum, ctx.path, ctx.depth), siblingExpr(ctx.a, bin.Y, ctx.env, ctx.sum, ctx.path, ctx.depth)
	if right.read {
		for key := range left.keys {
			ctx.sum.Guards[key] = true
		}
	}
	if left.read {
		for key := range right.keys {
			ctx.sum.Guards[key] = true
		}
	}
}

func branchTriggersConflictOrNil(op token.Token, branch *ast.BlockStmt) bool {
	if op != token.EQL && op != token.NEQ {
		return false
	}
	conflict, early := false, false
	for _, stmt := range branch.List {
		c, e := stmtConflictOrNilReturn(stmt)
		conflict = conflict || c
		early = early || e
	}
	return (op == token.NEQ && conflict) || (op == token.EQL && early)
}

func stmtConflictOrNilReturn(stmt ast.Stmt) (conflict, early bool) {
	ret, ok := stmt.(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return false, false
	}
	last := ret.Results[len(ret.Results)-1]
	name := astcore.ExprName(last)
	return name == "ErrIdempotencyConflict" || strings.HasSuffix(name, ".ErrIdempotencyConflict"), astcore.IsNilIdent(last)
}

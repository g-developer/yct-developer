package analyzer

import (
	"go/ast"
	"go/token"
	"regexp"
)

var (
	conflictSelect     = regexp.MustCompile(`(?is)^\s*select\s+([a-z0-9_.,:\[\]\s]+)\s+from\s+([a-z_][a-z0-9_.]*)(?:\s+(?:as\s+)?([a-z_][a-z0-9_]*))?\s+where\s+([a-z_][a-z0-9_.]*)\s*=\s*\$([1-9][0-9]*)(?:::[a-z_][a-z0-9_.]*)?\s*;?\s*$`)
	conflictProjection = regexp.MustCompile(`^([a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?)(?:::[a-z_][a-z0-9_.]*(?:\[\])?)?$`)
)

type conflictReadBackState struct {
	body         *ast.BlockStmt
	conflictPos  token.Pos
	found        bool
	valid        bool
	candidates   map[*ast.CallExpr]bool
	checkedCalls map[*ast.CallExpr]bool
}

func verifiesConflictReadBack(body *ast.BlockStmt, conflictPos token.Pos) bool {
	st := &conflictReadBackState{
		body: body, conflictPos: conflictPos, valid: true,
		candidates: make(map[*ast.CallExpr]bool), checkedCalls: make(map[*ast.CallExpr]bool),
	}
	st.walkBlock(body, make(conflictSQLScope))
	for call := range st.candidates {
		if !st.checkedCalls[call] {
			st.valid = false
		}
	}
	return st.found && st.valid
}

func (st *conflictReadBackState) walkBlock(block *ast.BlockStmt, scope conflictSQLScope) {
	for i, stmt := range block.List {
		st.invalidateStmtEscapes(stmt, scope)
		st.recordExecCandidates(stmt, scope)
		st.checkDirectExec(block, i, stmt, scope)
		if st.tryApplyConditionalSQLAppend(stmt, scope) {
			continue
		}
		st.walkNestedControlFlow(stmt, scope)
		st.updateScopeAfterStmt(stmt, scope)
	}
}

func (st *conflictReadBackState) invalidateStmtEscapes(stmt ast.Stmt, scope conflictSQLScope) {
	// 地址逃逸后，局部 SQL 值不再具有可证明的来源。
	ast.Inspect(stmt, func(n ast.Node) bool {
		if closure, ok := n.(*ast.FuncLit); ok {
			for obj := range scope {
				if !conflictUnchanged(closure.Body, token.NoPos, closure.End(), &ast.Ident{Name: obj.Name, Obj: obj}) {
					scope.invalidate(obj)
				}
			}
		}
		if addr, ok := n.(*ast.UnaryExpr); ok && addr.Op == token.AND {
			if id := conflictRoot(addr.X); id != nil {
				scope.invalidate(id.Obj)
			}
		}
		return true
	})
}

func (st *conflictReadBackState) recordExecCandidates(stmt ast.Stmt, scope conflictSQLScope) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (method.Sel.Name != "Exec" && method.Sel.Name != "ExecContext") {
			return true
		}
		for j, arg := range call.Args {
			if j > 1 {
				break
			}
			if f := conflictSQLExpr(arg, scope); f.origins[st.conflictPos] {
				st.candidates[call] = true
			}
		}
		return true
	})
}

type execReadBackArgCtx struct {
	block   *ast.BlockStmt
	idx     int
	stmt    ast.Stmt
	call    *ast.CallExpr
	errExpr ast.Expr
	inline  bool
	argIdx  int
	sql     conflictSQLFact
	scope   conflictSQLScope
}

func (st *conflictReadBackState) checkDirectExec(block *ast.BlockStmt, idx int, stmt ast.Stmt, scope conflictSQLScope) {
	call, errExpr, inline := conflictExec(stmt)
	if call == nil {
		return
	}
	for j, arg := range call.Args {
		if j > 1 {
			break
		}
		sql := conflictSQLExpr(arg, scope)
		if sql.known && sql.origins[st.conflictPos] {
			st.verifyExecReadBackArg(execReadBackArgCtx{
				block: block, idx: idx, stmt: stmt, call: call, errExpr: errExpr,
				inline: inline, argIdx: j, sql: sql, scope: scope,
			})
		}
	}
}

func (st *conflictReadBackState) verifyExecReadBackArg(argCtx execReadBackArgCtx) {
	st.found = true
	st.checkedCalls[argCtx.call] = true
	next := argCtx.idx + 1
	checked := argCtx.inline && argCtx.errExpr != nil && guardReturnsError(argCtx.stmt, argCtx.errExpr, true)
	if !argCtx.inline && argCtx.errExpr != nil && next < len(argCtx.block.List) {
		checked = guardReturnsError(argCtx.block.List[next], argCtx.errExpr, false)
		next++
	}
	if !checked || !conflictProveRead(st.body, argCtx.block.List[next:], argCtx.call, argCtx.argIdx, argCtx.sql, argCtx.scope) {
		st.valid = false
	}
}

func (st *conflictReadBackState) tryApplyConditionalSQLAppend(stmt ast.Stmt, scope conflictSQLScope) bool {
	branch, ok := stmt.(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	as, ok := branch.Body.List[0].(*ast.AssignStmt)
	if !ok || as.Tok != token.ADD_ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	return st.applyGuardedSQLAppend(branch, id.Obj, as.Rhs[0], scope)
}

func (st *conflictReadBackState) applyGuardedSQLAppend(branch *ast.IfStmt, obj *ast.Object, rhs ast.Expr, scope conflictSQLScope) bool {
	base := scope[obj]
	extra := conflictSQLExpr(rhs, scope)
	// 仅当追加部分引入待检查的冲突子句时，守卫才约束冲突行为。
	if !base.known || !extra.known || base.guard != nil || extra.guard != nil ||
		base.origins[st.conflictPos] || !extra.origins[st.conflictPos] {
		return false
	}
	extra.guard, extra.guardPos = branch.Cond, branch.Pos()
	scope[obj] = conflictJoinSQL(base, extra)
	return true
}

func (st *conflictReadBackState) walkNestedControlFlow(stmt ast.Stmt, scope conflictSQLScope) {
	// 嵌套块使用独立的词法绑定，块内写入随后使外层事实失效。
	switch x := stmt.(type) {
	case *ast.IfStmt:
		child := conflictCopyScope(scope)
		if x.Init != nil {
			conflictUpdateSQL(x.Init, child)
		}
		st.walkBlock(x.Body, child)
		if b, ok := x.Else.(*ast.BlockStmt); ok {
			st.walkBlock(b, conflictCopyScope(scope))
		}
	case *ast.BlockStmt:
		st.walkBlock(x, conflictCopyScope(scope))
	default:
		// 其他控制流的嵌套块必须建立本地 SQL 事实，不能借用外层值。
		ast.Inspect(stmt, func(n ast.Node) bool {
			if b, ok := n.(*ast.BlockStmt); ok {
				st.walkBlock(b, make(conflictSQLScope))
				return false
			}
			return true
		})
	}
}

func (st *conflictReadBackState) updateScopeAfterStmt(stmt ast.Stmt, scope conflictSQLScope) {
	switch stmt.(type) {
	case *ast.AssignStmt, *ast.DeclStmt:
		conflictUpdateSQL(stmt, scope)
		return
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		for _, e := range conflictNodeWriteExprs(n) {
			if id := conflictRoot(e); id != nil {
				scope.invalidate(id.Obj)
			}
		}
		return true
	})
}

func conflictSkipDeclarations(rest []ast.Stmt) []ast.Stmt {
	start := 0
	for start < len(rest) {
		d, ok := rest[start].(*ast.DeclStmt)
		if !ok {
			break
		}
		g, ok := d.Decl.(*ast.GenDecl)
		if !ok || !allValueSpecsUninit(g.Specs) {
			return nil
		}
		start++
	}
	return rest[start:]
}

func allValueSpecsUninit(specs []ast.Spec) bool {
	for _, s := range specs {
		v, ok := s.(*ast.ValueSpec)
		if !ok || len(v.Values) != 0 {
			return false
		}
	}
	return true
}

type conflictReadParse struct {
	readStmt ast.Stmt
	as       *ast.AssignStmt
	call     *ast.CallExpr
	next     int
	rest     []ast.Stmt
}

func parseConflictReadStep(rest []ast.Stmt, sql conflictSQLFact) (conflictReadParse, bool) {
	rest = unwrapConflictReadGuard(rest, sql)
	if len(rest) == 0 {
		return conflictReadParse{}, false
	}
	readStmt := rest[0]
	read := readStmt
	if b, ok := readStmt.(*ast.IfStmt); ok {
		read = b.Init
	}
	as, ok := read.(*ast.AssignStmt)
	if !ok || len(as.Rhs) != 1 || len(as.Lhs) == 0 {
		return conflictReadParse{}, false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return conflictReadParse{}, false
	}
	next, ok := checkReadStepErrGuard(readStmt, read, rest, as.Lhs[len(as.Lhs)-1])
	if !ok {
		return conflictReadParse{}, false
	}
	return conflictReadParse{readStmt: readStmt, as: as, call: call, next: next, rest: rest}, true
}

func unwrapConflictReadGuard(rest []ast.Stmt, sql conflictSQLFact) []ast.Stmt {
	rest = conflictSkipDeclarations(rest)
	if len(rest) == 0 {
		return nil
	}
	if branch, ok := rest[0].(*ast.IfStmt); ok && branch.Init == nil {
		if sql.guard == nil || branch.Else != nil || !conflictSameExpr(sql.guard, branch.Cond) {
			return nil
		}
		rest = conflictSkipDeclarations(branch.Body.List)
	}
	return rest
}

func checkReadStepErrGuard(readStmt, read ast.Stmt, rest []ast.Stmt, errExpr ast.Expr) (int, bool) {
	if read != readStmt {
		return 1, guardReturnsError(readStmt, errExpr, true)
	}
	if len(rest) <= 1 || !guardReturnsError(rest[1], errExpr, false) {
		return 0, false
	}
	return 2, true
}

type conflictReadTargetsReq struct {
	scan    bool
	sel     *ast.SelectorExpr
	parsed  conflictReadParse
	write   *ast.CallExpr
	parts   []string
	key     ast.Expr
	payload map[string]ast.Expr
	scope   conflictSQLScope
}

func conflictProveRead(body *ast.BlockStmt, rest []ast.Stmt, write *ast.CallExpr, sqlIndex int, sql conflictSQLFact, scope conflictSQLScope) bool {
	key, payload := conflictInsertBindings(sql.text, write.Args[sqlIndex+1:])
	parts := conflictInsertValues.FindStringSubmatch(sql.text)
	if key == nil || len(payload) == 0 || parts == nil {
		return false
	}
	if sql.guard != nil && !conflictUnchanged(body, sql.guardPos, write.Pos(), sql.guard) {
		return false
	}
	parsed, ok := parseConflictReadStep(rest, sql)
	if !ok {
		return false
	}
	sel, selector := parsed.call.Fun.(*ast.SelectorExpr)
	scan := selector && sel.Sel.Name == "Scan"
	targets, ok := resolveConflictReadTargets(conflictReadTargetsReq{
		scan: scan, sel: sel, parsed: parsed, write: write, parts: parts, key: key, payload: payload, scope: scope,
	})
	if !ok {
		return false
	}
	evidence := buildConflictReadEvidence(key, sql.guard, write, payload)
	if !conflictUnchanged(body, write.End(), parsed.readStmt.Pos(), evidence...) {
		return false
	}
	return verifyConflictPayloadGuards(conflictGuardVerifyReq{
		body: body, writePos: write.Pos(), writeEnd: write.End(), readEnd: parsed.readStmt.End(),
		stmts: parsed.rest[parsed.next:], evidence: evidence, targets: targets, payload: payload, helper: !scan,
	})
}

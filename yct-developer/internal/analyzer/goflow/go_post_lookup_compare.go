package goflow

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func resolveConflictReadTargets(req conflictReadTargetsReq) (map[string]ast.Expr, bool) {
	if req.scan {
		return resolveScanReadTargets(req)
	}
	return resolveHelperReadTargets(req.parsed.as, req.parsed.call, req.key, req.payload)
}

func resolveScanReadTargets(req conflictReadTargetsReq) (map[string]ast.Expr, bool) {
	if len(req.parsed.as.Lhs) != 1 {
		return nil, false
	}
	row, ok := req.sel.X.(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	method, ok := row.Fun.(*ast.SelectorExpr)
	if !ok || (method.Sel.Name != "QueryRow" && method.Sel.Name != "QueryRowContext") {
		return nil, false
	}
	writeSel, ok := req.write.Fun.(*ast.SelectorExpr)
	if !ok || !sameGuardValue(writeSel.X, method.X) {
		return nil, false
	}
	return matchRowQueryScanTargets(row, req.parsed.call, req.parts, req.key, req.scope)
}

func matchRowQueryScanTargets(row, scanCall *ast.CallExpr, parts []string, key ast.Expr, scope conflictSQLScope) (map[string]ast.Expr, bool) {
	for j, arg := range row.Args {
		if j > 1 {
			break
		}
		q := conflictSQLExpr(arg, scope)
		if !q.known || q.guard != nil {
			continue
		}
		if targets, ok := matchSingleSelectScan(q.text, row.Args[j+1:], scanCall.Args, parts, key); ok {
			return targets, true
		}
	}
	return nil, false
}

func matchSingleSelectScan(queryText string, queryArgs, scanArgs []ast.Expr, parts []string, key ast.Expr) (map[string]ast.Expr, bool) {
	p := conflictSelect.FindStringSubmatch(queryText)
	if p == nil || !strings.EqualFold(p[2], parts[1]) {
		return nil, false
	}
	column := conflictColumnName(parts[4])
	if column == "" {
		column = "idempotency_key"
	}
	qualifier := strings.ToLower(p[3])
	if qualifier == "" {
		table := strings.ToLower(p[2])
		qualifier = table[strings.LastIndexByte(table, '.')+1:]
	}
	if !matchSelectWhereColumn(p[4], column, qualifier) {
		return nil, false
	}
	n, err := strconv.Atoi(p[5])
	if err != nil || n <= 0 || n > len(queryArgs) || !sameGuardValue(queryArgs[n-1], key) {
		return nil, false
	}
	return extractScanTargets(strings.Split(strings.ToLower(p[1]), ","), scanArgs, qualifier)
}

func matchSelectWhereColumn(rawCol, column, qualifier string) bool {
	qualified := strings.Split(strings.ToLower(rawCol), ".")
	if qualified[len(qualified)-1] != column || len(qualified) > 2 {
		return false
	}
	return len(qualified) != 2 || qualified[0] == qualifier
}

func extractScanTargets(cols []string, scanArgs []ast.Expr, qualifier string) (map[string]ast.Expr, bool) {
	if len(cols) != len(scanArgs) {
		return nil, false
	}
	targets := make(map[string]ast.Expr, len(cols))
	for k, col := range cols {
		projection := conflictProjection.FindStringSubmatch(strings.TrimSpace(col))
		if projection == nil {
			return nil, false
		}
		path := strings.Split(projection[1], ".")
		if len(path) == 2 && path[0] != qualifier {
			return nil, false
		}
		colName := path[len(path)-1]
		if !conflictColumn.MatchString(colName) || targets[colName] != nil {
			return nil, false
		}
		destExpr, ok := validScanDestExpr(scanArgs[k], targets)
		if !ok {
			return nil, false
		}
		targets[colName] = destExpr
	}
	return targets, true
}

func validScanDestExpr(arg ast.Expr, targets map[string]ast.Expr) (ast.Expr, bool) {
	dest, ok := arg.(*ast.UnaryExpr)
	if !ok || dest.Op != token.AND || conflictRoot(dest.X) == nil {
		return nil, false
	}
	if id, ok := dest.X.(*ast.Ident); ok && id.Name == "_" {
		return nil, false
	}
	for _, other := range targets {
		if conflictOverlap(other, dest.X) {
			return nil, false
		}
	}
	return dest.X, true
}

func resolveHelperReadTargets(as *ast.AssignStmt, call *ast.CallExpr, key ast.Expr, payload map[string]ast.Expr) (map[string]ast.Expr, bool) {
	if len(as.Lhs) != 2 {
		return nil, false
	}
	name := astcore.ExprName(call.Fun)
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		name = name[dot+1:]
	}
	name = strings.ToLower(name)
	supported := containsAnyPrefix(name, "get", "read", "load", "find", "lookup")
	matched := false
	for _, arg := range call.Args {
		if sameGuardValue(arg, key) {
			matched = true
			break
		}
	}
	if !supported || !matched {
		return nil, false
	}
	// 辅助函数读回沿用既有字段名约定。
	targets := make(map[string]ast.Expr, len(payload))
	for col := range payload {
		targets[col] = &ast.SelectorExpr{X: as.Lhs[0], Sel: ast.NewIdent(strings.ReplaceAll(col, "_", ""))}
	}
	return targets, true
}

func containsAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func buildConflictReadEvidence(key, guard ast.Expr, write *ast.CallExpr, payload map[string]ast.Expr) []ast.Expr {
	evidence := make([]ast.Expr, 0, 3+len(payload))
	evidence = append(evidence, key, guard)
	if writeSel, ok := write.Fun.(*ast.SelectorExpr); ok {
		evidence = append(evidence, writeSel.X)
	}
	for _, value := range payload {
		evidence = append(evidence, value)
	}
	return evidence
}

type conflictGuardVerifyReq struct {
	body     *ast.BlockStmt
	writePos token.Pos
	writeEnd token.Pos
	readEnd  token.Pos
	stmts    []ast.Stmt
	evidence []ast.Expr
	targets  map[string]ast.Expr
	payload  map[string]ast.Expr
	helper   bool
}

func verifyConflictPayloadGuards(req conflictGuardVerifyReq) bool {
	for _, stmt := range req.stmts {
		branch, ok := guardReturnsConflict(stmt)
		if !ok {
			break
		}
		if !conflictUnchanged(req.body, req.writeEnd, branch.Pos(), req.evidence...) {
			return false
		}
		eliminateMatchedPayloadCols(req, branch)
	}
	return len(req.payload) == 0
}

func eliminateMatchedPayloadCols(req conflictGuardVerifyReq, branch *ast.IfStmt) {
	for col, value := range req.payload {
		target := req.targets[col]
		if target == nil || !conflictUnchanged(req.body, req.readEnd, branch.Pos(), target) {
			continue
		}
		if conflictCompared(conflictCompareCtx{
			cond: branch.Cond, target: target, value: value,
			body: req.body, writePos: req.writePos, checkPos: branch.Pos(), helper: req.helper,
		}) {
			delete(req.payload, col)
		}
	}
}

func conflictOverlap(a, b ast.Expr) bool {
	prefix := func(path, parent ast.Expr) bool {
		for {
			if sameGuardValue(path, parent) {
				return true
			}
			sel, ok := path.(*ast.SelectorExpr)
			if !ok {
				return false
			}
			path = sel.X
		}
	}
	return prefix(a, b) || prefix(b, a)
}

type conflictCompareCtx struct {
	cond     ast.Expr
	target   ast.Expr
	value    ast.Expr
	body     *ast.BlockStmt
	writePos token.Pos
	checkPos token.Pos
	helper   bool
}

func conflictCompared(ctx conflictCompareCtx) bool {
	bin, ok := ast.Unparen(ctx.cond).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if bin.Op == token.LOR {
		left, right := ctx, ctx
		left.cond, right.cond = bin.X, bin.Y
		return conflictCompared(left) || conflictCompared(right)
	}
	if bin.Op != token.NEQ {
		return false
	}
	return matchesConflictSide(bin.X, bin.Y, ctx) || matchesConflictSide(bin.Y, bin.X, ctx)
}

func matchesConflictTargetExpr(e, target ast.Expr, helper bool) bool {
	if sameGuardValue(e, target) {
		return true
	}
	a, ok := e.(*ast.SelectorExpr)
	b, other := target.(*ast.SelectorExpr)
	return helper && ok && other && sameGuardValue(a.X, b.X) && strings.EqualFold(strings.ReplaceAll(a.Sel.Name, "_", ""), b.Sel.Name)
}

func matchesConflictSide(a, b ast.Expr, ctx conflictCompareCtx) bool {
	if !sameGuardValue(b, ctx.value) {
		return false
	}
	if matchesConflictTargetExpr(a, ctx.target, ctx.helper) {
		return true
	}
	formatted, ok := a.(*ast.CallExpr)
	if !ok || len(formatted.Args) != 1 {
		return false
	}
	method, ok := formatted.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Format" || !matchesConflictTargetExpr(method.X, ctx.target, ctx.helper) {
		return false
	}
	return matchesFormattedInitValue(formatted.Args[0], ctx)
}

func matchesFormattedInitValue(formatLayout ast.Expr, ctx conflictCompareCtx) bool {
	id, ok := ctx.value.(*ast.Ident)
	if !ok || id.Obj == nil {
		return false
	}
	initializer, initEnd := findIdentInitializer(id)
	if initializer == nil || initEnd >= ctx.writePos {
		return false
	}
	original, ok := initializer.(*ast.CallExpr)
	if !ok || len(original.Args) != 1 {
		return false
	}
	source, ok := original.Fun.(*ast.SelectorExpr)
	return ok && source.Sel.Name == "Format" &&
		sameGuardValue(original.Args[0], formatLayout) &&
		conflictUnchanged(ctx.body, initEnd, ctx.checkPos, ctx.value, original.Args[0])
}

func findIdentInitializer(id *ast.Ident) (ast.Expr, token.Pos) {
	switch decl := id.Obj.Decl.(type) {
	case *ast.AssignStmt:
		for i, lhs := range decl.Lhs {
			if sameGuardValue(lhs, id) && i < len(decl.Rhs) {
				return decl.Rhs[i], decl.End()
			}
		}
	case *ast.ValueSpec:
		for i, name := range decl.Names {
			if name.Obj == id.Obj && i < len(decl.Values) {
				return decl.Values[i], decl.End()
			}
		}
	}
	return nil, token.NoPos
}

package analyzer

import (
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

func containsSQLSubstr(call *ast.CallExpr, sub string) bool {
	upperSub := strings.ToUpper(sub)
	found := false
	for _, a := range call.Args {
		ast.Inspect(a, func(n ast.Node) bool {
			if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if strings.Contains(strings.ToUpper(bl.Value), upperSub) {
					found = true
					return false
				}
			}
			return true
		})
	}
	return found
}

func blockContainsReturn(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if _, ok := n.(*ast.ReturnStmt); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

type onConflictScan struct {
	conflictSites         []token.Pos
	checksRowsAffected    bool
	hasReturning          bool
	touchesReceiptOrIdemp bool
}

func scanOnConflictBody(body *ast.BlockStmt, fnLow string, rowsAffectedHelpers map[string]bool) onConflictScan {
	scan := onConflictScan{
		touchesReceiptOrIdemp: strings.Contains(fnLow, "idempoten") || strings.Contains(fnLow, "receipt"),
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				scanOnConflictString(x, &scan)
			}
		case *ast.CallExpr:
			callee := exprName(x.Fun)
			if strings.HasSuffix(strings.ToLower(callee), ".rowsaffected") || calleeMatchesHelperMap(callee, rowsAffectedHelpers) {
				scan.checksRowsAffected = true
			}
		}
		return true
	})
	return scan
}

func scanOnConflictString(lit *ast.BasicLit, scan *onConflictScan) {
	low := strings.ToLower(lit.Value)
	if strings.Contains(low, "on conflict") && strings.Contains(low, "do nothing") {
		scan.conflictSites = append(scan.conflictSites, lit.Pos())
	}
	if strings.Contains(low, "returning ") {
		scan.hasReturning = true
	}
	if strings.Contains(low, "idempotenc") || strings.Contains(low, "receipt") {
		scan.touchesReceiptOrIdemp = true
	}
}

func bodyMentionsIdempotencyKey(body *ast.BlockStmt) bool {
	found := false
	ast.PreorderStack(body, nil, func(n ast.Node, parents []ast.Node) bool {
		switch n.(type) {
		case *ast.Field, *ast.TypeSpec:
			return false
		}
		if normalizeGuardKey(guardReferenceName(n, parents)) == "idempotencykey" {
			found = true
		}
		return !found
	})
	return found
}

const (
	onConflictDiagnosticPrefix = "idempotency/receipt SQL INSERT ON CONFLICT DO NOTHING in "
	onConflictDiagnosticSuffix = " does not check RowsAffected(), RETURNING, or compare the stored payload; duplicate conflicts silently succeed"
)

func checkOnConflictRowsAffected(fn *ast.FuncDecl, fnName string, rowsAffectedHelpers map[string]bool, addFinding func(string, token.Pos, string, string, string)) {
	if fn == nil || fn.Body == nil {
		return
	}
	scan := scanOnConflictBody(fn.Body, strings.ToLower(fnName), rowsAffectedHelpers)
	if len(scan.conflictSites) == 0 || scan.checksRowsAffected || scan.hasReturning {
		return
	}
	if !scan.touchesReceiptOrIdemp && !bodyMentionsIdempotencyKey(fn.Body) {
		return
	}
	msg := onConflictDiagnosticPrefix + fnName + onConflictDiagnosticSuffix
	for _, conflictPos := range scan.conflictSites {
		if verifiesConflictReadBack(fn.Body, conflictPos) {
			continue
		}
		addFinding(policy.RuleIdempotencyFallthrough, conflictPos, fnName, msg, "high")
	}
}

func isLateValidationIf(stmt ast.Stmt, writes int, hasTx bool) (*ast.IfStmt, bool) {
	if writes < 2 || hasTx {
		return nil, false
	}
	ifStmt, isIf := stmt.(*ast.IfStmt)
	if !isIf || ifStmt.Init != nil || !blockContainsReturnError(ifStmt.Body) {
		return nil, false
	}
	condLow := strings.ToLower(exprTextApprox(ifStmt.Cond))
	if strings.Contains(condLow, "err") || strings.Contains(condLow, "ok") {
		return nil, false
	}
	return ifStmt, containsAnySub(condLow, "template", "version", "format", "mode", "limit", "<= 0", "< 0", "== \"\"")
}

func countPersistenceWritesInStmt(stmt ast.Stmt) int {
	writes := 0
	ast.Inspect(stmt, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		cn := strings.ToLower(exprName(c.Fun))
		if isPersistenceWriteCallName(cn) {
			writes++
		}
		return true
	})
	return writes
}

func isPersistenceWriteCallName(cn string) bool {
	return strings.HasSuffix(cn, ".exec") || strings.HasSuffix(cn, ".execcontext") ||
		strings.HasPrefix(cn, "save") || strings.HasPrefix(cn, "insert") || strings.HasPrefix(cn, "upsert") || strings.HasPrefix(cn, "persist") ||
		strings.Contains(cn, ".save") || strings.Contains(cn, ".insert") || strings.Contains(cn, ".upsert")
}

func checkLateValidationAfterWrites(fn *ast.FuncDecl, fnName string, addFinding func(string, token.Pos, string, string, string)) {
	if fn == nil || fn.Body == nil {
		return
	}
	writes := 0
	hasTx := false
	for _, stmt := range fn.Body.List {
		stmtTxt := strings.ToLower(renderStmtTextApprox(stmt))
		if strings.Contains(stmtTxt, ".begin") || strings.Contains(stmtTxt, "runapptx") || strings.Contains(stmtTxt, "runledgertx") {
			hasTx = true
		}
		if ifStmt, bad := isLateValidationIf(stmt, writes, hasTx); bad {
			msg := "deterministic parameter/template validation in " + fnName + " executes after " + strconv.Itoa(writes) + " non-tx persistence writes; move upfront before writes"
			addFinding(policy.RulePlanCompleteness, ifStmt.Pos(), fnName, msg, "medium")
		}
		writes += countPersistenceWritesInStmt(stmt)
	}
}

func renderStmtTextApprox(stmt ast.Stmt) string {
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		parts := make([]string, 0, len(x.Rhs))
		for _, r := range x.Rhs {
			parts = append(parts, exprTextApprox(r))
		}
		return strings.Join(parts, " ")
	case *ast.ExprStmt:
		return exprTextApprox(x.X)
	}
	return ""
}

func blockContainsReturnError(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if rs, ok := n.(*ast.ReturnStmt); ok {
			for _, res := range rs.Results {
				if isNilIdent(res) {
					continue
				}
				if isLikelyErrorExpr(res) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

var likelyErrorHelperNames = map[string]bool{
	"block": true, "fail": true, "reject": true, "deny": true, "abort": true,
	"error": true, "errorf": true, "wrap": true, "wrapf": true, "newerror": true,
	"unauthorized": true, "forbidden": true, "badrequest": true, "conflict": true, "invalid": true,
}

func isLikelyErrorCompositeLit(x *ast.CompositeLit) bool {
	if tLow := strings.ToLower(exprName(x.Type)); strings.Contains(tLow, "err") || strings.Contains(tLow, "fault") {
		return true
	}
	for _, elt := range x.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && strings.EqualFold(id.Name, "Code") {
			if bl, ok := kv.Value.(*ast.BasicLit); ok && bl.Kind == token.STRING && strings.HasPrefix(strings.Trim(bl.Value, `"`), "ERR_") {
				return true
			}
		}
		if isLikelyErrorExpr(kv.Value) {
			return true
		}
	}
	return false
}

func isLikelyErrorCallExpr(x *ast.CallExpr) bool {
	base := exprName(x.Fun)
	if idx := strings.LastIndex(base, "."); idx >= 0 {
		base = base[idx+1:]
	}
	if likelyErrorHelperNames[strings.ToLower(base)] {
		return true
	}
	for _, a := range x.Args {
		if isLikelyErrorExpr(a) {
			return true
		}
	}
	return false
}

func isLikelyErrorExpr(e ast.Expr) bool {
	if e == nil {
		return false
	}
	low := strings.ToLower(exprTextApprox(e))
	if strings.Contains(low, "err") || strings.Contains(low, "error") || strings.Contains(low, "errors.new") || strings.Contains(low, "fmt.errorf") {
		return true
	}
	switch x := e.(type) {
	case *ast.Ident:
		return strings.HasPrefix(x.Name, "Err")
	case *ast.SelectorExpr:
		return strings.HasPrefix(x.Sel.Name, "Err")
	case *ast.UnaryExpr:
		return isLikelyErrorExpr(x.X)
	case *ast.CompositeLit:
		return isLikelyErrorCompositeLit(x)
	}
	if ce, ok := e.(*ast.CallExpr); ok {
		return isLikelyErrorCallExpr(ce)
	}
	return false
}

func exprTextApprox(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.BasicLit:
		return x.Value
	case *ast.SelectorExpr:
		return exprTextApprox(x.X) + "." + x.Sel.Name
	case *ast.ParenExpr:
		return exprTextApprox(x.X)
	}
	return exprTextCompoundApprox(e)
}

func exprTextCompoundApprox(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CallExpr:
		args := make([]string, 0, len(x.Args))
		for _, a := range x.Args {
			args = append(args, exprTextApprox(a))
		}
		return exprTextApprox(x.Fun) + "(" + strings.Join(args, ",") + ")"
	case *ast.BinaryExpr:
		return exprTextApprox(x.X) + " " + x.Op.String() + " " + exprTextApprox(x.Y)
	}
	return ""
}

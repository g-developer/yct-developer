package goflow

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// ContainsSQLSubstr reports whether any string literal argument of call contains sub (case-insensitive).
func ContainsSQLSubstr(call *ast.CallExpr, sub string) bool {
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
			callee := astcore.ExprName(x.Fun)
			if strings.HasSuffix(strings.ToLower(callee), ".rowsaffected") || astcore.CalleeMatchesHelperMap(callee, rowsAffectedHelpers) {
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
		if astcore.NormalizeGuardKey(astcore.GuardReferenceName(n, parents)) == "idempotencykey" {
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

// CheckOnConflictRowsAffected reports ON CONFLICT DO NOTHING inserts lacking RowsAffected/RETURNING/read-back checks.
func CheckOnConflictRowsAffected(fn *ast.FuncDecl, fnName string, rowsAffectedHelpers map[string]bool, addFinding func(string, token.Pos, string, string, string)) {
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
	if !isIf || ifStmt.Init != nil || !astcore.BlockContainsReturnError(ifStmt.Body) {
		return nil, false
	}
	condLow := strings.ToLower(astcore.ExprTextApprox(ifStmt.Cond))
	if strings.Contains(condLow, "err") || strings.Contains(condLow, "ok") {
		return nil, false
	}
	return ifStmt, astcore.ContainsAnySub(condLow, "template", "version", "format", "mode", "limit", "<= 0", "< 0", "== \"\"")
}

func countPersistenceWritesInStmt(stmt ast.Stmt) int {
	writes := 0
	ast.Inspect(stmt, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		cn := strings.ToLower(astcore.ExprName(c.Fun))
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

// CheckLateValidationAfterWrites reports deterministic parameter/template checks placed after multiple non-tx writes.
func CheckLateValidationAfterWrites(fn *ast.FuncDecl, fnName string, addFinding func(string, token.Pos, string, string, string)) {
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
			parts = append(parts, astcore.ExprTextApprox(r))
		}
		return strings.Join(parts, " ")
	case *ast.ExprStmt:
		return astcore.ExprTextApprox(x.X)
	}
	return ""
}

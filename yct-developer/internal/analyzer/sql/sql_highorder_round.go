package sql

import (
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// AnalyzeSQLHighOrder runs Rule A (sql_repeatable_read_stale_lock) and Rule B (decimal_sql_double_rounding)
// against raw SQL/PLpgSQL file content.
func AnalyzeSQLHighOrder(src string, addTag func(string), addFinding func(string, int, string, string, string)) {
	tokens := tokenizeSQL(src)
	for _, f := range detectSQLRepeatableReadStaleLock(tokens) {
		addTag("sql")
		addFinding(f.ruleID, f.line, f.symbol, f.msg, f.conf)
	}
	for _, f := range detectSQLDoubleRounding(tokens) {
		addTag("precision")
		addFinding(f.ruleID, f.line, f.symbol, f.msg, f.conf)
	}
}

// CheckGoFuncSQLHighOrder runs Rule A and Rule B against a single Go function body and its resolved SQL strings.
func CheckGoFuncSQLHighOrder(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	fnName string,
	sqlVars map[string]string,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	if fn == nil || fn.Body == nil {
		return
	}
	sqlCalls, rrPos := collectGoFuncSQLAndIsolation(fn.Body, sqlVars)
	if len(sqlCalls) == 0 {
		return
	}
	checkGoRepeatableRead(fset, fnName, rrPos, sqlCalls, addTag, addFinding)
	checkGoDoubleRounding(fnName, sqlCalls, addTag, addFinding)
}

func collectGoFuncSQLAndIsolation(body *ast.BlockStmt, sqlVars map[string]string) ([]goSQLCallSite, token.Pos) {
	var calls []goSQLCallSite
	var rrPos token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if (sel.Sel.Name == "RepeatableRead" || sel.Sel.Name == "LevelRepeatableRead") && !rrPos.IsValid() {
				rrPos = sel.Pos()
			}
			return true
		}
		if call, ok := n.(*ast.CallExpr); ok && astcore.IsSQLCall(astcore.ExprName(call.Fun)) {
			for _, sqlText := range extractSQLCallCandidates(call, sqlVars) {
				calls = append(calls, goSQLCallSite{pos: call.Pos(), sql: sqlText})
			}
		}
		return true
	})
	return calls, rrPos
}

func checkGoDoubleRounding(
	fnName string,
	calls []goSQLCallSite,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	for _, c := range calls {
		hits := detectSQLDoubleRounding(tokenizeSQL(c.sql))
		if len(hits) > 0 {
			addTag("precision")
			addFinding(policy.RuleDecimalSQLDoubleRounding, c.pos, fnName, hits[0].msg, "high")
		}
	}
}

func detectSQLDoubleRounding(tokens []sqlToken) []sqlHighOrderFinding {
	var out []sqlHighOrderFinding
	for _, tok := range tokens {
		if tok.isDollarBlock() {
			inner := tokenizeSQLWithLineOffset(tok.raw, tok.line)
			out = append(out, scanSQLDoubleRoundingScope(splitSQLStatements(inner))...)
		}
	}
	out = append(out, scanSQLDoubleRoundingScope(splitSQLStatements(tokens))...)
	return deduplicateSQLHighOrderFindings(out)
}

func deduplicateSQLHighOrderFindings(in []sqlHighOrderFinding) []sqlHighOrderFinding {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[int]bool, len(in))
	out := make([]sqlHighOrderFinding, 0, len(in))
	for _, f := range in {
		if !seen[f.line] {
			seen[f.line] = true
			out = append(out, f)
		}
	}
	return out
}

func scanSQLDoubleRoundingScope(stmts [][]sqlToken) []sqlHighOrderFinding {
	divVars := make(map[string]bool)
	persistentRounded := make(map[string]int)
	var out []sqlHighOrderFinding
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		collectDivisionDerivedVars(stmt, divVars)
		stmtRounded := make(map[string]int, len(persistentRounded))
		for k, v := range persistentRounded {
			stmtRounded[k] = v
		}
		out = append(out, inspectStmtDoubleRounding(stmt, divVars, stmtRounded, persistentRounded)...)
	}
	return out
}

func collectDivisionDerivedVars(stmt []sqlToken, divVars map[string]bool) {
	if len(stmt) >= 3 && stmt[0].isIdent() && stmt[1].isOp(":=") && tokensContainDivision(stmt[2:]) {
		divVars[stmt[0].lower] = true
	}
	for i := 1; i+1 < len(stmt); i++ {
		if !stmt[i].isWord("AS") || !stmt[i+1].isIdent() {
			continue
		}
		start := findExprStartBeforeAs(stmt, i)
		if tokensContainDivision(stmt[start:i]) {
			divVars[stmt[i+1].lower] = true
		}
	}
}

func findExprStartBeforeAs(stmt []sqlToken, asIdx int) int {
	depth := 0
	for j := asIdx - 1; j >= 0; j-- {
		if d := sqlParenDepthDelta[stmt[j].kind]; d != 0 {
			if d > 0 && depth == 0 {
				return j + 1
			}
			depth -= d
			continue
		}
		if depth == 0 && (stmt[j].isComma() || stmt[j].isWord("SELECT") || stmt[j].isWord("DISTINCT")) {
			return j + 1
		}
	}
	return 0
}

func tokensContainDivision(tokens []sqlToken) bool {
	for _, t := range tokens {
		if t.isOp("/") {
			return true
		}
	}
	return false
}

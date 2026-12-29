package sql

import (
	"go/ast"
	"go/token"
	"strings"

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

type roundTargetInput struct {
	stmt              []sqlToken
	roundIdx          int
	afterIdx          int
	line              int
	persistAlias      bool
	stmtRounded       map[string]int
	persistentRounded map[string]int
}

func inspectStmtDoubleRounding(stmt []sqlToken, divVars map[string]bool, stmtRounded, persistentRounded map[string]int) []sqlHighOrderFinding {
	var out []sqlHighOrderFinding
	setBounds := computeUpdateSetAssignPositions(stmt)
	isViewStmt := isCreateViewStmt(stmt)
	for i := 0; i+1 < len(stmt); i++ {
		if !stmt[i].isWord("ROUND") || !stmt[i+1].isLParen() {
			continue
		}
		inner, closeIdx, ok := extractSQLParenGroup(stmt, i+1)
		if !ok {
			continue
		}
		args := splitSQLTopLevelComma(inner)
		if len(args) == 0 || isTrivialDateOrIntRound(args, divVars) {
			continue
		}
		afterIdx := skipSQLTypeCast(stmt, closeIdx+1)
		if hasDirectRoundComparison(stmt, i, afterIdx, setBounds) {
			out = append(out, newDoubleRoundingFinding(stmt[i].line))
			continue
		}
		recordRoundedTargetAlias(roundTargetInput{
			stmt: stmt, roundIdx: i, afterIdx: afterIdx, line: stmt[i].line,
			persistAlias: isViewStmt, stmtRounded: stmtRounded, persistentRounded: persistentRounded,
		})
	}
	return append(out, findRoundedAliasComparisons(stmt, setBounds, stmtRounded)...)
}

func isCreateViewStmt(stmt []sqlToken) bool {
	if len(stmt) < 2 || !stmt[0].isWord("CREATE") {
		return false
	}
	for i := 1; i < len(stmt) && i < 6; i++ {
		if stmt[i].isWord("VIEW") {
			return true
		}
	}
	return false
}

func newDoubleRoundingFinding(line int) sqlHighOrderFinding {
	return sqlHighOrderFinding{
		ruleID: policy.RuleDecimalSQLDoubleRounding,
		line:   line,
		symbol: "decimal_sql_double_rounding",
		msg:    "SQL ROUND() wraps intermediate division/multiplication and pairs with exact (= / <>) comparison; cross-boundary double rounding causes ULP drift vs Go single-pass DivRound (compare with bounded tolerance or unrounded exact scale)",
		conf:   "high",
	}
}

var sqlDateRoundMarkers = map[string]bool{
	"DATE": true, "TIMESTAMP": true, "TIMESTAMPTZ": true,
	"NOW": true, "CURRENT_DATE": true, "CURRENT_TIMESTAMP": true,
	"EXTRACT": true, "DATE_TRUNC": true, "AGE": true,
}

var sqlRoundAggOrCastHelpers = map[string]bool{
	"CAST": true, "COALESCE": true, "NULLIF": true,
	"COUNT": true, "SUM": true, "AVG": true, "MIN": true, "MAX": true, "ABS": true,
	"NUMERIC": true, "DECIMAL": true, "DOUBLE": true, "PRECISION": true, "REAL": true, "FLOAT": true, "INT": true, "INTEGER": true, "BIGINT": true,
}

func roundHasDateContext(args [][]sqlToken) bool {
	if len(args) >= 2 {
		for _, t := range args[1] {
			if t.isStringLit() {
				return true
			}
		}
	}
	for _, t := range args[0] {
		if t.isKind(sqlTokWord) && sqlDateRoundMarkers[t.upper] {
			return true
		}
	}
	return false
}

func arg0HasNestedRoundCall(arg0 []sqlToken, i int) bool {
	return arg0[i].isWord("ROUND") && i+1 < len(arg0) && arg0[i+1].isLParen()
}

func arg0TokenHasDivOrMul(arg0 []sqlToken, i int, nestedRound bool) bool {
	t := arg0[i]
	return t.isOp("/") || (nestedRound && t.isOp("*") && !isCountStarToken(arg0, i))
}

func isTrivialDateOrIntRound(args [][]sqlToken, divVars map[string]bool) bool {
	if roundHasDateContext(args) {
		return true
	}
	arg0 := args[0]
	nestedRound := containsNestedRound(arg0)
	var hasDivOrMul, usesDivVar, hasOperand bool
	for i, t := range arg0 {
		hasDivOrMul = hasDivOrMul || arg0TokenHasDivOrMul(arg0, i, nestedRound)
		hasOperand = hasOperand || arg0HasNestedRoundCall(arg0, i)
		if isNonTrivialNumericToken(arg0, i) {
			hasOperand = true
			usesDivVar = usesDivVar || divVars[t.lower]
		}
	}
	return !(hasOperand && (hasDivOrMul || usesDivVar))
}

func isCountStarToken(tokens []sqlToken, starIdx int) bool {
	return starIdx >= 2 && tokens[starIdx-1].isLParen() && tokens[starIdx-2].isWord("COUNT")
}

func containsNestedRound(tokens []sqlToken) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].isWord("ROUND") && tokens[i+1].isLParen() {
			return true
		}
	}
	return false
}

func isNonTrivialNumericToken(tokens []sqlToken, i int) bool {
	t := tokens[i]
	if t.isKind(sqlTokNumber) {
		return strings.Contains(t.raw, ".")
	}
	if t.isKind(sqlTokQuotedIdent) {
		return true
	}
	if !t.isKind(sqlTokWord) || sqlRoundAggOrCastHelpers[t.upper] {
		return false
	}
	if i > 0 && (tokens[i-1].isOp("::") || tokens[i-1].isWord("AS")) {
		return false
	}
	return true
}

func skipSQLTypeCast(stmt []sqlToken, idx int) int {
	for idx < len(stmt) && stmt[idx].isOp("::") {
		idx++
		for idx < len(stmt) && stmt[idx].isKind(sqlTokWord) {
			idx++
		}
		if idx < len(stmt) && stmt[idx].isLParen() {
			if _, closeIdx, ok := extractSQLParenGroup(stmt, idx); ok {
				idx = closeIdx + 1
			}
		}
	}
	return idx
}

func isExactEqualityOp(tok sqlToken) bool {
	return tok.isOp("=") || tok.isOp("<>") || tok.isOp("!=")
}

var updateSetExitWords = map[string]bool{
	"WHERE": true, "RETURNING": true, "FROM": true,
}

func computeUpdateSetAssignPositions(stmt []sqlToken) map[int]bool {
	assignEq := make(map[int]bool)
	inSet := false
	depth := 0
	for i, tok := range stmt {
		if d := sqlParenDepthDelta[tok.kind]; d != 0 {
			depth = max(0, depth+d)
			continue
		}
		if depth != 0 {
			continue
		}
		if tok.isWord("SET") {
			inSet = true
		} else if tok.isKind(sqlTokWord) && updateSetExitWords[tok.upper] {
			inSet = false
		} else if inSet && tok.isOp("=") {
			assignEq[i] = true
		}
	}
	return assignEq
}

func isPLpgSQLStatementAssignEq(stmt []sqlToken, eqIdx int) bool {
	return eqIdx == 1 && stmt[0].isIdent() && stmt[eqIdx].isOp("=")
}

func hasDirectRoundComparison(stmt []sqlToken, roundIdx, afterIdx int, setAssigns map[int]bool) bool {
	if afterIdx < len(stmt) && isExactEqualityOp(stmt[afterIdx]) {
		return true
	}
	prev := roundIdx - 1
	for prev >= 0 && stmt[prev].isLParen() {
		prev--
	}
	return prev >= 0 && isExactEqualityOp(stmt[prev]) && !setAssigns[prev] && !isPLpgSQLStatementAssignEq(stmt, prev)
}

func extractRoundedAliasName(in roundTargetInput) (name string, persistent bool) {
	stmt := in.stmt
	if in.afterIdx+1 < len(stmt) && stmt[in.afterIdx].isWord("AS") && stmt[in.afterIdx+1].isIdent() {
		return stmt[in.afterIdx+1].lower, in.persistAlias
	}
	if in.roundIdx >= 2 && stmt[0].isIdent() && (stmt[1].isOp(":=") || stmt[1].isOp("=")) {
		return stmt[0].lower, true
	}
	if in.afterIdx+1 < len(stmt) && stmt[in.afterIdx].isWord("INTO") && stmt[in.afterIdx+1].isIdent() {
		return stmt[in.afterIdx+1].lower, true
	}
	return "", false
}

func recordRoundedTargetAlias(in roundTargetInput) {
	name, persistent := extractRoundedAliasName(in)
	if name == "" {
		return
	}
	in.stmtRounded[name] = in.line
	if persistent {
		in.persistentRounded[name] = in.line
	}
}

func findRoundedAliasComparisons(stmt []sqlToken, setAssigns map[int]bool, roundedAliases map[string]int) []sqlHighOrderFinding {
	if len(roundedAliases) == 0 {
		return nil
	}
	var out []sqlHighOrderFinding
	for i, tok := range stmt {
		if !isExactEqualityOp(tok) || setAssigns[i] || isPLpgSQLStatementAssignEq(stmt, i) {
			continue
		}
		if matchesRoundedLeftSide(stmt, i-1, roundedAliases) || matchesRoundedRightSide(stmt, i+1, roundedAliases) {
			out = append(out, newDoubleRoundingFinding(tok.line))
		}
	}
	return out
}

func matchesRoundedLeftSide(stmt []sqlToken, idx int, roundedAliases map[string]int) bool {
	if idx < 0 || idx >= len(stmt) || !stmt[idx].isIdent() {
		return false
	}
	_, ok := roundedAliases[stmt[idx].lower]
	return ok
}

func matchesRoundedRightSide(stmt []sqlToken, idx int, roundedAliases map[string]int) bool {
	if idx < 0 || idx >= len(stmt) || !stmt[idx].isIdent() {
		return false
	}
	if idx+2 < len(stmt) && stmt[idx+1].isDot() && stmt[idx+2].isIdent() {
		_, ok := roundedAliases[stmt[idx+2].lower]
		return ok
	}
	_, ok := roundedAliases[stmt[idx].lower]
	return ok
}

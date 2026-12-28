package analyzer

import (
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

type sqlHighOrderFinding struct {
	ruleID string
	line   int
	symbol string
	msg    string
	conf   string
}

type goSQLCallSite struct {
	pos token.Pos
	sql string
}

type sqlLockScopeStmt struct {
	pos    token.Pos
	tokens []sqlToken
}

type rrWindowEval struct {
	forShareLine    int
	forSharePos     token.Pos
	lockedTables    map[string]bool
	readTables      map[string]int
	readPos         map[string]token.Pos
	hasVersionGuard bool
}

type rrHit struct {
	line   int
	pos    token.Pos
	symbol string
	msg    string
}

func tokenizeSQLWithLineOffset(src string, startLine int) []sqlToken {
	tokens := tokenizeSQL(src)
	if startLine <= 1 {
		return tokens
	}
	delta := startLine - 1
	for i := range tokens {
		tokens[i].line += delta
	}
	return tokens
}

func checkGoRepeatableRead(
	fset *token.FileSet,
	fnName string,
	rrPos token.Pos,
	calls []goSQLCallSite,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	var scopes []sqlLockScopeStmt
	for _, c := range calls {
		for _, stmt := range splitSQLStatements(tokenizeSQL(c.sql)) {
			if stmtHasIsolationLevel(stmt, "REPEATABLE", "READ") && !rrPos.IsValid() {
				rrPos = c.pos
			}
			scopes = append(scopes, sqlLockScopeStmt{pos: c.pos, tokens: stmt})
		}
	}
	if !rrPos.IsValid() {
		return
	}
	if hit, ok := evaluateRepeatableReadWindow(scopes, fset.Position(rrPos).Line); ok {
		addTag("sql")
		addFinding(policy.RuleSQLRepeatableReadStaleLock, hit.pos, fnName, hit.msg, "high")
	}
}

func detectSQLRepeatableReadStaleLock(tokens []sqlToken) []sqlHighOrderFinding {
	var out []sqlHighOrderFinding
	for _, tok := range tokens {
		if tok.isDollarBlock() {
			inner := tokenizeSQLWithLineOffset(tok.raw, tok.line)
			out = append(out, scanSQLRepeatableReadScope(splitSQLStatements(inner))...)
		}
	}
	topStmts := make([][]sqlToken, 0, len(tokens)/8+1)
	for _, stmt := range splitSQLStatements(tokens) {
		topStmts = append(topStmts, stripDollarBlockTokens(stmt))
	}
	return append(out, scanSQLRepeatableReadScope(topStmts)...)
}

func stripDollarBlockTokens(stmt []sqlToken) []sqlToken {
	out := make([]sqlToken, 0, len(stmt))
	for _, t := range stmt {
		if !t.isDollarBlock() {
			out = append(out, t)
		}
	}
	return out
}

type rrScopeTracker struct {
	inRR   bool
	rrLine int
	window []sqlLockScopeStmt
	out    []sqlHighOrderFinding
}

func (tr *rrScopeTracker) flush() {
	if tr.inRR && len(tr.window) > 0 {
		if hit, ok := evaluateRepeatableReadWindow(tr.window, tr.rrLine); ok {
			tr.out = append(tr.out, sqlHighOrderFinding{
				ruleID: policy.RuleSQLRepeatableReadStaleLock,
				line:   hit.line,
				symbol: hit.symbol,
				msg:    hit.msg,
				conf:   "high",
			})
		}
	}
	tr.inRR = false
	tr.rrLine = 0
	tr.window = nil
}

func (tr *rrScopeTracker) step(stmt []sqlToken) {
	if len(stmt) == 0 {
		return
	}
	if isTxEndStmt(stmt) || stmtHasIsolationLevel(stmt, "SERIALIZABLE", "") || stmtHasIsolationLevel(stmt, "READ", "COMMITTED") {
		tr.flush()
		return
	}
	if stmtHasIsolationLevel(stmt, "REPEATABLE", "READ") {
		if tr.inRR && isTxStartStmt(stmt) {
			tr.flush()
		}
		tr.inRR = true
		tr.rrLine = stmt[0].line
	}
	if tr.inRR {
		tr.window = append(tr.window, sqlLockScopeStmt{tokens: stmt})
	}
}

func scanSQLRepeatableReadScope(stmts [][]sqlToken) []sqlHighOrderFinding {
	tr := &rrScopeTracker{}
	for _, stmt := range stmts {
		tr.step(stmt)
	}
	tr.flush()
	return tr.out
}

func isTxStartStmt(stmt []sqlToken) bool {
	return stmt[0].isWord("BEGIN") || (stmt[0].isWord("START") && len(stmt) > 1 && stmt[1].isWord("TRANSACTION"))
}

var txEndWords = map[string]bool{
	"COMMIT": true, "ROLLBACK": true, "ABORT": true,
}

func isTxEndStmt(stmt []sqlToken) bool {
	if stmt[0].isKind(sqlTokWord) && txEndWords[stmt[0].upper] {
		return true
	}
	return stmt[0].isWord("END") && (len(stmt) == 1 || (len(stmt) > 1 && stmt[1].isWord("TRANSACTION")))
}

func stmtHasIsolationLevel(stmt []sqlToken, first, second string) bool {
	for i := 0; i < len(stmt); i++ {
		if !stmt[i].isWord(first) {
			continue
		}
		if second == "" || (i+1 < len(stmt) && stmt[i+1].isWord(second)) {
			return true
		}
	}
	return false
}

func evaluateRepeatableReadWindow(stmts []sqlLockScopeStmt, rrLine int) (rrHit, bool) {
	ev := rrWindowEval{
		lockedTables: make(map[string]bool),
		readTables:   make(map[string]int),
		readPos:      make(map[string]token.Pos),
	}
	for _, st := range stmts {
		ev.inspectStmt(st)
	}
	if ev.forShareLine > 0 {
		return rrHit{
			line:   ev.forShareLine,
			pos:    ev.forSharePos,
			symbol: "repeatable_read_for_share",
			msg:    "REPEATABLE READ transaction uses FOR SHARE row locking; PostgreSQL repeatable-read snapshots remain stale against concurrent sibling commits (use SERIALIZABLE or explicit version/CAS guard)",
		}, true
	}
	if len(ev.lockedTables) == 0 || ev.hasVersionGuard {
		return rrHit{}, false
	}
	for tbl, rdLine := range ev.readTables {
		if !ev.lockedTables[tbl] {
			return rrHit{
				line:   max(rdLine, rrLine),
				pos:    ev.readPos[tbl],
				symbol: tbl,
				msg:    "REPEATABLE READ transaction locks one table with FOR UPDATE while reading un-locked sibling table \"" + tbl + "\" without conflict-version guard; snapshot staleness risks write skew across concurrent commits",
			}, true
		}
	}
	return rrHit{}, false
}

func (ev *rrWindowEval) inspectStmt(st sqlLockScopeStmt) {
	if stmtHasVersionGuard(st.tokens) {
		ev.hasVersionGuard = true
	}
	ctes := make(map[string]bool)
	if len(st.tokens) > 0 && st.tokens[0].isWord("WITH") {
		collectCTEChain(st.tokens, 1, ctes)
	}
	stmtTables, aliasMap := collectSelectFromJoinTables(st.tokens, ctes)
	for tbl, ln := range stmtTables {
		if _, seen := ev.readTables[tbl]; !seen {
			ev.readTables[tbl] = ln
			ev.readPos[tbl] = st.pos
		}
	}
	ev.scanLockClauses(st, stmtTables, aliasMap)
}

func (ev *rrWindowEval) scanLockClauses(st sqlLockScopeStmt, stmtTables map[string]int, aliasMap map[string]string) {
	tokens := st.tokens
	for i := 0; i+1 < len(tokens); i++ {
		if !tokens[i].isWord("FOR") {
			continue
		}
		if line, ok := matchForShareClause(tokens, i); ok {
			if ev.forShareLine == 0 {
				ev.forShareLine = line
				ev.forSharePos = st.pos
			}
			continue
		}
		if ofIdx, ok := matchForUpdateClause(tokens, i); ok {
			ev.recordForUpdateTables(tokens, ofIdx, stmtTables, aliasMap)
		}
	}
}

func matchForShareClause(tokens []sqlToken, i int) (int, bool) {
	j := i + 1
	if j < len(tokens) && tokens[j].isWord("KEY") {
		j++
	}
	if j < len(tokens) && tokens[j].isWord("SHARE") {
		return tokens[i].line, true
	}
	return 0, false
}

func matchForUpdateClause(tokens []sqlToken, i int) (int, bool) {
	j := i + 1
	if j+1 < len(tokens) && tokens[j].isWord("NO") && tokens[j+1].isWord("KEY") {
		j += 2
	}
	if j < len(tokens) && tokens[j].isWord("UPDATE") {
		return j + 1, true
	}
	return 0, false
}

var sqlForUpdateStopWords = map[string]bool{
	"NOWAIT": true, "SKIP": true, "LOCKED": true, "WAIT": true, "ORDER": true, "LIMIT": true,
}

func (ev *rrWindowEval) recordForUpdateTables(tokens []sqlToken, afterUpdate int, stmtTables map[string]int, aliasMap map[string]string) {
	if afterUpdate < len(tokens) && tokens[afterUpdate].isWord("OF") {
		for k := afterUpdate + 1; k < len(tokens); k++ {
			if tokens[k].isComma() {
				continue
			}
			if !tokens[k].isIdent() || sqlForUpdateStopWords[tokens[k].upper] {
				break
			}
			ref := tokens[k].lower
			if resolved, ok := aliasMap[ref]; ok {
				ref = resolved
			}
			ev.lockedTables[ref] = true
		}
		return
	}
	for tbl := range stmtTables {
		ev.lockedTables[tbl] = true
	}
}

func collectSelectFromJoinTables(tokens []sqlToken, ctes map[string]bool) (map[string]int, map[string]string) {
	tables := make(map[string]int)
	aliasMap := make(map[string]string)
	inSelect := false
	for i, tok := range tokens {
		if tok.isWord("SELECT") {
			inSelect = true
		}
		if !inSelect || (!tok.isWord("FROM") && !tok.isWord("JOIN")) {
			continue
		}
		if i > 0 && tokens[i-1].isWord("DISTINCT") {
			continue
		}
		stepSelectFromJoinTable(tokens, i+1, ctes, tables, aliasMap)
	}
	return tables, aliasMap
}

func stepSelectFromJoinTable(tokens []sqlToken, pos int, ctes map[string]bool, tables map[string]int, aliasMap map[string]string) {
	for pos < len(tokens) && (tokens[pos].isWord("ONLY") || tokens[pos].isWord("LATERAL")) {
		pos++
	}
	schema, tbl, nextIdx, ok := readQualifiedSQLName(tokens, pos)
	if !ok || (nextIdx < len(tokens) && tokens[nextIdx].isLParen()) || isIgnoredSQLTableRef(schema, tbl, ctes) {
		return
	}
	fullTbl := tbl
	if schema != "" {
		fullTbl = schema + "." + tbl
	}
	if _, seen := tables[fullTbl]; !seen {
		tables[fullTbl] = tokens[pos].line
	}
	aliasMap[tbl] = fullTbl
	aliasMap[fullTbl] = fullTbl
	recordTableAlias(tokens, nextIdx, fullTbl, aliasMap)
}

var sqlAliasStopWords = map[string]bool{
	"ON": true, "USING": true, "WHERE": true, "GROUP": true, "HAVING": true,
	"ORDER": true, "LIMIT": true, "OFFSET": true, "UNION": true, "INTERSECT": true,
	"EXCEPT": true, "FOR": true, "JOIN": true, "LEFT": true, "RIGHT": true,
	"INNER": true, "OUTER": true, "CROSS": true, "FULL": true, "NATURAL": true,
	"SET": true, "VALUES": true, "RETURNING": true,
}

func recordTableAlias(tokens []sqlToken, idx int, fullTbl string, aliasMap map[string]string) {
	if next, ok := matchSQLKeyword(tokens, idx, "AS"); ok {
		idx = next
	}
	if idx < len(tokens) && tokens[idx].isIdent() && !sqlAliasStopWords[tokens[idx].upper] {
		aliasMap[tokens[idx].lower] = fullTbl
	}
}

var sqlVersionGuardCols = map[string]bool{
	"version": true, "row_version": true, "lock_version": true, "opt_version": true,
	"revision": true, "etag": true, "generation": true, "cas_version": true,
}

func isVersionColName(name string) bool {
	return sqlVersionGuardCols[name] || strings.HasSuffix(name, "_version")
}

func stmtHasVersionGuard(tokens []sqlToken) bool {
	if len(tokens) == 0 || (!tokens[0].isWord("UPDATE") && !tokens[0].isWord("DELETE")) {
		return false
	}
	for i, tok := range tokens {
		if tok.isWord("WHERE") {
			return whereClauseHasVersionEq(tokens[i+1:])
		}
	}
	return false
}

func whereClauseHasVersionEq(tokens []sqlToken) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].isIdent() && isVersionColName(tokens[i].lower) && tokens[i+1].isOp("=") {
			return true
		}
	}
	return false
}

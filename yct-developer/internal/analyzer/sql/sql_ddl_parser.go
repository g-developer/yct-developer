package sql

import (
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func registerSQLRelation(tables map[string]map[string]bool, schema, name string) string {
	name = strings.ToLower(name)
	if tables[name] == nil {
		tables[name] = make(map[string]bool)
	}
	if schema != "" {
		qual := strings.ToLower(schema) + "." + name
		if tables[qual] == nil {
			tables[qual] = tables[name]
		}
	}
	return name
}

func matchSQLKeyword(tokens []sqlToken, idx int, word string) (int, bool) {
	if idx < len(tokens) && tokens[idx].isWord(word) {
		return idx + 1, true
	}
	return idx, false
}

func skipSQLKeywords(tokens []sqlToken, idx int, words ...string) int {
	pos := idx
	for _, w := range words {
		next, ok := matchSQLKeyword(tokens, pos, w)
		if !ok {
			return idx
		}
		pos = next
	}
	return pos
}

func readQualifiedSQLName(tokens []sqlToken, idx int) (schema, name string, nextIdx int, ok bool) {
	if idx >= len(tokens) || !tokens[idx].isIdent() {
		return "", "", idx, false
	}
	if idx+2 < len(tokens) && tokens[idx+1].isDot() && tokens[idx+2].isIdent() {
		return tokens[idx].lower, tokens[idx+2].lower, idx + 3, true
	}
	return "", tokens[idx].lower, idx + 1, true
}

func extractSQLCTENames(sqlText string) map[string]bool {
	tokens := tokenizeSQL(sqlText)
	ctes := make(map[string]bool)
	depth := 0
	for i, tok := range tokens {
		if d := sqlParenDepthDelta[tok.kind]; d != 0 {
			depth = max(0, depth+d)
			continue
		}
		if depth == 0 && tok.isWord("WITH") {
			collectCTEChain(tokens, i+1, ctes)
			break
		}
	}
	return ctes
}

func collectCTEChain(tokens []sqlToken, idx int, ctes map[string]bool) {
	if next, ok := matchSQLKeyword(tokens, idx, "RECURSIVE"); ok {
		idx = next
	}
	for idx < len(tokens) {
		nextIdx, cont := collectSingleCTE(tokens, idx, ctes)
		if !cont {
			return
		}
		idx = nextIdx
	}
}

func skipOptionalParens(tokens []sqlToken, idx int) (int, bool) {
	if idx < len(tokens) && tokens[idx].isLParen() {
		_, closeIdx, ok := extractSQLParenGroup(tokens, idx)
		return closeIdx + 1, ok
	}
	return idx, true
}

func collectSingleCTE(tokens []sqlToken, idx int, ctes map[string]bool) (int, bool) {
	if idx >= len(tokens) || !tokens[idx].isIdent() {
		return idx, false
	}
	name := tokens[idx].lower
	idx, ok := skipOptionalParens(tokens, idx+1)
	if !ok {
		return idx, false
	}
	idx, ok = matchSQLKeyword(tokens, idx, "AS")
	if !ok {
		return idx, false
	}
	idx = skipMaterializedHint(tokens, idx)
	_, closeIdx, ok := extractSQLParenGroup(tokens, idx)
	if !ok {
		return idx, false
	}
	ctes[name] = true
	idx = closeIdx + 1
	return idx + 1, idx < len(tokens) && tokens[idx].isComma()
}

func skipMaterializedHint(tokens []sqlToken, idx int) int {
	if next, ok := matchSQLKeyword(tokens, idx, "NOT"); ok {
		idx = next
	}
	if next, ok := matchSQLKeyword(tokens, idx, "MATERIALIZED"); ok {
		idx = next
	}
	return idx
}

func parseSQLTablesInto(src, rel string, tables map[string]map[string]bool) []astcore.Finding {
	normRel := filepath.ToSlash(rel)
	var findings []astcore.Finding
	for _, stmt := range splitSQLStatements(tokenizeSQL(src)) {
		if len(stmt) < 2 || !stmt[0].isKind(sqlTokWord) {
			continue
		}
		if fn := ddlStmtRegistry[stmt[0].upper]; fn != nil {
			findings = append(findings, fn(stmt, normRel, tables)...)
		}
	}
	return findings
}

var ddlStmtRegistry = map[string]func([]sqlToken, string, map[string]map[string]bool) []astcore.Finding{
	"CREATE": parseSQLCreateStmt,
	"ALTER": func(stmt []sqlToken, _ string, tables map[string]map[string]bool) []astcore.Finding {
		parseSQLAlterStmt(stmt, tables)
		return nil
	},
}

var sqlCreateTablePrefixes = map[string]bool{
	"UNLOGGED": true, "TEMP": true, "TEMPORARY": true,
}

func advanceCreateObjectHeader(stmt []sqlToken) int {
	idx := 1
	if idx < len(stmt) && stmt[idx].isKind(sqlTokWord) && sqlCreateTablePrefixes[stmt[idx].upper] {
		idx++
	} else {
		idx = skipSQLKeywords(stmt, idx, "OR", "REPLACE")
	}
	if next, ok := matchSQLKeyword(stmt, idx, "MATERIALIZED"); ok {
		idx = next
	}
	return idx
}

func parseSQLCreateStmt(stmt []sqlToken, normRel string, tables map[string]map[string]bool) []astcore.Finding {
	idx := advanceCreateObjectHeader(stmt)
	if idx >= len(stmt) {
		return nil
	}
	if stmt[idx].isWord("VIEW") {
		idx = skipSQLKeywords(stmt, idx+1, "IF", "NOT", "EXISTS")
		if schema, name, _, ok := readQualifiedSQLName(stmt, idx); ok {
			registerSQLRelation(tables, schema, name)
		}
		return nil
	}
	if !stmt[idx].isWord("TABLE") {
		return nil
	}
	idx = skipSQLKeywords(stmt, idx+1, "IF", "NOT", "EXISTS")
	schema, name, nextIdx, ok := readQualifiedSQLName(stmt, idx)
	if !ok {
		return nil
	}
	curTable := registerSQLRelation(tables, schema, name)
	if nextIdx < len(stmt) && stmt[nextIdx].isLParen() {
		if body, _, hasBody := extractSQLParenGroup(stmt, nextIdx); hasBody {
			return parseCreateTableBody(body, normRel, curTable, tables[curTable])
		}
	}
	return nil
}

var sqlAlterSkippedAddKeywords = map[string]bool{
	"CONSTRAINT": true, "PRIMARY": true, "FOREIGN": true,
	"UNIQUE": true, "CHECK": true, "EXCLUDE": true, "PERIOD": true,
}

func parseSQLAlterStmt(stmt []sqlToken, tables map[string]map[string]bool) {
	if _, ok := matchSQLKeyword(stmt, 1, "TABLE"); !ok {
		return
	}
	idx := skipSQLKeywords(stmt, 2, "IF", "EXISTS")
	if next, ok := matchSQLKeyword(stmt, idx, "ONLY"); ok {
		idx = next
	}
	schema, name, nextIdx, ok := readQualifiedSQLName(stmt, idx)
	if !ok {
		return
	}
	tbl := registerSQLRelation(tables, schema, name)
	for _, action := range splitSQLTopLevelComma(stmt[nextIdx:]) {
		recordAlterAddColumn(action, tables[tbl])
	}
}

func recordAlterAddColumn(action []sqlToken, cols map[string]bool) {
	idx, ok := matchSQLKeyword(action, 0, "ADD")
	if !ok {
		return
	}
	if next, hasCol := matchSQLKeyword(action, idx, "COLUMN"); hasCol {
		idx = next
	}
	idx = skipSQLKeywords(action, idx, "IF", "NOT", "EXISTS")
	if idx >= len(action) || !action[idx].isIdent() {
		return
	}
	if action[idx].isKind(sqlTokWord) && sqlAlterSkippedAddKeywords[action[idx].upper] {
		return
	}
	cols[action[idx].lower] = true
}

var sqlTableConstraintStartKeywords = map[string]bool{
	"CONSTRAINT": true, "PRIMARY": true, "FOREIGN": true, "UNIQUE": true,
	"CHECK": true, "EXCLUDE": true, "INDEX": true, "LIKE": true, "PERIOD": true,
}

func collectDeclaredTableCols(items [][]sqlToken, cols map[string]bool) bool {
	hasLike := false
	for _, item := range items {
		if len(item) == 0 {
			continue
		}
		if item[0].isWord("LIKE") {
			hasLike = true
			continue
		}
		if item[0].isKind(sqlTokWord) && sqlTableConstraintStartKeywords[item[0].upper] {
			continue
		}
		if item[0].isIdent() && len(item) >= 2 {
			cols[item[0].lower] = true
		}
	}
	return hasLike
}

func parseCreateTableBody(body []sqlToken, normRel, curTable string, cols map[string]bool) []astcore.Finding {
	items := splitSQLTopLevelComma(body)
	if collectDeclaredTableCols(items, cols) || len(cols) == 0 {
		return nil
	}
	var findings []astcore.Finding
	for _, item := range items {
		if colList, ok := extractTableConstraintCols(item); ok {
			findings = append(findings, checkSQLConstraintEntries(colList, normRel, curTable, cols)...)
		}
	}
	return findings
}

func extractTableConstraintCols(item []sqlToken) ([]sqlToken, bool) {
	if len(item) == 0 {
		return nil, false
	}
	idx := 0
	if item[0].isWord("CONSTRAINT") {
		if len(item) < 3 || !item[1].isIdent() {
			return nil, false
		}
		idx = 2
	}
	if idx >= len(item) || !item[idx].isKind(sqlTokWord) {
		return nil, false
	}
	fn := constraintHeaderRegistry[item[idx].upper]
	if fn == nil {
		return nil, false
	}
	nextIdx, ok := fn(item, idx)
	if !ok || nextIdx >= len(item) || !item[nextIdx].isLParen() {
		return nil, false
	}
	inner, _, ok := extractSQLParenGroup(item, nextIdx)
	return inner, ok
}

var constraintHeaderRegistry = map[string]func([]sqlToken, int) (int, bool){
	"PRIMARY": advanceKeyConstraintHeader,
	"FOREIGN": advanceKeyConstraintHeader,
	"UNIQUE":  advanceUniqueConstraintHeader,
	"INDEX":   advanceIndexConstraintHeader,
}

func advanceKeyConstraintHeader(item []sqlToken, idx int) (int, bool) {
	next, ok := matchSQLKeyword(item, idx+1, "KEY")
	if !ok {
		return idx, false
	}
	if _, isUsing := matchSQLKeyword(item, next, "USING"); isUsing {
		return next, false
	}
	return next, true
}

func advanceUniqueConstraintHeader(item []sqlToken, idx int) (int, bool) {
	pos := idx + 1
	for pos < len(item) && (item[pos].isWord("NULLS") || item[pos].isWord("NOT") || item[pos].isWord("DISTINCT")) {
		pos++
	}
	return pos, true
}

func advanceIndexConstraintHeader(item []sqlToken, idx int) (int, bool) {
	pos := idx + 1
	if pos < len(item) && item[pos].isIdent() && !item[pos].isWord("USING") {
		pos++
	}
	if next, ok := matchSQLKeyword(item, pos, "USING"); ok && next < len(item) {
		pos = next + 1
	}
	return pos, true
}

func checkSQLConstraintEntries(colList []sqlToken, normRel, curTable string, cols map[string]bool) []astcore.Finding {
	var findings []astcore.Finding
	for _, entry := range splitSQLTopLevelComma(colList) {
		if len(entry) == 0 || entry[0].isLParen() || !entry[0].isIdent() {
			continue
		}
		if len(entry) > 1 && entry[1].isLParen() {
			continue
		}
		col := entry[0].lower
		if col != "" && !cols[col] {
			findings = append(findings, astcore.Finding{
				RuleID:     policy.RuleSQLSchemaDrift,
				File:       normRel,
				Line:       entry[0].line,
				Symbol:     curTable + "." + col,
				Message:    "SQL constraint in table \"" + curTable + "\" references undeclared column \"" + col + "\"",
				Confidence: "high",
			})
		}
	}
	return findings
}

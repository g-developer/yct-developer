package crosslang

import (
	"regexp"
	"strconv"
	"strings"
)

func scanSQLQuotedEnd(src string, i int, quote byte) int {
	i++
	for i < len(src) {
		if src[i] == quote {
			i++
			if i < len(src) && src[i] == quote {
				i++
				continue
			}
			return i
		}
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
		} else {
			i++
		}
	}
	return i
}

func scanSQLBlockCommentEnd(src string, i int) int {
	depth := 1
	i += 2
	for i < len(src) && depth > 0 {
		if strings.HasPrefix(src[i:], "/*") {
			depth++
			i += 2
		} else if strings.HasPrefix(src[i:], "*/") {
			depth--
			i += 2
		} else {
			i++
		}
	}
	return i
}

func scanSQLLineCommentEnd(src string, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

func isSQLIdentChar(ch byte, allowDigit bool) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || (allowDigit && ch >= '0' && ch <= '9')
}

func scanSQLDollarTagEnd(src string, i int) (int, bool) {
	end := i + 1
	for end < len(src) && isSQLIdentChar(src[end], end > i+1) {
		end++
	}
	if end >= len(src) || src[end] != '$' {
		return i + 1, false
	}
	tag := src[i : end+1]
	if closeIdx := strings.Index(src[end+1:], tag); closeIdx >= 0 {
		return end + 1 + closeIdx + len(tag), true
	}
	return len(src), true
}

func stepMaskSQLNonCode(src string, i int, blank func(int, int)) int {
	if src[i] == '\'' || src[i] == '"' {
		next := scanSQLQuotedEnd(src, i, src[i])
		if src[i] == '\'' {
			blank(i, next)
		}
		return next
	}
	if strings.HasPrefix(src[i:], "--") {
		next := scanSQLLineCommentEnd(src, i)
		blank(i, next)
		return next
	}
	if strings.HasPrefix(src[i:], "/*") {
		next := scanSQLBlockCommentEnd(src, i)
		blank(i, next)
		return next
	}
	if src[i] == '$' {
		next, matched := scanSQLDollarTagEnd(src, i)
		if matched {
			blank(i, next)
		}
		return next
	}
	return i + 1
}

func maskSQLNonCode(src string) string {
	buf := []byte(src)
	blank := func(start, end int) {
		copy(buf[start:end], maskNonCode(src[start:end], advancedSQLMaskSpan))
	}
	for i := 0; i < len(src); {
		i = stepMaskSQLNonCode(src, i, blank)
	}
	return string(buf)
}

func scanSQLIdentTokenEnd(code string, i int) int {
	for i < len(code) && isSQLIdentChar(code[i], true) {
		i++
	}
	return i
}

// SQL uses byte-stable masks so comments/literals cannot become findings or move anchors.
func advancedSQLTokens(src string) []advancedSQLToken {
	code := maskSQLNonCode(src)
	var tokens []advancedSQLToken
	for i := 0; i < len(code); {
		if code[i] <= ' ' {
			i++
			continue
		}
		start := i
		if code[i] == '"' {
			i = scanSQLQuotedEnd(code, i, '"')
		} else if isSQLIdentChar(code[i], true) {
			i = scanSQLIdentTokenEnd(code, i)
		} else {
			i++
		}
		tokens = append(tokens, advancedSQLToken{strings.ToUpper(code[start:i]), start})
	}
	return tokens
}

type advSQLAddFn func(id string, domain Domain, subject string, tok advancedSQLToken, detail, action string)

var sqlDeepOffsetFollowTokens = map[string]bool{
	"ROWS": true, "ROW": true, "LIMIT": true, "FETCH": true, ")": true, ";": true, "FOR": true,
}

func checkSQLDeepOffsetTokens(stmt []advancedSQLToken, add advSQLAddFn) {
	selectSeen := false
	for i, t := range stmt {
		if t.text == "SELECT" {
			selectSeen = true
		}
		if t.text != "OFFSET" || !selectSeen || i+1 >= len(stmt) {
			continue
		}
		n, err := strconv.Atoi(stmt[i+1].text)
		if err != nil || n < 1000 {
			continue
		}
		if i+2 < len(stmt) && !sqlDeepOffsetFollowTokens[stmt[i+2].text] {
			continue
		}
		add(SigAlgoLargeContainerDegrade, DomainAlgorithmHotDS, "sql.deep_offset", t,
			"Explicit deep OFFSET "+strconv.Itoa(n)+" can scan and discard many rows; actual cost depends on the plan and data volume.",
			"Confirm the execution plan and table volume; consider indexed keyset pagination or a deferred join.")
	}
}

var sqlSkippedAddKeywords = map[string]bool{
	"CONSTRAINT": true, "CHECK": true, "PRIMARY": true, "FOREIGN": true, "UNIQUE": true,
}

func scanSQLAddColumnModifiers(part []advancedSQLToken, start int) (notNull, hasDefault bool) {
	nesting := 0
	for k := start; k < len(part); k++ {
		switch part[k].text {
		case "(":
			nesting++
		case ")":
			nesting--
		case "DEFAULT":
			if nesting == 0 {
				hasDefault = true
			}
		case "NOT":
			if nesting == 0 && k+1 < len(part) && part[k+1].text == "NULL" {
				notNull = true
			}
		}
	}
	return notNull, hasDefault
}

func checkSQLAlterAddItem(part []advancedSQLToken, add advSQLAddFn) {
	j := 1
	if part[j].text == "COLUMN" {
		j++
	}
	if j >= len(part) || sqlSkippedAddKeywords[part[j].text] {
		return
	}
	notNull, hasDefault := scanSQLAddColumnModifiers(part, j+1)
	if notNull && !hasDefault {
		add(SigSQLMigrationNotNull, DomainDataPipeline, "sql.migration.add_not_null", part[0],
			"Migration adds a NOT NULL column without a DEFAULT in this ALTER item; existing rows and validation/locking need review.",
			"Confirm existing rows, database/version and table volume; consider nullable expansion, backfill and later constraint validation.")
	}
}

func checkSQLAlterItem(part []advancedSQLToken, add advSQLAddFn) {
	if len(part) < 2 {
		return
	}
	if part[0].text == "DROP" && part[1].text == "COLUMN" {
		add(SigSQLMigrationDrop, DomainDataPipeline, "sql.migration.drop_column", part[0],
			"Migration drops a column; deployed readers/writers and database lock behavior require confirmation.",
			"Use expand–migrate–contract; confirm all consumers, database/version, table volume and recovery before dropping data.")
	}
	if part[0].text == "ADD" {
		checkSQLAlterAddItem(part, add)
	}
}

var sqlAlterActionKeywords = map[string]bool{
	"ADD": true, "DROP": true, "ALTER": true, "RENAME": true,
}

func normalizeAdvSQLIdent(raw string) string {
	return strings.Trim(raw, `"`)
}

func readAdvSQLTableName(stmt []advancedSQLToken, idx int) (qualified, bare string, ok bool) {
	if idx < 0 || idx >= len(stmt) {
		return "", "", false
	}
	first := normalizeAdvSQLIdent(stmt[idx].text)
	if first == "" || first == "(" || first == ";" {
		return "", "", false
	}
	if idx+2 < len(stmt) && stmt[idx+1].text == "." {
		second := normalizeAdvSQLIdent(stmt[idx+2].text)
		if second == "" {
			return "", "", false
		}
		return first + "." + second, second, true
	}
	return first, first, true
}

func isCreatedMigrationTable(createdTables map[string]bool, qual, bare string) bool {
	if len(createdTables) == 0 {
		return false
	}
	if createdTables[qual] {
		return true
	}
	return strings.HasPrefix(qual, "PUBLIC.") && createdTables[bare]
}

func recordCreatedTableStmt(stmt []advancedSQLToken, createdTables map[string]bool) {
	if len(stmt) < 3 || stmt[0].text != "CREATE" {
		return
	}
	i := 1
	if i < len(stmt) && (stmt[i].text == "UNLOGGED" || stmt[i].text == "TEMP" || stmt[i].text == "TEMPORARY") {
		i++
	}
	if i >= len(stmt) || stmt[i].text != "TABLE" {
		return
	}
	i++
	if i+2 < len(stmt) && stmt[i].text == "IF" && stmt[i+1].text == "NOT" && stmt[i+2].text == "EXISTS" {
		i += 3
	}
	if qual, bare, ok := readAdvSQLTableName(stmt, i); ok {
		createdTables[qual] = true
		if strings.HasPrefix(qual, "PUBLIC.") {
			createdTables[bare] = true
		}
	}
}

func checkSQLCreateIndexStmt(stmt []advancedSQLToken, createdTables map[string]bool, add advSQLAddFn) {
	if len(stmt) < 2 || stmt[0].text != "CREATE" {
		return
	}
	i := 1
	if i < len(stmt) && stmt[i].text == "UNIQUE" {
		i++
	}
	if i < len(stmt) && stmt[i].text == "INDEX" && i+1 < len(stmt) && stmt[i+1].text != "CONCURRENTLY" {
		for j := i + 1; j < len(stmt); j++ {
			if stmt[j].text == "(" {
				break
			}
			if stmt[j].text == "ON" {
				tIdx := j + 1
				if tIdx < len(stmt) && stmt[tIdx].text == "ONLY" {
					tIdx++
				}
				if qual, bare, ok := readAdvSQLTableName(stmt, tIdx); ok && isCreatedMigrationTable(createdTables, qual, bare) {
					return
				}
				break
			}
		}
		add(SigSQLMigrationIndex, DomainDataPipeline, "sql.migration.create_index", stmt[i],
			"Migration creates an index without CONCURRENTLY; lock behavior depends on the database, engine and table volume.",
			"Confirm database/version, table size and lock budget; use supported online index creation or an approved maintenance window.")
	}
}

func scanAlterTableItems(stmt []advancedSQLToken, add advSQLAddFn) {
	start, depth := -1, 0
	for i := 2; i < len(stmt); i++ {
		if stmt[i].text == "(" {
			depth++
		} else if stmt[i].text == ")" {
			depth--
		}
		if depth == 0 && start < 0 && sqlAlterActionKeywords[stmt[i].text] {
			start = i
		}
		if depth == 0 && stmt[i].text == "," && start >= 0 {
			checkSQLAlterItem(stmt[start:i], add)
			start = -1
		}
	}
	if start >= 0 {
		checkSQLAlterItem(stmt[start:], add)
	}
}

func checkSQLMigrationStmt(stmt []advancedSQLToken, createdTables map[string]bool, add advSQLAddFn) {
	recordCreatedTableStmt(stmt, createdTables)
	checkSQLCreateIndexStmt(stmt, createdTables, add)
	if len(stmt) >= 4 && stmt[0].text == "ALTER" && stmt[1].text == "TABLE" {
		scanAlterTableItems(stmt, add)
	}
}

type sqlDollarBlock struct {
	openOffset int
	bodyStart  int
	bodyEnd    int
	endOffset  int
}

var (
	sqlTriggerJSONBCallRe = regexp.MustCompile(`(?i)\b(?:to_jsonb|jsonb_each|jsonb_each_text|jsonb_set)\s*\(`)
	sqlTriggerRewriteOpRe = regexp.MustCompile(`(?i)\b(?:update|insert|merge)\b|:=|\bnew\.[a-z_][a-z0-9_]*\s*=`)
)

func extractSQLDollarBlocks(src string) []sqlDollarBlock {
	var blocks []sqlDollarBlock
	for i := 0; i < len(src); {
		if src[i] == '\'' || src[i] == '"' {
			i = scanSQLQuotedEnd(src, i, src[i])
			continue
		}
		if strings.HasPrefix(src[i:], "--") {
			i = scanSQLLineCommentEnd(src, i)
			continue
		}
		if strings.HasPrefix(src[i:], "/*") {
			i = scanSQLBlockCommentEnd(src, i)
			continue
		}
		if src[i] == '$' {
			next, matched := scanSQLDollarTagEnd(src, i)
			if matched {
				tagEnd := i + 1
				for tagEnd < len(src) && isSQLIdentChar(src[tagEnd], tagEnd > i+1) {
					tagEnd++
				}
				tagLen := (tagEnd + 1) - i
				tag := src[i : tagEnd+1]
				bodyEnd := next
				if next >= i+2*tagLen && strings.HasSuffix(src[:next], tag) {
					bodyEnd = next - tagLen
				}
				blocks = append(blocks, sqlDollarBlock{
					openOffset: i,
					bodyStart:  min(i+tagLen, bodyEnd),
					bodyEnd:    bodyEnd,
					endOffset:  next,
				})
			}
			i = next
			continue
		}
		i++
	}
	return blocks
}

func maskSQLTriggerBody(body string) string {
	buf := []byte(body)
	blank := func(start, end int) {
		copy(buf[start:end], maskNonCode(body[start:end], advancedSQLMaskSpan))
	}
	for i := 0; i < len(body); {
		if body[i] == '\'' {
			next := scanSQLQuotedEnd(body, i, '\'')
			blank(i, next)
			i = next
			continue
		}
		if strings.HasPrefix(body[i:], "--") {
			next := scanSQLLineCommentEnd(body, i)
			blank(i, next)
			i = next
			continue
		}
		if strings.HasPrefix(body[i:], "/*") {
			next := scanSQLBlockCommentEnd(body, i)
			blank(i, next)
			i = next
			continue
		}
		i++
	}
	return string(buf)
}

func normalizeSQLSymbolPart(tok string) string {
	return strings.ToLower(strings.Trim(tok, `"`))
}

func parseQualifiedSQLSymbol(stmt []advancedSQLToken, idx int) (qualified, short string) {
	if idx >= len(stmt) {
		return "", ""
	}
	first := normalizeSQLSymbolPart(stmt[idx].text)
	if idx+2 < len(stmt) && stmt[idx+1].text == "." {
		second := normalizeSQLSymbolPart(stmt[idx+2].text)
		return first + "." + second, second
	}
	return first, first
}

func stmtHasTokenSequence(stmt []advancedSQLToken, words ...string) bool {
	if len(words) == 0 || len(stmt) < len(words) {
		return false
	}
	for i := 0; i <= len(stmt)-len(words); i++ {
		matched := true
		for j, w := range words {
			if stmt[i+j].text != w {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func recordForEachRowTriggerTarget(stmt []advancedSQLToken, targets map[string]bool) {
	if len(stmt) < 6 || stmt[0].text != "CREATE" || !stmtHasTokenSequence(stmt, "FOR", "EACH", "ROW") {
		return
	}
	hasTrigger := false
	for i := 1; i < len(stmt); i++ {
		if stmt[i].text == "TRIGGER" {
			hasTrigger = true
		}
		if hasTrigger && stmt[i].text == "EXECUTE" && i+2 < len(stmt) &&
			(stmt[i+1].text == "FUNCTION" || stmt[i+1].text == "PROCEDURE") {
			qual, short := parseQualifiedSQLSymbol(stmt, i+2)
			if qual != "" {
				targets[qual] = true
			}
			if short != "" {
				targets[short] = true
			}
			return
		}
	}
}

func createFunctionNameFromStmt(stmt []advancedSQLToken) (qualified, short string) {
	if len(stmt) < 3 || stmt[0].text != "CREATE" {
		return "", ""
	}
	idx := 1
	if idx+2 < len(stmt) && stmt[idx].text == "OR" && stmt[idx+1].text == "REPLACE" {
		idx += 2
	}
	if idx+1 >= len(stmt) || stmt[idx].text != "FUNCTION" {
		return "", ""
	}
	return parseQualifiedSQLSymbol(stmt, idx+1)
}

type sqlStmtSpan struct {
	tokens      []advancedSQLToken
	startOffset int
	endOffset   int
}

func splitSQLStatementSpans(tokens []advancedSQLToken, srcLen int) []sqlStmtSpan {
	var spans []sqlStmtSpan
	startIdx, startOff := 0, 0
	for i, tok := range tokens {
		if tok.text == ";" {
			spans = append(spans, sqlStmtSpan{
				tokens:      tokens[startIdx:i],
				startOffset: startOff,
				endOffset:   tok.offset,
			})
			startIdx = i + 1
			startOff = tok.offset + 1
		}
	}
	if startIdx < len(tokens) || startOff < srcLen {
		spans = append(spans, sqlStmtSpan{
			tokens:      tokens[startIdx:],
			startOffset: startOff,
			endOffset:   srcLen,
		})
	}
	return spans
}

func checkSQLTriggerJSONBWriteAmp(src string, spans []sqlStmtSpan, add advSQLAddFn) {
	blocks := extractSQLDollarBlocks(src)
	if len(blocks) == 0 {
		return
	}
	forEachRowFns := make(map[string]bool)
	for _, sp := range spans {
		recordForEachRowTriggerTarget(sp.tokens, forEachRowFns)
	}
	for _, blk := range blocks {
		var stmt []advancedSQLToken
		for _, sp := range spans {
			if blk.openOffset >= sp.startOffset && blk.openOffset <= sp.endOffset {
				stmt = sp.tokens
				break
			}
		}
		qual, short := createFunctionNameFromStmt(stmt)
		isRowTrigger := stmtHasTokenSequence(stmt, "FOR", "EACH", "ROW") ||
			(qual != "" && forEachRowFns[qual]) ||
			(short != "" && forEachRowFns[short])
		if !isRowTrigger {
			continue
		}
		masked := maskSQLTriggerBody(src[blk.bodyStart:blk.bodyEnd])
		loc := sqlTriggerJSONBCallRe.FindStringIndex(masked)
		if loc == nil {
			continue
		}
		callTxt := strings.ToLower(masked[loc[0]:loc[1]])
		if !strings.HasPrefix(callTxt, "jsonb_set") && !sqlTriggerRewriteOpRe.MatchString(masked) {
			continue
		}
		tok := advancedSQLToken{
			text:   strings.ToUpper(strings.TrimSpace(src[blk.bodyStart+loc[0] : blk.bodyStart+loc[1]])),
			offset: blk.bodyStart + loc[0],
		}
		add(SigSQLTriggerJSONBWriteAmp, DomainDataPipeline, "sql.trigger.jsonb_write_amp", tok,
			"FOR EACH ROW trigger performs JSONB parent/snapshot rewrite (to_jsonb/jsonb_each/jsonb_set) per row, causing write amplification",
			"Use a FOR EACH STATEMENT trigger with transition tables (REFERENCING NEW TABLE AS ...) or normalized columns instead of per-row JSONB snapshot rewrites.")
	}
}

func analyzeAdvancedSQL(relPath, src string) []HighLevelSignal {
	var out []HighLevelSignal
	migration := strings.Contains("/"+strings.ToLower(strings.ReplaceAll(relPath, "\\", "/")), "/migrations/")
	tokens := advancedSQLTokens(src)
	createdTables := make(map[string]bool)
	add := func(id string, domain Domain, subject string, tok advancedSQLToken, detail, action string) {
		line := strings.Count(src[:tok.offset], "\n") + 1
		end := strings.IndexByte(src[tok.offset:], '\n')
		if end < 0 {
			end = len(src) - tok.offset
		}
		out = append(out, HighLevelSignal{
			SignalID: id, Domain: domain, AdapterKind: string(InfraSQL), File: relPath,
			SectionOrSymbol: subject, LineStart: line, LineEnd: line, Severity: "audit_required", Confidence: "high",
			Snippet: strings.TrimSpace(src[tok.offset : tok.offset+end]), Detail: detail, SuggestedAction: action,
		})
	}
	spans := splitSQLStatementSpans(tokens, len(src))
	for _, sp := range spans {
		if len(sp.tokens) == 0 {
			continue
		}
		checkSQLDeepOffsetTokens(sp.tokens, add)
		if migration {
			checkSQLMigrationStmt(sp.tokens, createdTables, add)
		}
	}
	checkSQLTriggerJSONBWriteAmp(src, spans, add)
	return out
}

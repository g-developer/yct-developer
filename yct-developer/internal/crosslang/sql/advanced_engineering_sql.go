package sql

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

var advancedSQLMaskSpan = regexp.MustCompile(`(?s).+`)

// AdvancedSQLToken represents a tokenized SQL keyword/identifier with byte offset.
type AdvancedSQLToken struct {
	Text   string
	Offset int
}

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
		copy(buf[start:end], protocol.MaskNonCode(src[start:end], advancedSQLMaskSpan))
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
func AdvancedSQLTokens(src string) []AdvancedSQLToken {
	code := maskSQLNonCode(src)
	var tokens []AdvancedSQLToken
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
		tokens = append(tokens, AdvancedSQLToken{strings.ToUpper(code[start:i]), start})
	}
	return tokens
}

type advSQLAddFn func(id string, domain protocol.Domain, subject string, tok AdvancedSQLToken, detail, action string)

var sqlDeepOffsetFollowTokens = map[string]bool{
	"ROWS": true, "ROW": true, "LIMIT": true, "FETCH": true, ")": true, ";": true, "FOR": true,
}

func checkSQLDeepOffsetTokens(stmt []AdvancedSQLToken, add advSQLAddFn) {
	selectSeen := false
	for i, t := range stmt {
		if t.Text == "SELECT" {
			selectSeen = true
		}
		if t.Text != "OFFSET" || !selectSeen || i+1 >= len(stmt) {
			continue
		}
		n, err := strconv.Atoi(stmt[i+1].Text)
		if err != nil || n < 1000 {
			continue
		}
		if i+2 < len(stmt) && !sqlDeepOffsetFollowTokens[stmt[i+2].Text] {
			continue
		}
		add(protocol.SigAlgoLargeContainerDegrade, protocol.DomainAlgorithmHotDS, "sql.deep_offset", t,
			"Explicit deep OFFSET "+strconv.Itoa(n)+" can scan and discard many rows; actual cost depends on the plan and data volume.",
			"Confirm the execution plan and table volume; consider indexed keyset pagination or a deferred join.")
	}
}

var sqlSkippedAddKeywords = map[string]bool{
	"CONSTRAINT": true, "CHECK": true, "PRIMARY": true, "FOREIGN": true, "UNIQUE": true,
}

func scanSQLAddColumnModifiers(part []AdvancedSQLToken, start int) (notNull, hasDefault bool) {
	nesting := 0
	for k := start; k < len(part); k++ {
		switch part[k].Text {
		case "(":
			nesting++
		case ")":
			nesting--
		case "DEFAULT":
			if nesting == 0 {
				hasDefault = true
			}
		case "NOT":
			if nesting == 0 && k+1 < len(part) && part[k+1].Text == "NULL" {
				notNull = true
			}
		}
	}
	return notNull, hasDefault
}

func checkSQLAlterAddItem(part []AdvancedSQLToken, add advSQLAddFn) {
	j := 1
	if part[j].Text == "COLUMN" {
		j++
	}
	if j >= len(part) || sqlSkippedAddKeywords[part[j].Text] {
		return
	}
	notNull, hasDefault := scanSQLAddColumnModifiers(part, j+1)
	if notNull && !hasDefault {
		add(protocol.SigSQLMigrationNotNull, protocol.DomainDataPipeline, "sql.migration.add_not_null", part[0],
			"Migration adds a NOT NULL column without a DEFAULT in this ALTER item; existing rows and validation/locking need review.",
			"Confirm existing rows, database/version and table volume; consider nullable expansion, backfill and later constraint validation.")
	}
}

func checkSQLAlterItem(part []AdvancedSQLToken, add advSQLAddFn) {
	if len(part) < 2 {
		return
	}
	if part[0].Text == "DROP" && part[1].Text == "COLUMN" {
		add(protocol.SigSQLMigrationDrop, protocol.DomainDataPipeline, "sql.migration.drop_column", part[0],
			"Migration drops a column; deployed readers/writers and database lock behavior require confirmation.",
			"Use expand–migrate–contract; confirm all consumers, database/version, table volume and recovery before dropping data.")
	}
	if part[0].Text == "ADD" {
		checkSQLAlterAddItem(part, add)
	}
}

var sqlAlterActionKeywords = map[string]bool{
	"ADD": true, "DROP": true, "ALTER": true, "RENAME": true,
}

func normalizeAdvSQLIdent(raw string) string {
	return strings.Trim(raw, `"`)
}

func readAdvSQLTableName(stmt []AdvancedSQLToken, idx int) (qualified, bare string, ok bool) {
	if idx < 0 || idx >= len(stmt) {
		return "", "", false
	}
	first := normalizeAdvSQLIdent(stmt[idx].Text)
	if first == "" || first == "(" || first == ";" {
		return "", "", false
	}
	if idx+2 < len(stmt) && stmt[idx+1].Text == "." {
		second := normalizeAdvSQLIdent(stmt[idx+2].Text)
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

func recordCreatedTableStmt(stmt []AdvancedSQLToken, createdTables map[string]bool) {
	if len(stmt) < 3 || stmt[0].Text != "CREATE" {
		return
	}
	i := 1
	if i < len(stmt) && (stmt[i].Text == "UNLOGGED" || stmt[i].Text == "TEMP" || stmt[i].Text == "TEMPORARY") {
		i++
	}
	if i >= len(stmt) || stmt[i].Text != "TABLE" {
		return
	}
	i++
	if i+2 < len(stmt) && stmt[i].Text == "IF" && stmt[i+1].Text == "NOT" && stmt[i+2].Text == "EXISTS" {
		i += 3
	}
	if qual, bare, ok := readAdvSQLTableName(stmt, i); ok {
		createdTables[qual] = true
		if strings.HasPrefix(qual, "PUBLIC.") {
			createdTables[bare] = true
		}
	}
}

func checkSQLCreateIndexStmt(stmt []AdvancedSQLToken, createdTables map[string]bool, add advSQLAddFn) {
	if len(stmt) < 2 || stmt[0].Text != "CREATE" {
		return
	}
	i := 1
	if i < len(stmt) && stmt[i].Text == "UNIQUE" {
		i++
	}
	if i < len(stmt) && stmt[i].Text == "INDEX" && i+1 < len(stmt) && stmt[i+1].Text != "CONCURRENTLY" {
		for j := i + 1; j < len(stmt); j++ {
			if stmt[j].Text == "(" {
				break
			}
			if stmt[j].Text == "ON" {
				tIdx := j + 1
				if tIdx < len(stmt) && stmt[tIdx].Text == "ONLY" {
					tIdx++
				}
				if qual, bare, ok := readAdvSQLTableName(stmt, tIdx); ok && isCreatedMigrationTable(createdTables, qual, bare) {
					return
				}
				break
			}
		}
		add(protocol.SigSQLMigrationIndex, protocol.DomainDataPipeline, "sql.migration.create_index", stmt[i],
			"Migration creates an index without CONCURRENTLY; lock behavior depends on the database, engine and table volume.",
			"Confirm database/version, table size and lock budget; use supported online index creation or an approved maintenance window.")
	}
}

func scanAlterTableItems(stmt []AdvancedSQLToken, add advSQLAddFn) {
	start, depth := -1, 0
	for i := 2; i < len(stmt); i++ {
		if stmt[i].Text == "(" {
			depth++
		} else if stmt[i].Text == ")" {
			depth--
		}
		if depth == 0 && start < 0 && sqlAlterActionKeywords[stmt[i].Text] {
			start = i
		}
		if depth == 0 && stmt[i].Text == "," && start >= 0 {
			checkSQLAlterItem(stmt[start:i], add)
			start = -1
		}
	}
	if start >= 0 {
		checkSQLAlterItem(stmt[start:], add)
	}
}

func checkSQLMigrationStmt(stmt []AdvancedSQLToken, createdTables map[string]bool, add advSQLAddFn) {
	recordCreatedTableStmt(stmt, createdTables)
	checkSQLCreateIndexStmt(stmt, createdTables, add)
	if len(stmt) >= 4 && stmt[0].Text == "ALTER" && stmt[1].Text == "TABLE" {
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
		copy(buf[start:end], protocol.MaskNonCode(body[start:end], advancedSQLMaskSpan))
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

func parseQualifiedSQLSymbol(stmt []AdvancedSQLToken, idx int) (qualified, short string) {
	if idx >= len(stmt) {
		return "", ""
	}
	first := normalizeSQLSymbolPart(stmt[idx].Text)
	if idx+2 < len(stmt) && stmt[idx+1].Text == "." {
		second := normalizeSQLSymbolPart(stmt[idx+2].Text)
		return first + "." + second, second
	}
	return first, first
}

func stmtHasTokenSequence(stmt []AdvancedSQLToken, words ...string) bool {
	if len(words) == 0 || len(stmt) < len(words) {
		return false
	}
	for i := 0; i <= len(stmt)-len(words); i++ {
		matched := true
		for j, w := range words {
			if stmt[i+j].Text != w {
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

func recordForEachRowTriggerTarget(stmt []AdvancedSQLToken, targets map[string]bool) {
	if len(stmt) < 6 || stmt[0].Text != "CREATE" || !stmtHasTokenSequence(stmt, "FOR", "EACH", "ROW") {
		return
	}
	hasTrigger := false
	for i := 1; i < len(stmt); i++ {
		if stmt[i].Text == "TRIGGER" {
			hasTrigger = true
		}
		if hasTrigger && stmt[i].Text == "EXECUTE" && i+2 < len(stmt) &&
			(stmt[i+1].Text == "FUNCTION" || stmt[i+1].Text == "PROCEDURE") {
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

func createFunctionNameFromStmt(stmt []AdvancedSQLToken) (qualified, short string) {
	if len(stmt) < 3 || stmt[0].Text != "CREATE" {
		return "", ""
	}
	idx := 1
	if idx+2 < len(stmt) && stmt[idx].Text == "OR" && stmt[idx+1].Text == "REPLACE" {
		idx += 2
	}
	if idx+1 >= len(stmt) || stmt[idx].Text != "FUNCTION" {
		return "", ""
	}
	return parseQualifiedSQLSymbol(stmt, idx+1)
}

type sqlStmtSpan struct {
	tokens      []AdvancedSQLToken
	startOffset int
	endOffset   int
}

func splitSQLStatementSpans(tokens []AdvancedSQLToken, srcLen int) []sqlStmtSpan {
	var spans []sqlStmtSpan
	startIdx, startOff := 0, 0
	for i, tok := range tokens {
		if tok.Text == ";" {
			spans = append(spans, sqlStmtSpan{
				tokens:      tokens[startIdx:i],
				startOffset: startOff,
				endOffset:   tok.Offset,
			})
			startIdx = i + 1
			startOff = tok.Offset + 1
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
		var stmt []AdvancedSQLToken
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
		tok := AdvancedSQLToken{
			Text:   strings.ToUpper(strings.TrimSpace(src[blk.bodyStart+loc[0] : blk.bodyStart+loc[1]])),
			Offset: blk.bodyStart + loc[0],
		}
		add(protocol.SigSQLTriggerJSONBWriteAmp, protocol.DomainDataPipeline, "sql.trigger.jsonb_write_amp", tok,
			"FOR EACH ROW trigger performs JSONB parent/snapshot rewrite (to_jsonb/jsonb_each/jsonb_set) per row, causing write amplification",
			"Use a FOR EACH STATEMENT trigger with transition tables (REFERENCING NEW TABLE AS ...) or normalized columns instead of per-row JSONB snapshot rewrites.")
	}
}

func AnalyzeAdvancedSQL(relPath, src string) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	migration := strings.Contains("/"+strings.ToLower(strings.ReplaceAll(relPath, "\\", "/")), "/migrations/")
	tokens := AdvancedSQLTokens(src)
	createdTables := make(map[string]bool)
	add := func(id string, domain protocol.Domain, subject string, tok AdvancedSQLToken, detail, action string) {
		line := strings.Count(src[:tok.Offset], "\n") + 1
		end := strings.IndexByte(src[tok.Offset:], '\n')
		if end < 0 {
			end = len(src) - tok.Offset
		}
		out = append(out, protocol.HighLevelSignal{
			SignalID: id, Domain: domain, AdapterKind: string(protocol.InfraSQL), File: relPath,
			SectionOrSymbol: subject, LineStart: line, LineEnd: line, Severity: "audit_required", Confidence: "high",
			Snippet: strings.TrimSpace(src[tok.Offset : tok.Offset+end]), Detail: detail, SuggestedAction: action,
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

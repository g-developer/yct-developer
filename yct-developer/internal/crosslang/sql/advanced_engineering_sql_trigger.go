package sql

import (
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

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

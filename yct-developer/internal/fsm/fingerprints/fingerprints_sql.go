package fingerprints

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"regexp"
	"strconv"
	"strings"
)

var (
	sqlUpsertNoCoalesceRe = regexp.MustCompile(`(?is)ON\s+CONFLICT\b[^;]*DO\s+UPDATE\s+SET\b`)
	sqlHistoryMutateRe    = regexp.MustCompile(`(?is)\b(?:UPDATE|DELETE\s+FROM)\s+[a-z0-9_."]*?(?:history|audit|snapshot)[a-z0-9_."]*\b`)
)

// stripSQLCommentsAndLiterals masks non-code spans without joining tokens or losing line breaks.
func stripSQLCommentsAndLiterals(text string) (string, bool) {
	stripped := []byte(text)
	for i := 0; i < len(text); {
		start, end, matched := sqlNonCodeSpan(text, i)
		if !matched {
			i++
			continue
		}
		if end < 0 {
			return "", false
		}
		maskSQLSpan(stripped, start, end)
		i = end
	}
	return string(stripped), true
}

func sqlNonCodeSpan(text string, i int) (start, end int, matched bool) {
	if strings.HasPrefix(text[i:], "--") {
		if nl := strings.IndexAny(text[i+2:], "\r\n"); nl >= 0 {
			return i, i + 2 + nl, true
		}
		return i, len(text), true
	}
	if strings.HasPrefix(text[i:], "/*") {
		return i, sqlBlockCommentEnd(text, i), true
	}
	return sqlQuoteOrDollarSpan(text, i)
}

func sqlQuoteOrDollarSpan(text string, i int) (start, end int, matched bool) {
	if text[i] == '\'' || text[i] == '"' {
		return sqlQuotedLiteralSpan(text, i)
	}
	if text[i] == '$' && (i == 0 || !sqlIdentifierByte(text[i-1])) {
		return sqlDollarStringSpan(text, i)
	}
	return 0, 0, false
}

func sqlQuotedLiteralSpan(text string, i int) (start, end int, matched bool) {
	escaped := text[i] == '\'' && i > 0 && (text[i-1] == 'E' || text[i-1] == 'e') &&
		(i == 1 || !sqlIdentifierByte(text[i-2]))
	start = i
	if escaped {
		start--
	}
	return start, sqlQuotedEnd(text, i, escaped), true
}

func sqlDollarStringSpan(text string, i int) (start, end int, matched bool) {
	delimiter := sqlDollarDelimiter(text[i:])
	if delimiter == "" {
		return 0, 0, false
	}
	tail := strings.Index(text[i+len(delimiter):], delimiter)
	if tail < 0 {
		return i, -1, true
	}
	return i, i + 2*len(delimiter) + tail, true
}

func maskSQLSpan(stripped []byte, start, end int) {
	for j := start; j < end; j++ {
		if stripped[j] != '\n' && stripped[j] != '\r' {
			stripped[j] = ' '
		}
	}
}

func sqlBlockCommentEnd(text string, start int) int {
	depth := 1
	for i := start + 2; i < len(text); {
		switch {
		case strings.HasPrefix(text[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(text[i:], "*/"):
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return -1
}

func sqlQuotedEnd(text string, start int, escaped bool) int {
	quote := text[start]
	for i := start + 1; i < len(text); i++ {
		if escaped && text[i] == '\\' {
			i++
			continue
		}
		if text[i] == quote {
			if i+1 < len(text) && text[i+1] == quote {
				i++
				continue
			}
			return i + 1
		}
	}
	return -1
}

func sqlTagStart(c byte) bool {
	return c == '_' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

func sqlIdentifierByte(c byte) bool {
	return sqlTagStart(c) || '0' <= c && c <= '9' || c == '$' || c >= 0x80
}

func sqlDollarDelimiter(text string) string {
	if len(text) < 2 {
		return ""
	}
	if text[1] == '$' {
		return text[:2]
	}
	if !sqlTagStart(text[1]) {
		return ""
	}
	for i := 2; i < len(text); i++ {
		c := text[i]
		if c == '$' {
			return text[:i+1]
		}
		if !sqlTagStart(c) && (c < '0' || c > '9') {
			break
		}
	}
	return ""
}

func balancedSQLParentheses(text string) bool {
	depth := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func extractSQLFileSites(relPath, blobSHA string, src []byte) state.BlobFingerprintResult {
	text, ok := stripSQLCommentsAndLiterals(string(src))
	res := state.BlobFingerprintResult{
		BlobSHA256:  blobSHA,
		ParseStatus: state.ParseStatusOK,
		Sites:       []state.SiteObservationV2{},
	}
	// An incomplete lexical span or invalid nesting cannot prove that sites disappeared.
	if !ok || !balancedSQLParentheses(text) {
		res.ParseStatus = state.ParseStatusSyntaxError
		return res
	}
	for _, produce := range SQLSiteProducers {
		res.Sites = append(res.Sites, produce.run(relPath, text)...)
	}
	return res
}

func sqlUpsertSites(relPath, text string) []state.SiteObservationV2 {
	locs := sqlUpsertNoCoalesceRe.FindAllStringIndex(text, -1)
	sites := make([]state.SiteObservationV2, 0, len(locs))
	for idx, loc := range locs {
		end := loc[1] + 240
		if end > len(text) {
			end = len(text)
		}
		stmt := text[loc[0]:end]
		upper := strings.ToUpper(stmt)
		if !strings.Contains(upper, "COALESCE(") && !strings.Contains(upper, "CASE ") {
			cid := StableConstructID("sql_upsert_partial_overwrite", "upsert_"+strconv.Itoa(idx)+"_"+NormalizeSnippetKey(stmt))
			sites = append(sites, state.SiteObservationV2{
				SiteID:            "site_" + cid[:12],
				RelPath:           relPath,
				QualifiedSymbol:   "sql.statement",
				ConstructIdentity: cid,
				Fingerprint:       "sql_upsert_partial_overwrite",
				Confidence:        "high",
			})
		}
	}
	return sites
}

func sqlHistorySites(relPath, text string) []state.SiteObservationV2 {
	matches := sqlHistoryMutateRe.FindAllString(text, -1)
	sites := make([]state.SiteObservationV2, 0, len(matches))
	for idx, m := range matches {
		cid := StableConstructID("temporal_history_in_place_mutation", "hist_"+strconv.Itoa(idx)+"_"+NormalizeSnippetKey(m))
		sites = append(sites, state.SiteObservationV2{
			SiteID:            "site_" + cid[:12],
			RelPath:           relPath,
			QualifiedSymbol:   "sql.statement",
			ConstructIdentity: cid,
			Fingerprint:       "temporal_history_in_place_mutation",
			Confidence:        "medium",
		})
	}
	return sites
}

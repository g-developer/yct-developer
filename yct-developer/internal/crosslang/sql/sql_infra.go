package sql

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

var (
	sqlLeadingWildRe  = regexp.MustCompile(`(?i)\bLIKE\s+'%[^']`)
	sqlLockTableRe    = regexp.MustCompile(`(?i)\bLOCK\s+TABLE\b`)
	sqlBeginTxRe      = regexp.MustCompile(`(?i)^\s*BEGIN(?:\s+TRANSACTION)?\s*;`)
	sqlMultiSrcCoalRe = regexp.MustCompile(`(?i)\bCOALESCE\s*\(\s*([a-z_][a-z0-9_]*)\.[a-z0-9_]+\s*,\s*([a-z_][a-z0-9_]*)\.[a-z0-9_]+\s*\)`)
)

func sqlLineSnippet(lines []string, ln int) string {
	if ln >= 1 && ln <= len(lines) {
		return strings.TrimSpace(lines[ln-1])
	}
	return ""
}

func expandSQLStatementsForInfra(tokens []analyzer.SQLToken) [][]analyzer.SQLToken {
	top := analyzer.SplitSQLStatements(tokens)
	stmts := make([][]analyzer.SQLToken, 0, len(top))
	for _, stmt := range top {
		if len(stmt) == 0 {
			continue
		}
		stmts = append(stmts, stmt)
		if isSQLProceduralBlockStmt(stmt) {
			for _, tok := range stmt {
				if tok.IsDollarBlock() {
					inner := analyzer.TokenizeSQLWithLineOffset(tok.Raw(), tok.Line())
					stmts = append(stmts, analyzer.SplitSQLStatements(inner)...)
				}
			}
		}
	}
	return stmts
}

func isSQLProceduralBlockStmt(stmt []analyzer.SQLToken) bool {
	if stmt[0].IsWord("DO") {
		return true
	}
	if !stmt[0].IsWord("CREATE") {
		return false
	}
	for i := 1; i < len(stmt) && i < 6; i++ {
		if stmt[i].IsWord("FUNCTION") || stmt[i].IsWord("PROCEDURE") || stmt[i].IsWord("TRIGGER") {
			return true
		}
	}
	return false
}

func AnalyzeSQLInfra(relPath string, src []byte) []protocol.HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	signals := AnalyzeAdvancedSQL(relPath, text)

	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "--") {
			continue
		}
		signals = append(signals, inspectSQLInfraLine(relPath, text, i, trim)...)
	}

	stmts := expandSQLStatementsForInfra(analyzer.TokenizeSQL(text))
	signals = append(signals, sqlSelectStarSignal(relPath, stmts, lines)...)
	signals = append(signals, inspectSQLUpsertSignal(relPath, stmts, lines)...)
	if sig := inspectSQLMultiSourceDriftSignal(relPath, text, lines); sig != nil {
		signals = append(signals, *sig)
	}
	signals = append(signals, inspectSQLLateEventSignal(relPath, stmts, lines)...)
	return signals
}

func inspectSQLInfraLine(relPath, text string, idx int, trim string) []protocol.HighLevelSignal {
	ln := idx + 1
	var out []protocol.HighLevelSignal
	if sqlLeadingWildRe.MatchString(trim) {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigAlgoLargeContainerDegrade, Domain: protocol.DomainAlgorithmHotDS, AdapterKind: string(protocol.InfraSQL),
			File: relPath, SectionOrSymbol: "sql.like_wildcard", LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Capability:      "sql-leading-wildcard",
			Detail:          "leading-wildcard LIKE '%...' invalidates standard B-Tree indexes and forces full-table scans",
			SuggestedAction: "Use prefix search, trigram/GIN index, or dedicated full-text search index.",
			SQLQueryDeclaration: &protocol.SQLQueryDeclaration{
				QueryKind: "leading_wildcard", Subject: "sql.like_wildcard",
				HasWhere: strings.Contains(strings.ToUpper(trim), "WHERE "), HasLimit: strings.Contains(strings.ToUpper(trim), "LIMIT "),
				DeclarationAt: archfacts.Anchor{File: relPath, Line: ln, Column: 1}, EvidenceSnippet: trim,
			},
		})
	}
	if sqlLockTableRe.MatchString(trim) && !strings.Contains(strings.ToUpper(text), "LOCK_TIMEOUT") {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigPipeDirtyWriteIsolation, Domain: protocol.DomainDataPipeline, AdapterKind: string(protocol.InfraSQL),
			File: relPath, SectionOrSymbol: "sql.lock_table", LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "explicit LOCK TABLE without lock_timeout risks long blocking chains across concurrent queries",
			SuggestedAction: "Set SET LOCAL lock_timeout and prefer row-level/online DDL operations.",
			Capability:      "sql-lock-wait-unbounded",
			SQLLockWait: &protocol.SQLLockWaitDeclaration{
				DeclarationAnchor: archfacts.Anchor{File: relPath, Line: ln, Column: 1},
				StatementKind:     "LOCK TABLE", LockTimeoutObserved: false,
			},
		})
	}
	if sqlBeginTxRe.MatchString(trim) {
		upper := strings.ToUpper(text)
		if strings.Contains(upper, "ALTER TABLE") && !strings.Contains(upper, "LOCK_TIMEOUT") && !strings.Contains(upper, "STATEMENT_TIMEOUT") {
			out = append(out, protocol.HighLevelSignal{
				SignalID: protocol.SigPipeDirtyWriteIsolation, Domain: protocol.DomainDataPipeline, AdapterKind: string(protocol.InfraSQL),
				File: relPath, SectionOrSymbol: "sql.long_tx_ddl", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: trim,
				Detail:          "transactional DDL lacks lock_timeout / statement_timeout guard (risks blocking production traffic)",
				SuggestedAction: "Set bounded lock_timeout and statement_timeout before executing transactional ALTER TABLE DDL.",
			})
		}
	}
	return out
}

func sqlSelectStarSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	for _, stmt := range stmts {
		depth := 0
		for i := 0; i < len(stmt); i++ {
			if stmt[i].IsLParen() {
				depth++
				continue
			}
			if stmt[i].IsRParen() {
				if depth > 0 {
					depth--
				}
				continue
			}
			if !stmt[i].IsWord("SELECT") || i+3 >= len(stmt) || !stmt[i+1].IsOp("*") || !stmt[i+2].IsWord("FROM") || !stmt[i+3].IsIdent() {
				continue
			}
			tableName := stmt[i+3].Raw()
			afterFrom := i + 4
			if i+5 < len(stmt) && stmt[i+4].IsDot() && stmt[i+5].IsIdent() {
				tableName = stmt[i+3].Raw() + "." + stmt[i+5].Raw()
				afterFrom = i + 6
			}
			if selectBlockHasWhereOrLimit(stmt, afterFrom, depth) {
				continue
			}
			ln := stmt[i].Line()
			snip := sqlLineSnippet(lines, ln)
			out = append(out, protocol.HighLevelSignal{
				SignalID: protocol.SigAlgoLargeContainerDegrade, Domain: protocol.DomainAlgorithmHotDS, AdapterKind: string(protocol.InfraSQL),
				File: relPath, SectionOrSymbol: "table:" + tableName, LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: snip,
				Capability:      "sql-unbounded-select-star",
				Detail:          "unbounded SELECT * FROM " + tableName + " without WHERE or LIMIT (full-table scan risk)",
				SuggestedAction: "Project explicit columns, filter by indexed predicates, and apply bounded keyset pagination.",
				SQLQueryDeclaration: &protocol.SQLQueryDeclaration{
					QueryKind: "unbounded_select_star", Table: tableName, HasWhere: false, HasLimit: false,
					DeclarationAt: archfacts.Anchor{File: relPath, Line: ln, Column: 1}, EvidenceSnippet: snip,
				},
			})
		}
	}
	return out
}

func selectBlockHasWhereOrLimit(stmt []analyzer.SQLToken, start, selectDepth int) bool {
	d := selectDepth
	for j := start; j < len(stmt); j++ {
		if stmt[j].IsLParen() {
			d++
			continue
		}
		if stmt[j].IsRParen() {
			if d == selectDepth {
				return false
			}
			d--
			continue
		}
		if d != selectDepth {
			continue
		}
		if stmt[j].IsWord("UNION") || stmt[j].IsWord("INTERSECT") || stmt[j].IsWord("EXCEPT") {
			return false
		}
		if stmt[j].IsWord("WHERE") || stmt[j].IsWord("LIMIT") {
			return true
		}
	}
	return false
}

func inspectSQLUpsertSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	for _, stmt := range stmts {
		for _, clause := range ExtractSQLUpsertClauses(stmt) {
			hasAssign, allPreserved := sqlSetAssignmentsGuardStatus(clause.setTokens, true)
			if !hasAssign || allPreserved || sqlWhereIsRealPredicate(clause.WhereTokens) {
				continue
			}
			ln := clause.conflictLine
			out = append(out, protocol.HighLevelSignal{
				SignalID: protocol.SigPipeIdempotencyKeyOverwrite, Domain: protocol.DomainDataPipeline, AdapterKind: string(protocol.InfraSQL),
				File: relPath, SectionOrSymbol: "sql.upsert", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: sqlLineSnippet(lines, ln),
				Detail:          "ON CONFLICT DO UPDATE overwrites columns unconditionally without COALESCE or version predicate",
				SuggestedAction: "Preserve non-null columns via COALESCE(EXCLUDED.col, target.col) and monotonic version checks.",
			})
		}
	}
	return out
}

func inspectSQLMultiSourceDriftSignal(relPath, text string, lines []string) *protocol.HighLevelSignal {
	lowAll := strings.ToLower(text)
	m := sqlMultiSrcCoalRe.FindStringSubmatchIndex(text)
	if m == nil {
		return nil
	}
	a1 := strings.ToLower(text[m[2]:m[3]])
	a2 := strings.ToLower(text[m[4]:m[5]])
	if a1 == a2 || a1 == "excluded" || a2 == "excluded" ||
		strings.Contains(lowAll, "reconcil") || strings.Contains(lowAll, "drift") ||
		strings.Contains(lowAll, "unit") || strings.Contains(lowAll, "scale") || strings.Contains(lowAll, "normaliz") {
		return nil
	}
	ln := 1 + strings.Count(text[:m[0]], "\n")
	return &protocol.HighLevelSignal{
		SignalID: protocol.SigPipeMultiSourceMetricDrift, Domain: protocol.DomainDataPipeline, AdapterKind: string(protocol.InfraSQL),
		File: relPath, SectionOrSymbol: "sql.multi_source_coalesce", LineStart: ln, LineEnd: ln,
		Severity: "audit_required", Confidence: "high", Snippet: strings.TrimSpace(lines[ln-1]),
		Detail:          fmt.Sprintf("COALESCE merges columns from distinct sources (%s, %s) without unit/scale normalization or drift reconciliation", a1, a2),
		SuggestedAction: "Normalize source units/semantics explicitly and record source provenance + reconciliation delta before coalescing.",
		Capability:      "sql-multi-source-drift",
		SQLMultiSourceMetric: &protocol.SQLMultiSourceMetricDeclaration{
			DeclarationAnchor: archfacts.Anchor{File: relPath, Line: ln, Column: 1},
			SourceA:           a1, SourceB: a2, ReconciliationObserved: false,
		},
	}
}

var sqlWhereTerminators = map[string]bool{
	"GROUP": true, "HAVING": true, "ORDER": true, "LIMIT": true,
	"OFFSET": true, "FETCH": true, "UNION": true, "INTERSECT": true,
	"EXCEPT": true, "RETURNING": true, "WINDOW": true, "FOR": true,
	"ON": true, "DO": true,
}

var sqlLateEventTimeNames = map[string]string{
	"event_time":  "event_time",
	"event_ts":    "event_ts",
	"occurred_at": "occurred_at",
}

func matchLateEventComparison(stmt []analyzer.SQLToken, idx int) (eventCol, currentTime string, rhsStart int, ok bool) {
	eventCol = sqlLateEventTimeNames[stmt[idx].Lower()]
	if eventCol == "" || !stmt[idx].IsIdent() {
		return "", "", 0, false
	}
	if idx+2 >= len(stmt) || (!stmt[idx+1].IsOp(">=") && !stmt[idx+1].IsOp(">")) {
		return "", "", 0, false
	}
	if stmt[idx+2].IsWord("CURRENT_TIMESTAMP") {
		return eventCol, "CURRENT_TIMESTAMP", idx + 3, true
	}
	if idx+4 < len(stmt) && stmt[idx+2].IsWord("NOW") && stmt[idx+3].IsLParen() && stmt[idx+4].IsRParen() {
		return eventCol, "NOW()", idx + 5, true
	}
	return "", "", 0, false
}

func latePredicateHasLookback(stmt []analyzer.SQLToken, rhsStart, predDepth int) bool {
	d := predDepth
	for k := rhsStart; k < len(stmt); k++ {
		if stmt[k].IsLParen() {
			d++
			continue
		}
		if stmt[k].IsRParen() {
			if d <= predDepth {
				return false
			}
			d--
			continue
		}
		if d == predDepth && (stmt[k].IsWord("AND") || stmt[k].IsWord("OR") || stmt[k].IsComma() || sqlWhereTerminators[stmt[k].Upper()]) {
			return false
		}
		if stmt[k].IsOp("-") || stmt[k].IsWord("INTERVAL") || strings.Contains(stmt[k].Lower(), "lookback") || strings.Contains(stmt[k].Lower(), "grace") {
			return true
		}
	}
	return false
}

func inspectSQLLateEventSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	for _, stmt := range stmts {
		depth := 0
		inWhere := false
		whereDepth := 0
		for i := 0; i < len(stmt); i++ {
			if stmt[i].IsLParen() {
				depth++
				continue
			}
			if stmt[i].IsRParen() {
				if depth > 0 {
					depth--
				}
				if inWhere && depth < whereDepth {
					inWhere = false
				}
				continue
			}
			if stmt[i].IsWord("WHERE") {
				inWhere = true
				whereDepth = depth
				continue
			}
			if inWhere && depth == whereDepth && sqlWhereTerminators[stmt[i].Upper()] {
				inWhere = false
				continue
			}
			if !inWhere {
				continue
			}
			eventCol, currTime, rhsStart, ok := matchLateEventComparison(stmt, i)
			if !ok || latePredicateHasLookback(stmt, rhsStart, depth) {
				continue
			}
			ln := stmt[i].Line()
			out = append(out, protocol.HighLevelSignal{
				SignalID: protocol.SigPipeLateOutOfOrderData, Domain: protocol.DomainDataPipeline, AdapterKind: string(protocol.InfraSQL),
				File: relPath, SectionOrSymbol: "sql.late_window", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: sqlLineSnippet(lines, ln),
				Detail:          "event_time predicate filters strictly against wall-clock NOW()/CURRENT_TIMESTAMP without a late-arrival lookback INTERVAL",
				SuggestedAction: "Apply a bounded late-arrival lookback window (e.g. NOW() - INTERVAL '...') and route out-of-window events to backfill/reconciliation.",
				Capability:      "sql-late-event-window",
				SQLLateEvent: &protocol.SQLLateEventDeclaration{
					DeclarationAnchor:     archfacts.Anchor{File: relPath, Line: ln, Column: 1},
					EventTimeExpression:   eventCol,
					CurrentTimeExpression: currTime,
					LateWindowObserved:    false,
				},
			})
		}
	}
	return out
}

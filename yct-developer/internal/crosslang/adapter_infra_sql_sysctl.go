package crosslang

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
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

func analyzeSQLInfra(relPath string, src []byte) []HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	signals := analyzeAdvancedSQL(relPath, text)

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

func inspectSQLInfraLine(relPath, text string, idx int, trim string) []HighLevelSignal {
	ln := idx + 1
	var out []HighLevelSignal
	if sqlLeadingWildRe.MatchString(trim) {
		out = append(out, HighLevelSignal{
			SignalID: SigAlgoLargeContainerDegrade, Domain: DomainAlgorithmHotDS, AdapterKind: string(InfraSQL),
			File: relPath, SectionOrSymbol: "sql.like_wildcard", LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Capability:      "sql-leading-wildcard",
			Detail:          "leading-wildcard LIKE '%...' invalidates standard B-Tree indexes and forces full-table scans",
			SuggestedAction: "Use prefix search, trigram/GIN index, or dedicated full-text search index.",
			SQLQueryDeclaration: &SQLQueryDeclaration{
				QueryKind: "leading_wildcard", Subject: "sql.like_wildcard",
				HasWhere: strings.Contains(strings.ToUpper(trim), "WHERE "), HasLimit: strings.Contains(strings.ToUpper(trim), "LIMIT "),
				DeclarationAt: archfacts.Anchor{File: relPath, Line: ln, Column: 1}, EvidenceSnippet: trim,
			},
		})
	}
	if sqlLockTableRe.MatchString(trim) && !strings.Contains(strings.ToUpper(text), "LOCK_TIMEOUT") {
		out = append(out, HighLevelSignal{
			SignalID: SigPipeDirtyWriteIsolation, Domain: DomainDataPipeline, AdapterKind: string(InfraSQL),
			File: relPath, SectionOrSymbol: "sql.lock_table", LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "explicit LOCK TABLE without lock_timeout risks long blocking chains across concurrent queries",
			SuggestedAction: "Set SET LOCAL lock_timeout and prefer row-level/online DDL operations.",
			Capability:      "sql-lock-wait-unbounded",
			SQLLockWait: &SQLLockWaitDeclaration{
				DeclarationAnchor: archfacts.Anchor{File: relPath, Line: ln, Column: 1},
				StatementKind:     "LOCK TABLE", LockTimeoutObserved: false,
			},
		})
	}
	if sqlBeginTxRe.MatchString(trim) {
		upper := strings.ToUpper(text)
		if strings.Contains(upper, "ALTER TABLE") && !strings.Contains(upper, "LOCK_TIMEOUT") && !strings.Contains(upper, "STATEMENT_TIMEOUT") {
			out = append(out, HighLevelSignal{
				SignalID: SigPipeDirtyWriteIsolation, Domain: DomainDataPipeline, AdapterKind: string(InfraSQL),
				File: relPath, SectionOrSymbol: "sql.long_tx_ddl", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: trim,
				Detail:          "transactional DDL lacks lock_timeout / statement_timeout guard (risks blocking production traffic)",
				SuggestedAction: "Set bounded lock_timeout and statement_timeout before executing transactional ALTER TABLE DDL.",
			})
		}
	}
	return out
}

func sqlSelectStarSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []HighLevelSignal {
	var out []HighLevelSignal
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
			out = append(out, HighLevelSignal{
				SignalID: SigAlgoLargeContainerDegrade, Domain: DomainAlgorithmHotDS, AdapterKind: string(InfraSQL),
				File: relPath, SectionOrSymbol: "table:" + tableName, LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: snip,
				Capability:      "sql-unbounded-select-star",
				Detail:          "unbounded SELECT * FROM " + tableName + " without WHERE or LIMIT (full-table scan risk)",
				SuggestedAction: "Project explicit columns, filter by indexed predicates, and apply bounded keyset pagination.",
				SQLQueryDeclaration: &SQLQueryDeclaration{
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

type sqlUpsertClause struct {
	conflictLine int
	setTokens    []analyzer.SQLToken
	whereTokens  []analyzer.SQLToken
}

func extractSQLUpsertClauses(tokens []analyzer.SQLToken) []sqlUpsertClause {
	var clauses []sqlUpsertClause
	depth := 0
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsLParen() {
			depth++
			continue
		}
		if tokens[i].IsRParen() {
			if depth > 0 {
				depth--
			}
			continue
		}
		if !tokens[i].IsWord("ON") || i+1 >= len(tokens) || !tokens[i+1].IsWord("CONFLICT") {
			continue
		}
		clause, nextIdx, ok := scanSingleUpsertClause(tokens, i, depth)
		if ok {
			clauses = append(clauses, clause)
			i = nextIdx - 1
		}
	}
	return clauses
}

func scanSingleUpsertClause(tokens []analyzer.SQLToken, onIdx, conflictDepth int) (sqlUpsertClause, int, bool) {
	conflictLine := tokens[onIdx].Line()
	d := conflictDepth
	for j := onIdx + 2; j < len(tokens); j++ {
		if tokens[j].IsLParen() {
			d++
			continue
		}
		if tokens[j].IsRParen() {
			if d == conflictDepth {
				return sqlUpsertClause{}, j, false
			}
			d--
			continue
		}
		if d != conflictDepth || !tokens[j].IsWord("DO") {
			continue
		}
		if j+1 < len(tokens) && tokens[j+1].IsWord("NOTHING") {
			return sqlUpsertClause{}, j + 2, false
		}
		if j+2 < len(tokens) && tokens[j+1].IsWord("UPDATE") && tokens[j+2].IsWord("SET") {
			return scanUpsertSetAndWhere(tokens, j+3, conflictDepth, conflictLine)
		}
	}
	return sqlUpsertClause{}, len(tokens), false
}

func scanUpsertSetAndWhere(tokens []analyzer.SQLToken, setStart, conflictDepth, conflictLine int) (sqlUpsertClause, int, bool) {
	sd := conflictDepth
	setEnd := len(tokens)
	whereStart := -1
	whereEnd := len(tokens)
	k := setStart
	for ; k < len(tokens); k++ {
		if tokens[k].IsLParen() {
			sd++
			continue
		}
		if tokens[k].IsRParen() {
			if sd == conflictDepth {
				if whereStart < 0 {
					setEnd = k
				} else {
					whereEnd = k
				}
				break
			}
			sd--
			continue
		}
		if sd != conflictDepth {
			continue
		}
		if whereStart < 0 && tokens[k].IsWord("WHERE") {
			setEnd = k
			whereStart = k + 1
			continue
		}
		if tokens[k].IsWord("RETURNING") || (tokens[k].IsWord("ON") && k+1 < len(tokens) && tokens[k+1].IsWord("CONFLICT")) {
			if whereStart < 0 {
				setEnd = k
			} else {
				whereEnd = k
			}
			break
		}
	}
	var whereTokens []analyzer.SQLToken
	if whereStart >= 0 && whereStart <= whereEnd {
		whereTokens = tokens[whereStart:whereEnd]
	}
	return sqlUpsertClause{
		conflictLine: conflictLine,
		setTokens:    tokens[setStart:setEnd],
		whereTokens:  whereTokens,
	}, k, true
}

func unwrapSQLOuterParens(tokens []analyzer.SQLToken) []analyzer.SQLToken {
	for len(tokens) >= 2 && tokens[0].IsLParen() {
		inner, closeIdx, ok := analyzer.ExtractSQLParenGroup(tokens, 0)
		if !ok || closeIdx != len(tokens)-1 {
			break
		}
		tokens = inner
	}
	return tokens
}

func splitSQLTopLevelKeyword(tokens []analyzer.SQLToken, kwUpper string) [][]analyzer.SQLToken {
	var parts [][]analyzer.SQLToken
	depth := 0
	start := 0
	for i, tok := range tokens {
		if tok.IsLParen() {
			depth++
			continue
		}
		if tok.IsRParen() {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && tok.IsWord(kwUpper) {
			parts = append(parts, tokens[start:i])
			start = i + 1
		}
	}
	if start <= len(tokens) {
		parts = append(parts, tokens[start:])
	}
	return parts
}

func isSQLConstantLiteral(tok analyzer.SQLToken) (kind, val string, ok bool) {
	switch tok.Kind() {
	case analyzer.SQLTokNumber:
		return "num", tok.Raw(), true
	case analyzer.SQLTokString:
		return "str", tok.Raw(), true
	case analyzer.SQLTokWord:
		if tok.IsWord("TRUE") || tok.IsWord("FALSE") {
			return "bool", tok.Upper(), true
		}
	}
	return "", "", false
}

func isSimpleSQLTautology(tokens []analyzer.SQLToken) bool {
	tokens = unwrapSQLOuterParens(tokens)
	switch len(tokens) {
	case 1:
		return tokens[0].IsWord("TRUE") || (tokens[0].IsNumber() && tokens[0].Raw() != "0" && tokens[0].Raw() != "0.0")
	case 2:
		return tokens[0].IsWord("NOT") && (tokens[1].IsWord("FALSE") || (tokens[1].IsNumber() && (tokens[1].Raw() == "0" || tokens[1].Raw() == "0.0")))
	case 3:
		k1, v1, ok1 := isSQLConstantLiteral(tokens[0])
		k2, v2, ok2 := isSQLConstantLiteral(tokens[2])
		if !ok1 || !ok2 || k1 != k2 || tokens[1].Kind() != analyzer.SQLTokOp {
			return false
		}
		op := tokens[1].Raw()
		if (op == "=" || op == "==" || op == ">=" || op == "<=") && v1 == v2 {
			return true
		}
		if (op == "!=" || op == "<>") && v1 != v2 {
			return true
		}
		if k1 == "num" {
			n1, err1 := strconv.ParseFloat(v1, 64)
			n2, err2 := strconv.ParseFloat(v2, 64)
			if err1 == nil && err2 == nil {
				switch op {
				case ">":
					return n1 > n2
				case ">=":
					return n1 >= n2
				case "<":
					return n1 < n2
				case "<=":
					return n1 <= n2
				}
			}
		}
	case 4:
		if tokens[1].IsWord("IS") && tokens[2].IsWord("NOT") && tokens[3].IsWord("NULL") {
			_, _, ok := isSQLConstantLiteral(tokens[0])
			return ok
		}
	}
	return false
}

func sqlWhereHasTautology(tokens []analyzer.SQLToken, allowTopSimple bool) bool {
	tokens = unwrapSQLOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if allowTopSimple && isSimpleSQLTautology(tokens) {
		return true
	}
	orBranches := splitSQLTopLevelKeyword(tokens, "OR")
	if len(orBranches) > 1 {
		for _, br := range orBranches {
			if isSimpleSQLTautology(br) || sqlWhereHasTautology(br, true) {
				return true
			}
		}
		return false
	}
	andBranches := splitSQLTopLevelKeyword(tokens, "AND")
	if len(andBranches) > 1 {
		allSimple := true
		for _, br := range andBranches {
			if !isSimpleSQLTautology(br) {
				allSimple = false
			}
			if sqlWhereHasTautology(br, false) {
				return true
			}
		}
		return allSimple
	}
	return false
}

var sqlNonColumnWords = map[string]bool{
	"TRUE": true, "FALSE": true, "NULL": true, "AND": true, "OR": true, "NOT": true, "IS": true,
}

func sqlWhereIsRealPredicate(tokens []analyzer.SQLToken) bool {
	if len(tokens) == 0 || sqlWhereHasTautology(tokens, true) {
		return false
	}
	for _, tok := range tokens {
		if tok.IsIdent() && !sqlNonColumnWords[tok.Upper()] {
			return true
		}
	}
	return false
}

func sqlSetAssignmentsGuardStatus(setTokens []analyzer.SQLToken, allowCase bool) (hasAssign, allPreserved bool) {
	assignments := analyzer.SplitSQLTopLevelComma(setTokens)
	allPreserved = len(assignments) > 0
	for _, assign := range assignments {
		eqIdx := -1
		depth := 0
		for i, tok := range assign {
			if tok.IsLParen() {
				depth++
			} else if tok.IsRParen() && depth > 0 {
				depth--
			} else if depth == 0 && tok.IsOp("=") {
				eqIdx = i
				break
			}
		}
		if eqIdx < 0 {
			allPreserved = false
			continue
		}
		hasAssign = true
		rhs := assign[eqIdx+1:]
		if !sqlTokensHavePreservingExpr(rhs, allowCase) {
			allPreserved = false
		}
	}
	return hasAssign, hasAssign && allPreserved
}

func sqlTokensHavePreservingExpr(tokens []analyzer.SQLToken, allowCase bool) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsWord("COALESCE") && i+1 < len(tokens) && tokens[i+1].IsLParen() {
			return true
		}
		if allowCase && tokens[i].IsWord("CASE") {
			return true
		}
	}
	return false
}

func inspectSQLUpsertSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []HighLevelSignal {
	var out []HighLevelSignal
	for _, stmt := range stmts {
		for _, clause := range extractSQLUpsertClauses(stmt) {
			hasAssign, allPreserved := sqlSetAssignmentsGuardStatus(clause.setTokens, true)
			if !hasAssign || allPreserved || sqlWhereIsRealPredicate(clause.whereTokens) {
				continue
			}
			ln := clause.conflictLine
			out = append(out, HighLevelSignal{
				SignalID: SigPipeIdempotencyKeyOverwrite, Domain: DomainDataPipeline, AdapterKind: string(InfraSQL),
				File: relPath, SectionOrSymbol: "sql.upsert", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: sqlLineSnippet(lines, ln),
				Detail:          "ON CONFLICT DO UPDATE overwrites columns unconditionally without COALESCE or version predicate",
				SuggestedAction: "Preserve non-null columns via COALESCE(EXCLUDED.col, target.col) and monotonic version checks.",
			})
		}
	}
	return out
}

func inspectSQLMultiSourceDriftSignal(relPath, text string, lines []string) *HighLevelSignal {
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
	return &HighLevelSignal{
		SignalID: SigPipeMultiSourceMetricDrift, Domain: DomainDataPipeline, AdapterKind: string(InfraSQL),
		File: relPath, SectionOrSymbol: "sql.multi_source_coalesce", LineStart: ln, LineEnd: ln,
		Severity: "audit_required", Confidence: "high", Snippet: strings.TrimSpace(lines[ln-1]),
		Detail:          fmt.Sprintf("COALESCE merges columns from distinct sources (%s, %s) without unit/scale normalization or drift reconciliation", a1, a2),
		SuggestedAction: "Normalize source units/semantics explicitly and record source provenance + reconciliation delta before coalescing.",
		Capability:      "sql-multi-source-drift",
		SQLMultiSourceMetric: &SQLMultiSourceMetricDeclaration{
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

func inspectSQLLateEventSignal(relPath string, stmts [][]analyzer.SQLToken, lines []string) []HighLevelSignal {
	var out []HighLevelSignal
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
			out = append(out, HighLevelSignal{
				SignalID: SigPipeLateOutOfOrderData, Domain: DomainDataPipeline, AdapterKind: string(InfraSQL),
				File: relPath, SectionOrSymbol: "sql.late_window", LineStart: ln, LineEnd: ln,
				Severity: "audit_required", Confidence: "high", Snippet: sqlLineSnippet(lines, ln),
				Detail:          "event_time predicate filters strictly against wall-clock NOW()/CURRENT_TIMESTAMP without a late-arrival lookback INTERVAL",
				SuggestedAction: "Apply a bounded late-arrival lookback window (e.g. NOW() - INTERVAL '...') and route out-of-window events to backfill/reconciliation.",
				Capability:      "sql-late-event-window",
				SQLLateEvent: &SQLLateEventDeclaration{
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

type sysctlRuleFunc func(relPath, raw, trim, key string, ln, val int) *HighLevelSignal

var sysctlValidators = map[string]sysctlRuleFunc{
	"net.ipv4.tcp_tw_recycle": func(relPath, raw, trim, key string, ln, val int) *HighLevelSignal {
		if val == 0 {
			return nil
		}
		return &HighLevelSignal{
			SignalID: SigLinuxKernelSysctlRisk, Domain: DomainLinuxSystem, AdapterKind: string(InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "block", Confidence: "high", Snippet: trim,
			Capability:      "sysctl-deprecated-tcp-tw-recycle",
			Detail:          "net.ipv4.tcp_tw_recycle=1 drops SYN packets from clients behind NAT and was removed in Linux 4.12+",
			SuggestedAction: "Remove net.ipv4.tcp_tw_recycle or set it to 0; use tcp_tw_reuse=1 only for outbound client sockets.",
			SysctlTCPTimeWaitRecycle: &SysctlTCPTimeWaitRecycleDeclaration{
				DeclaredTCPTimeWaitRecycle: val,
				Anchor:                     archfacts.Anchor{File: relPath, Line: ln, Column: strings.Index(raw, key) + 1},
			},
		}
	},
	"net.ipv4.tcp_syncookies": func(relPath, _, trim, key string, ln, val int) *HighLevelSignal {
		if val != 0 {
			return nil
		}
		return &HighLevelSignal{
			SignalID: SigLinuxKernelSysctlRisk, Domain: DomainLinuxSystem, AdapterKind: string(InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "net.ipv4.tcp_syncookies=0 disables SYN flood protection on high-load network servers",
			SuggestedAction: "Set net.ipv4.tcp_syncookies = 1.",
		}
	},
	"net.core.somaxconn": func(relPath, _, trim, key string, ln, val int) *HighLevelSignal {
		if val >= 1024 {
			return nil
		}
		return &HighLevelSignal{
			SignalID: SigLinuxKernelSysctlRisk, Domain: DomainLinuxSystem, AdapterKind: string(InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "net.core.somaxconn=" + strconv.Itoa(val) + " (<1024) caps TCP accept queue and causes silent connection drops under bursts",
			SuggestedAction: "Raise net.core.somaxconn (e.g. >= 4096) alongside application listen backlog.",
		}
	},
	"fs.file-max": func(relPath, _, trim, key string, ln, val int) *HighLevelSignal {
		if val >= 65536 {
			return nil
		}
		return &HighLevelSignal{
			SignalID: SigLinuxKernelSysctlRisk, Domain: DomainLinuxSystem, AdapterKind: string(InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "fs.file-max=" + strconv.Itoa(val) + " (<65536) risks EMFILE/ENFILE file descriptor exhaustion on network hosts",
			SuggestedAction: "Increase fs.file-max and per-service LimitNOFILE ulimits.",
		}
	},
	"vm.swappiness": func(relPath, raw, trim, key string, ln, val int) *HighLevelSignal {
		if val <= 60 {
			return nil
		}
		return &HighLevelSignal{
			SignalID: SigLinuxKernelSysctlRisk, Domain: DomainLinuxSystem, AdapterKind: string(InfraSysctl),
			File: relPath, SectionOrSymbol: key, LineStart: ln, LineEnd: ln,
			Severity: "advisory", Confidence: "high", Snippet: trim,
			Detail:           "vm.swappiness=" + strconv.Itoa(val) + " (>60) encourages aggressive swapping, causing latency tail spikes on latency-sensitive services",
			SuggestedAction:  "Lower vm.swappiness (e.g. 1-10) for low-latency backend/database hosts.",
			Capability:       "sysctl-swappiness-context",
			SysctlSwappiness: &SysctlSwappinessDeclaration{Value: int64(val), Anchor: archfacts.Anchor{File: relPath, Line: ln, Column: strings.Index(raw, key) + 1}},
		}
	},
}

func analyzeSysctlConf(relPath string, src []byte) []HighLevelSignal {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	var signals []HighLevelSignal
	for i, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		parts := strings.SplitN(trim, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		validator := sysctlValidators[key]
		if validator == nil {
			continue
		}
		val, numErr := strconv.Atoi(strings.TrimSpace(parts[1]))
		if numErr != nil {
			continue
		}
		if sig := validator(relPath, raw, trim, key, i+1, val); sig != nil {
			signals = append(signals, *sig)
		}
	}
	return signals
}

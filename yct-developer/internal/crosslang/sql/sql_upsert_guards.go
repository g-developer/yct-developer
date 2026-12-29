package sql

import (
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

var upsertMonotonicColRe = regexp.MustCompile(`(?i)^(?:version|revision|rev|seq(?:uence)?|generation|epoch|timestamp|[a-z][a-z0-9_]*(?:_at|_at_utc|_time|_ts))$`)

func sqlHasExcludedColumnRef(tokens []analyzer.SQLToken) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			return true
		}
	}
	return false
}

func sqlHasTargetColumnRef(tokens []analyzer.SQLToken) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && i+2 < len(tokens) && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			i += 2
			continue
		}
		if !tokens[i].IsIdent() || sqlNonColumnWords[tokens[i].Upper()] {
			continue
		}
		if i+1 < len(tokens) && tokens[i+1].IsLParen() {
			continue
		}
		if strings.HasPrefix(tokens[i].Raw(), "$") {
			continue
		}
		return true
	}
	return false
}

func sqlHasTargetMonotonicColumn(tokens []analyzer.SQLToken) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && i+2 < len(tokens) && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			i += 2
			continue
		}
		if tokens[i].IsIdent() && upsertMonotonicColRe.MatchString(tokens[i].Raw()) {
			if i+1 < len(tokens) && tokens[i+1].IsLParen() {
				continue
			}
			return true
		}
	}
	return false
}

func sqlIsNonZeroComparator(tokens []analyzer.SQLToken) bool {
	tokens = unwrapSQLOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if len(tokens) == 1 && tokens[0].IsNumber() && (tokens[0].Raw() == "0" || tokens[0].Raw() == "0.0") {
		return false
	}
	return true
}

func isSQLOrderingOp(tok analyzer.SQLToken) bool {
	return tok.IsOp(">") || tok.IsOp(">=") || tok.IsOp("<") || tok.IsOp("<=")
}

func sqlDisjunctHasMonotonicGuard(tokens []analyzer.SQLToken) bool {
	tokens = unwrapSQLOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if orBranches := splitSQLTopLevelKeyword(tokens, "OR"); len(orBranches) > 1 {
		for _, br := range orBranches {
			if !sqlDisjunctHasMonotonicGuard(br) {
				return false
			}
		}
		return true
	}
	if andBranches := splitSQLTopLevelKeyword(tokens, "AND"); len(andBranches) > 1 {
		for _, br := range andBranches {
			if sqlDisjunctHasMonotonicGuard(br) {
				return true
			}
		}
		return false
	}
	depth := 0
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
		if depth != 0 || !isSQLOrderingOp(tok) {
			continue
		}
		lhs, rhs := tokens[:i], tokens[i+1:]
		if (sqlHasExcludedColumnRef(lhs) && sqlHasTargetColumnRef(rhs)) ||
			(sqlHasExcludedColumnRef(rhs) && sqlHasTargetColumnRef(lhs)) {
			return true
		}
		if (sqlHasTargetMonotonicColumn(lhs) && sqlIsNonZeroComparator(rhs)) ||
			(sqlHasTargetMonotonicColumn(rhs) && sqlIsNonZeroComparator(lhs)) {
			return true
		}
	}
	return false
}

func whereClauseHasMonotonicGuard(tokens []analyzer.SQLToken) bool {
	if len(tokens) == 0 || sqlWhereHasTautology(tokens, true) {
		return false
	}
	return sqlDisjunctHasMonotonicGuard(tokens)
}

// HasPreciseUpsertVersionGuard reports whether statement's ON CONFLICT clauses all carry a monotonic WHERE guard.
func HasPreciseUpsertVersionGuard(statement string) bool {
	clauses := ExtractSQLUpsertClauses(analyzer.TokenizeSQL(statement))
	if len(clauses) == 0 {
		return false
	}
	for _, clause := range clauses {
		if !whereClauseHasMonotonicGuard(clause.WhereTokens) {
			return false
		}
	}
	return true
}

// UpsertStatementTokensHaveGuard classifies whether tokenized SQL ON CONFLICT DO UPDATE clauses preserve columns or carry monotonic WHERE guards.
func UpsertStatementTokensHaveGuard(tokens []analyzer.SQLToken) (hasAssign, hasGuard bool) {
	clauses := ExtractSQLUpsertClauses(tokens)
	if len(clauses) == 0 {
		return false, false
	}
	allGuarded := true
	for _, clause := range clauses {
		cAssign, allCoalesced := sqlSetAssignmentsGuardStatus(clause.setTokens, false)
		if cAssign {
			hasAssign = true
		}
		if !cAssign || (!allCoalesced && !whereClauseHasMonotonicGuard(clause.WhereTokens)) {
			allGuarded = false
		}
	}
	return hasAssign, hasAssign && allGuarded
}

// UpsertStatementHasGuard reports whether a SQL statement's ON CONFLICT DO UPDATE clauses are guarded.
func UpsertStatementHasGuard(statement string) (hasAssign bool, hasGuard bool) {
	return UpsertStatementTokensHaveGuard(analyzer.TokenizeSQL(statement))
}

type SQLUpsertClause struct {
	conflictLine int
	setTokens    []analyzer.SQLToken
	WhereTokens  []analyzer.SQLToken
}

func ExtractSQLUpsertClauses(tokens []analyzer.SQLToken) []SQLUpsertClause {
	var clauses []SQLUpsertClause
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

func scanSingleUpsertClause(tokens []analyzer.SQLToken, onIdx, conflictDepth int) (SQLUpsertClause, int, bool) {
	conflictLine := tokens[onIdx].Line()
	d := conflictDepth
	for j := onIdx + 2; j < len(tokens); j++ {
		if tokens[j].IsLParen() {
			d++
			continue
		}
		if tokens[j].IsRParen() {
			if d == conflictDepth {
				return SQLUpsertClause{}, j, false
			}
			d--
			continue
		}
		if d != conflictDepth || !tokens[j].IsWord("DO") {
			continue
		}
		if j+1 < len(tokens) && tokens[j+1].IsWord("NOTHING") {
			return SQLUpsertClause{}, j + 2, false
		}
		if j+2 < len(tokens) && tokens[j+1].IsWord("UPDATE") && tokens[j+2].IsWord("SET") {
			return scanUpsertSetAndWhere(tokens, j+3, conflictDepth, conflictLine)
		}
	}
	return SQLUpsertClause{}, len(tokens), false
}

func scanUpsertSetAndWhere(tokens []analyzer.SQLToken, setStart, conflictDepth, conflictLine int) (SQLUpsertClause, int, bool) {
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
	var WhereTokens []analyzer.SQLToken
	if whereStart >= 0 && whereStart <= whereEnd {
		WhereTokens = tokens[whereStart:whereEnd]
	}
	return SQLUpsertClause{
		conflictLine: conflictLine,
		setTokens:    tokens[setStart:setEnd],
		WhereTokens:  WhereTokens,
	}, k, true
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

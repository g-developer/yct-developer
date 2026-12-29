package sql

func (t sqlToken) isKind(k sqlTokKind) bool { return t.IsKind(k) }
func (t sqlToken) isIdent() bool            { return t.IsIdent() }
func (t sqlToken) isWord(upper string) bool { return t.IsWord(upper) }
func (t sqlToken) isOp(op string) bool      { return t.IsOp(op) }
func (t sqlToken) isLParen() bool           { return t.IsLParen() }
func (t sqlToken) isComma() bool            { return t.IsComma() }
func (t sqlToken) isDot() bool              { return t.IsDot() }
func (t sqlToken) isStringLit() bool        { return t.IsStringLit() }
func (t sqlToken) isDollarBlock() bool      { return t.IsDollarBlock() }

var sqlParenDepthDelta = map[SQLTokKind]int{
	SQLTokLParen: 1,
	SQLTokRParen: -1,
}

func splitSQLByTopLevelSep(tokens []SQLToken, sep SQLTokKind, skipEmpty bool) [][]SQLToken {
	var parts [][]SQLToken
	depth := 0
	start := 0
	for i, tok := range tokens {
		if d := sqlParenDepthDelta[tok.kind]; d != 0 {
			depth = max(0, depth+d)
			continue
		}
		if depth == 0 && tok.isKind(sep) {
			if !skipEmpty || i > start {
				parts = append(parts, tokens[start:i])
			}
			start = i + 1
		}
	}
	if start < len(tokens) {
		parts = append(parts, tokens[start:])
	}
	return parts
}

// SplitSQLStatements splits a token slice on top-level semicolons (paren depth 0).
func SplitSQLStatements(tokens []SQLToken) [][]SQLToken {
	return splitSQLByTopLevelSep(tokens, SQLTokSemi, true)
}

// SplitSQLTopLevelComma splits tokens by commas at parenthesis depth 0.
func SplitSQLTopLevelComma(tokens []SQLToken) [][]SQLToken {
	return splitSQLByTopLevelSep(tokens, SQLTokComma, false)
}

// ExtractSQLParenGroup returns the balanced inner token slice inside the '(' at lparenIdx
// along with the index of the matching ')'.
func ExtractSQLParenGroup(tokens []SQLToken, lparenIdx int) ([]SQLToken, int, bool) {
	if lparenIdx < 0 || lparenIdx >= len(tokens) || !tokens[lparenIdx].IsLParen() {
		return nil, -1, false
	}
	depth := 0
	for i := lparenIdx; i < len(tokens); i++ {
		if d := sqlParenDepthDelta[tokens[i].kind]; d != 0 {
			depth += d
			if depth == 0 {
				return tokens[lparenIdx+1 : i], i, true
			}
		}
	}
	return nil, -1, false
}

func splitSQLStatements(tokens []sqlToken) [][]sqlToken {
	return SplitSQLStatements(tokens)
}

func splitSQLTopLevelComma(tokens []sqlToken) [][]sqlToken {
	return SplitSQLTopLevelComma(tokens)
}

func extractSQLParenGroup(tokens []sqlToken, lparenIdx int) ([]sqlToken, int, bool) {
	return ExtractSQLParenGroup(tokens, lparenIdx)
}

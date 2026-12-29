package sql

import (
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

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

var (
	sqlStringTautologyOps = map[string]func(string, string) bool{
		"=":  func(a, b string) bool { return a == b },
		"==": func(a, b string) bool { return a == b },
		">=": func(a, b string) bool { return a == b },
		"<=": func(a, b string) bool { return a == b },
		"!=": func(a, b string) bool { return a != b },
		"<>": func(a, b string) bool { return a != b },
	}
	sqlNumericTautologyOps = map[string]func(float64, float64) bool{
		">":  func(a, b float64) bool { return a > b },
		">=": func(a, b float64) bool { return a >= b },
		"<":  func(a, b float64) bool { return a < b },
		"<=": func(a, b float64) bool { return a <= b },
	}
)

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
		if fn, ok := sqlStringTautologyOps[op]; ok && fn(v1, v2) {
			return true
		}
		if k1 == "num" {
			if fn, ok := sqlNumericTautologyOps[op]; ok {
				n1, err1 := strconv.ParseFloat(v1, 64)
				n2, err2 := strconv.ParseFloat(v2, 64)
				if err1 == nil && err2 == nil {
					return fn(n1, n2)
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

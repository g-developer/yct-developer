package sql

import "strings"

type sqlScanner struct {
	src  string
	pos  int
	line int
}

// TokenizeSQL lexes SQL/PLpgSQL text into balanced tokens while preserving 1-based line numbers
// and skipping line (--) and nested block (/* ... */) comments.
func TokenizeSQL(src string) []SQLToken {
	sc := &sqlScanner{src: src, line: 1}
	tokens := make([]SQLToken, 0, len(src)/6+8)
	for sc.pos < len(sc.src) {
		if sc.skipSpaceOrComment() {
			continue
		}
		tokens = append(tokens, sc.scanNextToken())
	}
	return tokens
}

// TokenizeSQLWithLineOffset lexes SQL text and shifts token line numbers so the first line is startLine.
func TokenizeSQLWithLineOffset(src string, startLine int) []SQLToken {
	tokens := TokenizeSQL(src)
	if startLine <= 1 {
		return tokens
	}
	delta := startLine - 1
	for i := range tokens {
		tokens[i].line += delta
	}
	return tokens
}

func tokenizeSQL(src string) []sqlToken {
	return TokenizeSQL(src)
}

func (s *sqlScanner) skipSpaceOrComment() bool {
	ch := s.src[s.pos]
	if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
		if ch == '\n' {
			s.line++
		}
		s.pos++
		return true
	}
	if strings.HasPrefix(s.src[s.pos:], "--") {
		s.skipLineComment()
		return true
	}
	if strings.HasPrefix(s.src[s.pos:], "/*") {
		s.skipBlockComment()
		return true
	}
	return false
}

func (s *sqlScanner) skipLineComment() {
	s.pos += 2
	for s.pos < len(s.src) && s.src[s.pos] != '\n' {
		s.pos++
	}
}

func (s *sqlScanner) skipBlockComment() {
	depth := 1
	s.pos += 2
	for s.pos < len(s.src) && depth > 0 {
		if strings.HasPrefix(s.src[s.pos:], "/*") {
			depth++
			s.pos += 2
			continue
		}
		if strings.HasPrefix(s.src[s.pos:], "*/") {
			depth--
			s.pos += 2
			continue
		}
		if s.src[s.pos] == '\n' {
			s.line++
		}
		s.pos++
	}
}

func (s *sqlScanner) scanNextToken() sqlToken {
	ch := s.src[s.pos]
	if (ch == 'E' || ch == 'e') && s.pos+1 < len(s.src) && s.src[s.pos+1] == '\'' {
		s.pos++
		return s.scanSingleQuoted(true)
	}
	if ch == '\'' {
		return s.scanSingleQuoted(false)
	}
	if ch == '"' {
		return s.scanDoubleQuoted()
	}
	if ch == '$' {
		return s.scanDollarOrParam()
	}
	if isSQLIdentByte(ch, false) {
		return s.scanWord()
	}
	if ch >= '0' && ch <= '9' {
		return s.scanNumber()
	}
	return s.scanPunctOrOp()
}

func (s *sqlScanner) scanSingleQuoted(escapeSlash bool) sqlToken {
	startLine := s.line
	s.pos++
	start := s.pos
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\n' {
			s.line++
		}
		if escapeSlash && ch == '\\' && s.pos+1 < len(s.src) {
			if s.src[s.pos+1] == '\n' {
				s.line++
			}
			s.pos += 2
			continue
		}
		if ch == '\'' {
			if s.pos+1 < len(s.src) && s.src[s.pos+1] == '\'' {
				s.pos += 2
				continue
			}
			raw := s.src[start:s.pos]
			s.pos++
			return sqlToken{kind: sqlTokString, raw: raw, line: startLine}
		}
		s.pos++
	}
	return sqlToken{kind: sqlTokString, raw: s.src[start:], line: startLine}
}

func (s *sqlScanner) scanDoubleQuoted() sqlToken {
	startLine := s.line
	s.pos++
	start := s.pos
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch == '\n' {
			s.line++
		}
		if ch == '"' {
			if s.pos+1 < len(s.src) && s.src[s.pos+1] == '"' {
				s.pos += 2
				continue
			}
			raw := strings.ReplaceAll(s.src[start:s.pos], `""`, `"`)
			s.pos++
			return sqlToken{kind: sqlTokQuotedIdent, raw: raw, lower: strings.ToLower(raw), line: startLine}
		}
		s.pos++
	}
	raw := strings.ReplaceAll(s.src[start:], `""`, `"`)
	return sqlToken{kind: sqlTokQuotedIdent, raw: raw, lower: strings.ToLower(raw), line: startLine}
}

func (s *sqlScanner) scanDollarOrParam() sqlToken {
	if tok, ok := s.scanDollarTagBlock(); ok {
		return tok
	}
	if s.pos+1 < len(s.src) && s.src[s.pos+1] >= '0' && s.src[s.pos+1] <= '9' {
		return s.scanPositionalParam()
	}
	startLine := s.line
	s.pos++
	return sqlToken{kind: sqlTokOp, raw: "$", upper: "$", lower: "$", line: startLine}
}

func (s *sqlScanner) scanDollarTagBlock() (sqlToken, bool) {
	startLine := s.line
	end := s.pos + 1
	for end < len(s.src) && isSQLIdentByte(s.src[end], end > s.pos+1) {
		end++
	}
	if end >= len(s.src) || s.src[end] != '$' {
		return sqlToken{}, false
	}
	tag := s.src[s.pos : end+1]
	bodyStart := end + 1
	closeRel := strings.Index(s.src[bodyStart:], tag)
	if closeRel < 0 {
		return sqlToken{}, false
	}
	body := s.src[bodyStart : bodyStart+closeRel]
	s.line += strings.Count(body, "\n")
	s.pos = bodyStart + closeRel + len(tag)
	return sqlToken{kind: sqlTokDollarBlock, raw: body, line: startLine}, true
}

func (s *sqlScanner) scanPositionalParam() sqlToken {
	startLine := s.line
	start := s.pos
	s.pos += 2
	for s.pos < len(s.src) && s.src[s.pos] >= '0' && s.src[s.pos] <= '9' {
		s.pos++
	}
	raw := s.src[start:s.pos]
	return sqlToken{kind: sqlTokWord, raw: raw, upper: raw, lower: raw, line: startLine}
}

func (s *sqlScanner) scanWord() sqlToken {
	startLine := s.line
	start := s.pos
	for s.pos < len(s.src) && isSQLIdentByte(s.src[s.pos], true) {
		s.pos++
	}
	raw := s.src[start:s.pos]
	return sqlToken{
		kind:  sqlTokWord,
		raw:   raw,
		upper: strings.ToUpper(raw),
		lower: strings.ToLower(raw),
		line:  startLine,
	}
}

func (s *sqlScanner) scanNumber() sqlToken {
	startLine := s.line
	start := s.pos
	hasDot := false
	for s.pos < len(s.src) {
		ch := s.src[s.pos]
		if ch >= '0' && ch <= '9' {
			s.pos++
			continue
		}
		if ch == '.' && !hasDot && s.pos+1 < len(s.src) && s.src[s.pos+1] >= '0' && s.src[s.pos+1] <= '9' {
			hasDot = true
			s.pos++
			continue
		}
		break
	}
	raw := s.src[start:s.pos]
	return sqlToken{kind: sqlTokNumber, raw: raw, upper: raw, lower: raw, line: startLine}
}

var sqlSinglePunctKind = map[byte]sqlTokKind{
	'(': sqlTokLParen,
	')': sqlTokRParen,
	',': sqlTokComma,
	';': sqlTokSemi,
	'.': sqlTokDot,
}

func (s *sqlScanner) scanPunctOrOp() sqlToken {
	startLine := s.line
	ch := s.src[s.pos]
	if kind, ok := sqlSinglePunctKind[ch]; ok {
		s.pos++
		raw := s.src[s.pos-1 : s.pos]
		return sqlToken{kind: kind, raw: raw, upper: raw, lower: raw, line: startLine}
	}
	for _, op := range []string{"<>", "!=", "<=", ">=", ":=", "::", "||"} {
		if strings.HasPrefix(s.src[s.pos:], op) {
			s.pos += len(op)
			return sqlToken{kind: sqlTokOp, raw: op, upper: op, lower: op, line: startLine}
		}
	}
	s.pos++
	raw := s.src[s.pos-1 : s.pos]
	return sqlToken{kind: sqlTokOp, raw: raw, upper: raw, lower: raw, line: startLine}
}

func isSQLIdentByte(ch byte, allowDigit bool) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || (allowDigit && ch >= '0' && ch <= '9')
}

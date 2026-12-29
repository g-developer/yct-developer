package sql

// SQLTokKind identifies the lexical category of a SQLToken.
type SQLTokKind uint8

type sqlTokKind = SQLTokKind

const (
	SQLTokWord SQLTokKind = iota
	SQLTokQuotedIdent
	SQLTokString
	SQLTokDollarBlock
	SQLTokLParen
	SQLTokRParen
	SQLTokComma
	SQLTokSemi
	SQLTokDot
	SQLTokNumber
	SQLTokOp

	sqlTokWord        = SQLTokWord
	sqlTokQuotedIdent = SQLTokQuotedIdent
	sqlTokString      = SQLTokString
	sqlTokDollarBlock = SQLTokDollarBlock
	sqlTokLParen      = SQLTokLParen
	sqlTokRParen      = SQLTokRParen
	sqlTokComma       = SQLTokComma
	sqlTokSemi        = SQLTokSemi
	sqlTokDot         = SQLTokDot
	sqlTokNumber      = SQLTokNumber
	sqlTokOp          = SQLTokOp
)

// SQLToken represents a single lexed SQL/PLpgSQL token with 1-based line number.
type SQLToken struct {
	kind  SQLTokKind
	raw   string
	upper string
	lower string
	line  int
}

type sqlToken = SQLToken

func (t SQLToken) Kind() SQLTokKind       { return t.kind }
func (t SQLToken) Raw() string            { return t.raw }
func (t SQLToken) Upper() string          { return t.upper }
func (t SQLToken) Lower() string          { return t.lower }
func (t SQLToken) Line() int              { return t.line }
func (t SQLToken) IsKind(k SQLTokKind) bool { return t.kind == k }
func (t SQLToken) IsIdent() bool          { return t.kind == SQLTokWord || t.kind == SQLTokQuotedIdent }
func (t SQLToken) IsWord(upper string) bool { return t.kind == SQLTokWord && t.upper == upper }
func (t SQLToken) IsOp(op string) bool    { return t.kind == SQLTokOp && t.raw == op }
func (t SQLToken) IsLParen() bool         { return t.kind == SQLTokLParen }
func (t SQLToken) IsRParen() bool         { return t.kind == SQLTokRParen }
func (t SQLToken) IsComma() bool          { return t.kind == SQLTokComma }
func (t SQLToken) IsSemi() bool           { return t.kind == SQLTokSemi }
func (t SQLToken) IsDot() bool            { return t.kind == SQLTokDot }
func (t SQLToken) IsNumber() bool         { return t.kind == SQLTokNumber }
func (t SQLToken) IsStringLit() bool      { return t.kind == SQLTokString }
func (t SQLToken) IsDollarBlock() bool    { return t.kind == SQLTokDollarBlock }

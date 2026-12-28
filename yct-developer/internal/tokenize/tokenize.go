package tokenize

import (
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// TokenizerVersion identifies the canonical v2 tokenizer & token counting contract.
	TokenizerVersion = "v2.1"
	// TokenizerFormulaVersion freezes the RFC v1 deterministic formula per Spike S-4.
	TokenizerFormulaVersion = "v1"
	// TokenCounterFormula documents the deterministic RFC §2.5.1 token counting formula.
	TokenCounterFormula = "ceil(cjk_chars*1.0+non_cjk_utf8_bytes/3.5)"
	// MixedSafetyFactor is the Spike S-4 calibrated 1.22x safety multiplier for mixed bilingual/code projections.
	MixedSafetyFactor = 1.22
	// SafePlaybookMaxTokens is the Spike S-4 RFC-v1 projection guardrail for tactic packs (245 * 1.22 = 299 <= 300).
	SafePlaybookMaxTokens = 245
	// SafeCardMaxTokens is the Spike S-4 RFC-v1 projection guardrail for cards (<= 205).
	SafeCardMaxTokens = 205
)

// CalibratedMixedTokens applies the Spike S-4 1.22x mixed safety multiplier to an RFC-v1 token reading.
func CalibratedMixedTokens(rfcV1Tokens int) int {
	if rfcV1Tokens <= 0 {
		return 0
	}
	return int(math.Ceil(float64(rfcV1Tokens) * MixedSafetyFactor))
}

// TokenCount records the deterministic breakdown produced by CountTokens.
type TokenCount struct {
	Tokens           int    `json:"tokens"`
	CJKChars         int    `json:"cjk_chars"`
	NonCJKUTF8Bytes  int    `json:"non_cjk_utf8_bytes"`
	TotalChars       int    `json:"total_chars"`
	UTF8Bytes        int    `json:"utf8_bytes"`
	Formula          string `json:"formula"`
	TokenizerVersion string `json:"tokenizer_version"`
}

// IsCJKRune reports whether r falls in the RFC §2.5.1 CJK unified ideograph or
// fullwidth/CJK punctuation ranges (U+4E00..9FFF, U+3400..4DBF, U+3000..303F, U+FF00..FFEF).
func IsCJKRune(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0x3000 && r <= 0x303F) ||
		(r >= 0xFF00 && r <= 0xFFEF)
}

// CountTokens implements the single canonical RFC §2.5.1 token counting formula:
//
//	tokens = ceil(cjk_chars * 1.0 + non_cjk_utf8_bytes / 3.5)
//
// It MUST be applied to the final visible text including any host prefix.
func CountTokens(text string) TokenCount {
	cjkChars := 0
	nonCJKBytes := 0
	totalChars := 0
	for _, r := range text {
		totalChars++
		if IsCJKRune(r) {
			cjkChars++
		} else {
			n := utf8.RuneLen(r)
			if n < 0 {
				n = 1
			}
			nonCJKBytes += n
		}
	}
	tokens := 0
	if totalChars > 0 {
		tokens = int(math.Ceil(float64(cjkChars)*1.0 + float64(nonCJKBytes)/3.5))
	}
	return TokenCount{
		Tokens:           tokens,
		CJKChars:         cjkChars,
		NonCJKUTF8Bytes:  nonCJKBytes,
		TotalChars:       totalChars,
		UTF8Bytes:        len(text),
		Formula:          TokenCounterFormula,
		TokenizerVersion: TokenizerVersion,
	}
}

// CountWithHostPrefix measures the final visible text with its host prefix included.
func CountWithHostPrefix(hostPrefix, body string) TokenCount {
	if hostPrefix == "" {
		return CountTokens(body)
	}
	return CountTokens(hostPrefix + body)
}

// Tokenize performs deterministic bilingual code-aware tokenization (ASCII identifier
// splitting + CJK 2-gram and short-run 3-gram extraction) shared across Go and Python
// offline snapshot compilation.
type tokenCollector struct {
	out    []string
	seen   map[string]bool
	cur    strings.Builder
	cjkRun []rune
}

func (tc *tokenCollector) add(tok string) {
	if tok != "" && !tc.seen[tok] {
		tc.seen[tok] = true
		tc.out = append(tc.out, tok)
	}
}

func (tc *tokenCollector) flushWord() {
	if tc.cur.Len() > 0 {
		tc.add(strings.ToLower(tc.cur.String()))
		tc.cur.Reset()
	}
}

func (tc *tokenCollector) flushCJK() {
	n := len(tc.cjkRun)
	if n == 1 {
		tc.add(string(tc.cjkRun[0]))
	} else if n > 1 {
		for i := 0; i+1 < n; i++ {
			tc.add(string(tc.cjkRun[i : i+2]))
		}
		if n >= 3 && n <= 8 {
			for i := 0; i+2 < n; i++ {
				tc.add(string(tc.cjkRun[i : i+3]))
			}
		}
	}
	tc.cjkRun = tc.cjkRun[:0]
}

func (tc *tokenCollector) step(runes []rune, i int) {
	r := runes[i]
	if r >= 0x4E00 && r <= 0x9FFF {
		tc.flushWord()
		tc.cjkRun = append(tc.cjkRun, r)
		return
	}
	if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		tc.flushWord()
		tc.flushCJK()
		return
	}
	tc.flushCJK()
	if unicode.IsUpper(r) && tc.cur.Len() > 0 && i > 0 {
		prev := runes[i-1]
		nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if !unicode.IsUpper(prev) || nextIsLower {
			tc.add(strings.ToLower(tc.cur.String()))
			tc.cur.Reset()
		}
	}
	tc.cur.WriteRune(r)
}

func Tokenize(text string) []string {
	tc := tokenCollector{seen: make(map[string]bool)}
	runes := []rune(text)
	for i := range runes {
		tc.step(runes, i)
	}
	tc.flushWord()
	tc.flushCJK()
	return tc.out
}

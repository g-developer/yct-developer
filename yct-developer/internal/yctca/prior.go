package yctca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// PriorResult summarizes existing implementations from `yct-ca prior --json`.
type PriorResult struct {
	Keywords        []string      `json:"keywords"`
	Verdict         string        `json:"verdict"`
	CandidateCount  int           `json:"candidate_count"`
	DocCount        int           `json:"doc_count"`
	CodeGraphState  string        `json:"codegraph_state"`
	Symbols         []PriorSymbol `json:"symbols"`
	Paths           []string      `json:"paths"`
	Definitions     []PriorDef    `json:"definitions"`
	Errors          []string      `json:"errors,omitempty"`
	UnavailableNote string        `json:"unavailable_note,omitempty"`
}

// PriorSymbol represents a matched existing symbol candidate.
type PriorSymbol struct {
	Symbol        string `json:"symbol"`
	Name          string `json:"name,omitempty"`
	QualifiedName string `json:"qualified_name,omitempty"`
	Path          string `json:"path"`
	FilePath      string `json:"filePath,omitempty"`
	Line          int    `json:"line"`
	StartLine     int    `json:"startLine,omitempty"`
	Kind          string `json:"kind,omitempty"`
	IsTest        bool   `json:"is_test,omitempty"`
}

// PriorDef holds concrete symbol definitions parsed from prior JSON when provided as strings or maps.
type PriorDef struct {
	Name string `json:"name,omitempty"`
	Path string `json:"path,omitempty"`
	Line int    `json:"line,omitempty"`
	Raw  string `json:"raw,omitempty"`
}

type priorRaw struct {
	Verdict   string   `json:"verdict"`
	Keywords  []string `json:"keywords"`
	Paths     []string `json:"paths"`
	Errors    []string `json:"errors"`
	CodeGraph struct {
		State       string        `json:"state"`
		Symbols     []PriorSymbol `json:"symbols"`
		Definitions []PriorSymbol `json:"definitions"`
	} `json:"codegraph"`
	Counts struct {
		Candidates int `json:"candidates"`
		Docs       int `json:"docs"`
	} `json:"counts"`
	Symbols     []json.RawMessage `json:"symbols"`
	Definitions []json.RawMessage `json:"definitions"`
}

// Prior runs `yct-ca prior` in root for keywords and optional symbol name.
func (c *Client) Prior(ctx context.Context, root string, keywords []string, symbol string, limit int) PriorResult {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	res := PriorResult{Keywords: keywords, Verdict: "UNAVAILABLE"}
	if len(keywords) == 0 && strings.TrimSpace(symbol) == "" {
		res.UnavailableNote = "no keywords or symbol provided for yct-ca prior"
		return res
	}
	args := buildPriorArgs(keywords, symbol, limit)
	ctx, cancel := context.WithTimeout(ctx, c.DefaultTimout)
	defer cancel()

	out, errOut, runErr := c.Runner.Run(ctx, absRoot, c.YctCABin, args...)
	if runErr != nil && len(bytes.TrimSpace(out)) == 0 {
		res.UnavailableNote = strings.TrimSpace(fmt.Sprintf("yct-ca prior failed: %v %s", runErr, string(errOut)))
		return res
	}
	var parsed priorRaw
	if err := json.Unmarshal(out, &parsed); err != nil {
		res.UnavailableNote = fmt.Sprintf("decode yct-ca prior json: %v", err)
		return res
	}
	populatePriorResult(&res, parsed, errOut, runErr)
	return res
}

func buildPriorArgs(keywords []string, symbol string, limit int) []string {
	args := make([]string, 0, len(keywords)+6)
	args = append(args, "prior")
	for _, kw := range keywords {
		if t := strings.TrimSpace(kw); t != "" {
			args = append(args, t)
		}
	}
	if s := strings.TrimSpace(symbol); s != "" {
		args = append(args, "--symbol", s)
	}
	if limit > 0 {
		args = append(args, "--limit", strconv.Itoa(limit))
	}
	return append(args, "--json")
}

func populatePriorResult(res *PriorResult, parsed priorRaw, errOut []byte, runErr error) {
	res.Verdict = parsed.Verdict
	res.Errors = parsed.Errors
	res.CodeGraphState = parsed.CodeGraph.State
	res.CandidateCount = parsed.Counts.Candidates
	res.DocCount = parsed.Counts.Docs
	if runErr != nil && len(parsed.Errors) == 0 && res.Verdict == "" {
		res.UnavailableNote = strings.TrimSpace(fmt.Sprintf("yct-ca prior exited with error: %v %s", runErr, string(errOut)))
	}
	pathSet := make(map[string]bool)
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !pathSet[p] {
			pathSet[p] = true
			res.Paths = append(res.Paths, p)
		}
	}
	collectCodeGraphPriorSymbols(res, parsed, addPath)
	collectTopLevelPriorSymbols(res, parsed, addPath)
	collectPriorDefinitions(res, parsed.Definitions, addPath)
	for _, p := range parsed.Paths {
		addPath(p)
	}
}

func collectCodeGraphPriorSymbols(res *PriorResult, parsed priorRaw, addPath func(string)) {
	for _, cs := range append(parsed.CodeGraph.Symbols, parsed.CodeGraph.Definitions...) {
		if cs.Path == "" {
			cs.Path = cs.FilePath
		}
		if cs.Line == 0 {
			cs.Line = cs.StartLine
		}
		if cs.Symbol == "" {
			cs.Symbol = firstNonEmptyStr(cs.QualifiedName, cs.Name)
		}
		if cs.Symbol != "" || cs.Path != "" {
			res.Symbols = append(res.Symbols, cs)
			addPath(cs.Path)
		}
	}
}

func collectTopLevelPriorSymbols(res *PriorResult, parsed priorRaw, addPath func(string)) {
	for _, rawSym := range parsed.Symbols {
		var s PriorSymbol
		if err := json.Unmarshal(rawSym, &s); err == nil {
			if s.Symbol == "" && s.Name != "" {
				s.Symbol = s.Name
			}
			if s.Symbol != "" || s.Path != "" {
				res.Symbols = append(res.Symbols, s)
				addPath(s.Path)
				continue
			}
		}
		if len(parsed.CodeGraph.Symbols) == 0 {
			var str string
			if err := json.Unmarshal(rawSym, &str); err == nil && str != "" {
				res.Symbols = append(res.Symbols, PriorSymbol{Symbol: str})
			}
		}
	}
}

func collectPriorDefinitions(res *PriorResult, rawDefs []json.RawMessage, addPath func(string)) {
	seenDefs := make(map[string]bool)
	for _, rawDef := range rawDefs {
		d, ok := parseAndFilterPriorDef(rawDef)
		if !ok {
			continue
		}
		dk := d.Name + "|" + d.Path + "|" + strconv.Itoa(d.Line)
		if seenDefs[dk] {
			continue
		}
		seenDefs[dk] = true
		res.Definitions = append(res.Definitions, d)
		addPath(d.Path)
	}
}

var (
	priorRawLocRe      = regexp.MustCompile(`^([^:\s][^:]*):(\d+):\s*(.+)$`)
	priorValidSymRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.*:/-]*$`)
	priorGoFuncDeclRe  = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\b`)
	priorGoTypeDeclRe  = regexp.MustCompile(`^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	priorGoVarConstRe  = regexp.MustCompile(`^\s*(?:const|var)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	priorJSClassFnRe   = regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	priorPyDefClassRe  = regexp.MustCompile(`^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	priorSQLCreateRe   = regexp.MustCompile(`(?i)^\s*create\s+(?:or\s+replace\s+)?(?:unique\s+)?(?:table|view|materialized\s+view|function|procedure|type|trigger)\s+(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_.]*)`)
	priorSQLStmtHeadRe = regexp.MustCompile(`(?i)^\s*(?:select|insert|update|delete|with|from|where|join|left\s+join|right\s+join|inner\s+join|order\s+by|group\s+by|having|limit|values|set|on\s+conflict|returning)\b`)
	priorCallSiteRe    = regexp.MustCompile(`^\s*(?:return|if|for|switch|case|defer|go|await|else|elif|while|try|catch|throw|raise)\b|:=`)
)

var priorNoiseKeywords = map[string]bool{
	"select": true, "from": true, "where": true, "insert": true, "into": true, "update": true,
	"set": true, "delete": true, "create": true, "alter": true, "drop": true, "table": true,
	"index": true, "view": true, "join": true, "left": true, "right": true, "inner": true,
	"outer": true, "cross": true, "on": true, "and": true, "or": true, "not": true, "null": true,
	"as": true, "in": true, "is": true, "exists": true, "between": true, "like": true, "ilike": true,
	"order": true, "group": true, "by": true, "having": true, "limit": true, "offset": true,
	"values": true, "returning": true, "conflict": true, "nothing": true, "begin": true,
	"commit": true, "rollback": true, "with": true, "case": true, "when": true, "then": true,
	"else": true, "end": true, "primary": true, "foreign": true, "key": true, "references": true,
	"default": true, "unique": true, "check": true, "trigger": true, "schema": true, "union": true,
	"distinct": true, "count": true, "sum": true, "avg": true, "min": true, "max": true,
	"coalesce": true, "cast": true, "lateral": true, "unnest": true,
	"func": true, "function": true, "type": true, "struct": true, "interface": true, "class": true,
	"def": true, "return": true, "if": true, "for": true, "range": true, "switch": true,
	"break": true, "continue": true, "defer": true, "go": true, "chan": true, "map": true,
	"package": true, "import": true, "const": true, "var": true, "let": true, "try": true,
	"catch": true, "finally": true, "throw": true, "async": true, "await": true, "new": true,
	"this": true, "self": true, "super": true, "true": true, "false": true, "nil": true,
	"none": true, "undefined": true, "error": true, "err": true, "ctx": true, "string": true,
	"int": true, "int64": true, "uint": true, "float64": true, "bool": true, "byte": true,
	"any": true, "void": true, "public": true, "private": true, "protected": true, "static": true,
	"final": true, "export": true, "pass": true, "yield": true, "lambda": true, "while": true,
	"do": true, "enum": true, "impl": true, "pub": true, "fn": true, "match": true,
}

func isASTDefinitionKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "function", "method", "struct", "interface", "type", "class", "const", "constant", "var", "variable", "table", "view", "enum", "trait":
		return true
	default:
		return false
	}
}

func extractDeclaredSymbolFromSnippet(snippet string) (string, bool) {
	s := strings.TrimSpace(snippet)
	if s == "" {
		return "", false
	}
	for _, re := range []*regexp.Regexp{
		priorGoFuncDeclRe, priorGoTypeDeclRe, priorGoVarConstRe,
		priorJSClassFnRe, priorPyDefClassRe, priorSQLCreateRe,
	} {
		if m := re.FindStringSubmatch(s); len(m) >= 2 && m[1] != "" {
			return m[1], true
		}
	}
	return "", false
}

func isValidPriorDefName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) < 2 || !priorValidSymRe.MatchString(name) {
		return false
	}
	low := strings.ToLower(name)
	if priorNoiseKeywords[low] {
		return false
	}
	if dot := strings.LastIndexAny(low, ".:/"); dot >= 0 && dot+1 < len(low) {
		return !priorNoiseKeywords[low[dot+1:]]
	}
	return true
}

func parseAndFilterPriorDef(rawDef json.RawMessage) (PriorDef, bool) {
	trimmed := strings.TrimSpace(string(rawDef))
	if trimmed == "" || trimmed == "null" {
		return PriorDef{}, false
	}
	d, kind, snippet, ok := decodePriorDefEntry(rawDef, trimmed)
	if !ok {
		return PriorDef{}, false
	}
	if !resolvePriorDefSnippetName(&d, kind, snippet) || !isValidPriorDefName(d.Name) {
		return PriorDef{}, false
	}
	d.Raw = trimmed
	return d, true
}

func resolvePriorDefSnippetName(d *PriorDef, kind, snippet string) bool {
	if snippet == "" {
		return true
	}
	if declName, isDecl := extractDeclaredSymbolFromSnippet(snippet); isDecl {
		if d.Name == "" {
			d.Name = declName
		}
		return true
	}
	if isASTDefinitionKind(kind) {
		return true
	}
	if priorSQLStmtHeadRe.MatchString(snippet) || priorCallSiteRe.MatchString(snippet) || strings.Contains(snippet, "(") || d.Name == "" {
		return false
	}
	return true
}

func decodePriorDefEntry(rawDef json.RawMessage, trimmed string) (PriorDef, string, string, bool) {
	var obj struct {
		Name          string `json:"name"`
		Symbol        string `json:"symbol"`
		QualifiedName string `json:"qualified_name"`
		Path          string `json:"path"`
		FilePath      string `json:"filePath"`
		Line          int    `json:"line"`
		StartLine     int    `json:"startLine"`
		Kind          string `json:"kind"`
		Text          string `json:"text"`
		Snippet       string `json:"snippet"`
		LineText      string `json:"line_text"`
		Raw           string `json:"raw"`
	}
	var d PriorDef
	if trimmed[0] == '{' && json.Unmarshal(rawDef, &obj) == nil {
		d.Name = firstNonEmptyStr(obj.Name, obj.Symbol, obj.QualifiedName)
		d.Path = firstNonEmptyStr(obj.Path, obj.FilePath)
		d.Line = obj.Line
		if d.Line == 0 {
			d.Line = obj.StartLine
		}
		return d, strings.TrimSpace(obj.Kind), firstNonEmptyStr(obj.Text, obj.Snippet, obj.LineText, obj.Raw), true
	}
	var strVal string
	if json.Unmarshal(rawDef, &strVal) != nil {
		return PriorDef{}, "", "", false
	}
	strVal = strings.TrimSpace(strVal)
	if m := priorRawLocRe.FindStringSubmatch(strVal); len(m) == 4 {
		d.Path = strings.TrimSpace(m[1])
		if ln, err := strconv.Atoi(m[2]); err == nil {
			d.Line = ln
		}
		return d, "", strings.TrimSpace(m[3]), true
	}
	return d, "", strVal, true
}

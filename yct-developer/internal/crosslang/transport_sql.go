package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"strings"
)

// 只用本次扫描已接纳的生产文件确认同级分层，避免从其他模块推断边界。
func siblingDataLayer(dir string, groups map[string]map[string]bool) string {
	switch strings.ToLower(path.Base(dir)) {
	case "httpserver", "handler", "handlers", "controller", "controllers", "routes", "transport", "http":
	default:
		return ""
	}
	for _, layer := range []string{"application", "repository", "service"} {
		sibling := path.Join(path.Dir(dir), layer)
		if groups[sibling] != nil {
			return sibling
		}
	}
	return ""
}

func transportSQLDecl(relPath, layer string, fset *token.FileSet, decl ast.Decl, out *[]HighLevelSignal) {
	symbol := ""
	fn, inFunc := decl.(*ast.FuncDecl)
	if inFunc {
		symbol = goFuncQualifiedName(fn)
	}
	ast.Inspect(decl, func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); !inFunc && ok && len(spec.Names) > 0 {
			symbol = spec.Names[0].Name
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		verb := queryVerb(architectureLiteralValue(lit))
		if verb == "" {
			return true
		}
		start, end := fset.Position(lit.Pos()).Line, fset.Position(lit.End()).Line
		*out = append(*out, HighLevelSignal{
			SignalID: SigArchTransportSQL, Domain: DomainArchitecture, AdapterKind: "go", File: relPath,
			SectionOrSymbol: symbol, LineStart: start, LineEnd: end, Severity: "audit_required", Confidence: "high",
			Detail:          fmt.Sprintf("%s embeds %s SQL in the transport layer alongside %s", symbol, verb, layer),
			SuggestedAction: "Move query ownership behind the application or repository boundary and keep request translation in the handler.",
		})
		return true
	})
}

func transportSQL(relPath, layer string, fset *token.FileSet, f *ast.File) []HighLevelSignal {
	var out []HighLevelSignal
	for _, decl := range f.Decls {
		transportSQLDecl(relPath, layer, fset, decl, &out)
	}
	return out
}

func isWithQueryTokens(tokens []advancedSQLToken) bool {
	for i, t := range tokens {
		if t.text != "AS" || i < 2 || i+1 >= len(tokens) {
			continue
		}
		next := tokens[i+1].text
		if next == "(" || next == "MATERIALIZED" || next == "NOT" {
			return true
		}
	}
	return false
}

func hasQueryClauseKeyword(tokens []advancedSQLToken, keyword string) bool {
	for i, t := range tokens[2:] {
		if i+3 < len(tokens) && t.text == keyword {
			return true
		}
	}
	return false
}

func queryVerb(raw string) string {
	tokens := advancedSQLTokens(raw)
	if len(tokens) < 3 {
		return ""
	}
	switch tokens[0].text {
	case "WITH":
		if isWithQueryTokens(tokens) {
			return "WITH"
		}
	case "SELECT":
		if hasQueryClauseKeyword(tokens, "FROM") {
			return "SELECT"
		}
	case "UPDATE":
		if hasQueryClauseKeyword(tokens, "SET") {
			return "UPDATE"
		}
	case "INSERT":
		if tokens[1].text == "INTO" {
			return "INSERT"
		}
	}
	return ""
}

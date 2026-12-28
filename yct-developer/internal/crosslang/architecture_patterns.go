package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

func archFuncForNode(file *ast.File, node ast.Node) string {
	if node == nil {
		return "file"
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Body != nil && fn.Pos() <= node.Pos() && node.Pos() <= fn.End() {
			if fn.Name != nil {
				return fn.Name.Name
			}
			return "file"
		}
	}
	return "file"
}

func isArchStateExpr(expr ast.Expr) bool {
	switch normalizeArchitectureIdent(expr) {
	case "state", "status", "phase", "stage", "lifecycle", "requeststate", "processingstate":
		return true
	default:
		return false
	}
}

func rawStateSwitchLiteral(n *ast.SwitchStmt, constValues map[string]bool) *ast.BasicLit {
	if n.Tag == nil || !isArchStateExpr(n.Tag) {
		return nil
	}
	for _, stmt := range n.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, expr := range cc.List {
			lit, ok := ast.Unparen(expr).(*ast.BasicLit)
			if ok && isStateLiteral(lit) && !constValues[architectureLiteralValue(lit)] {
				return lit
			}
		}
	}
	return nil
}

func rawStateCompareLiteral(n *ast.BinaryExpr, constValues map[string]bool) *ast.BasicLit {
	if (n.Op != token.EQL && n.Op != token.NEQ) || (!isArchStateExpr(n.X) && !isArchStateExpr(n.Y)) {
		return nil
	}
	var lit *ast.BasicLit
	if candidate, ok := ast.Unparen(n.X).(*ast.BasicLit); ok {
		lit = candidate
	}
	if candidate, ok := ast.Unparen(n.Y).(*ast.BasicLit); ok {
		lit = candidate
	}
	if lit == nil || !isStateLiteral(lit) || constValues[architectureLiteralValue(lit)] {
		return nil
	}
	return lit
}

func scanAdapterMagicStates(file *ast.File, fset *token.FileSet, constValues map[string]bool, add architectureFinding) []HighLevelSignal {
	seenStateSites := make(map[string]bool)
	var out []HighLevelSignal
	record := func(key string, node ast.Node, raw *ast.BasicLit, msg string) {
		if seenStateSites[key] {
			return
		}
		seenStateSites[key] = true
		line := fset.Position(raw.Pos()).Line
		out = append(out, add(
			SigArchStateMagicInAdapter, archFuncForNode(file, node), line, line,
			fmt.Sprintf(msg, architectureLiteralValue(raw)),
			"Replace adapter state literals with named constants shared by all legal transitions.",
		))
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.SwitchStmt:
			if raw := rawStateSwitchLiteral(n, constValues); raw != nil {
				key := fmt.Sprintf("switch:%d", fset.Position(n.Switch).Line)
				record(key, node, raw, "adapter state dispatch uses raw literal %q instead of a named state constant")
			}
		case *ast.BinaryExpr:
			if raw := rawStateCompareLiteral(n, constValues); raw != nil {
				key := fmt.Sprintf("comparison:%d", fset.Position(n.Pos()).Line)
				record(key, node, raw, "adapter state comparison uses raw literal %q instead of a named state constant")
			}
		}
		return true
	})
	return out
}

// analyzeGoArchitecturePatterns emits syntax-local, non-canonical architecture diagnostics.
// It intentionally does not read the filesystem or invoke external tools.
func analyzeGoArchitecturePatterns(relPath string, src string, fset *token.FileSet, file *ast.File) []HighLevelSignal {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	snippetAt := func(line int) string {
		if line > 0 && line <= len(lines) {
			return strings.TrimSpace(lines[line-1])
		}
		return ""
	}
	add := func(id, symbol string, start, end int, detail, action string) HighLevelSignal {
		if end < start {
			end = start
		}
		return HighLevelSignal{
			SignalID: id, Domain: DomainArchitecture, AdapterKind: "go",
			File: relPath, SectionOrSymbol: symbol, LineStart: start, LineEnd: end,
			Severity: "audit_required", Confidence: "high", Snippet: snippetAt(start),
			Detail: detail, SuggestedAction: action,
		}
	}

	var out []HighLevelSignal
	out = append(out, repeatedRouting(file, fset, add)...)
	out = append(out, booleanRouting(file, fset, add)...)
	if isArchitectureAdapterPath(relPath) {
		constValues := collectGoArchitectureConstValues(file, fset, src)
		out = append(out, scanAdapterMagicStates(file, fset, constValues, add)...)
	}
	out = append(out, findArchitectureTransitionAsymmetry(file, fset, src, isArchStateExpr, add)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].LineStart != out[j].LineStart {
			return out[i].LineStart < out[j].LineStart
		}
		if out[i].SignalID != out[j].SignalID {
			return out[i].SignalID < out[j].SignalID
		}
		return out[i].SectionOrSymbol < out[j].SectionOrSymbol
	})
	return out
}

func collectConstSpecValues(spec ast.Spec, values map[string]bool) {
	valueSpec, ok := spec.(*ast.ValueSpec)
	if !ok {
		return
	}
	for i, name := range valueSpec.Names {
		values[name.Name] = true
		if i < len(valueSpec.Values) {
			if lit, ok := ast.Unparen(valueSpec.Values[i]).(*ast.BasicLit); ok && isStateLiteral(lit) {
				values[architectureLiteralValue(lit)] = true
			}
		}
	}
}

func collectGoArchitectureConstValues(file *ast.File, fset *token.FileSet, src string) map[string]bool {
	_ = fset
	_ = src
	values := make(map[string]bool)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			collectConstSpecValues(spec, values)
		}
	}
	return values
}

func architectureLiteralValue(lit *ast.BasicLit) string {
	if lit == nil {
		return ""
	}
	if lit.Kind == token.STRING {
		if value, err := strconv.Unquote(lit.Value); err == nil {
			return value
		}
	}
	return lit.Value
}

func isStateLiteral(lit *ast.BasicLit) bool {
	return lit != nil && (lit.Kind == token.STRING || lit.Kind == token.INT)
}

func normalizeArchitectureIdent(expr ast.Expr) string {
	switch node := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return strings.ToLower(strings.ReplaceAll(node.Name, "_", ""))
	case *ast.SelectorExpr:
		return strings.ToLower(strings.ReplaceAll(node.Sel.Name, "_", ""))
	default:
		return ""
	}
}

func sourceLineCount(text string) int {
	return strings.Count(strings.TrimSuffix(text, "\n"), "\n") + 1
}

func oversizedModuleGrade(lines, functions int) (string, bool) {
	if lines > 1200 || functions > 35 {
		return "audit_required", true
	}
	if lines > 800 || functions > 25 {
		return "advisory", true
	}
	return "", false
}

func oversizedModule(lines, functions int) bool {
	_, oversized := oversizedModuleGrade(lines, functions)
	return oversized
}

func moduleSizeDetail(lines, functions int) string {
	return fmt.Sprintf("File spans %d lines and %d top-level functions (advisory >800 lines or >25 functions; audit_required >1200 lines or >35 functions)", lines, functions)
}

type architectureFinding func(id, symbol string, start, end int, detail, action string) HighLevelSignal

func collectGoFuncVarTypes(fn *ast.FuncDecl) map[string]string {
	m := make(map[string]string)
	if fn == nil {
		return m
	}
	addFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			tn := goExprIdent(field.Type)
			if tn == "" {
				continue
			}
			for _, nm := range field.Names {
				m[nm.Name] = tn
			}
		}
	}
	addFieldList(fn.Recv)
	if fn.Type != nil {
		addFieldList(fn.Type.Params)
	}
	return m
}

func isArchitectureAdapterPath(relPath string) bool {
	norm := "/" + strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(relPath, "\\", "/"), "/"))
	base := strings.ToLower(norm[strings.LastIndex(norm, "/")+1:])
	return strings.Contains(norm, "/adapter/") || strings.Contains(norm, "/adapters/") || strings.HasPrefix(base, "adapter") || strings.HasSuffix(base, "adapter.go")
}

func extractArchNodeText(child ast.Node) string {
	switch n := child.(type) {
	case *ast.Ident:
		return n.Name
	case *ast.SelectorExpr:
		return n.Sel.Name
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			return architectureLiteralValue(n)
		}
	}
	return ""
}

func architectureNodeHasKeyword(node ast.Node, keywords ...string) bool {
	if node == nil {
		return false
	}
	normalize := func(value string) string {
		return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(value))
	}
	wanted := make([]string, 0, len(keywords))
	for _, keyword := range keywords {
		wanted = append(wanted, normalize(keyword))
	}
	found := false
	ast.Inspect(node, func(child ast.Node) bool {
		if found || child == nil {
			return !found
		}
		normalized := normalize(extractArchNodeText(child))
		if normalized != "" {
			for _, keyword := range wanted {
				if strings.Contains(normalized, keyword) {
					found = true
					break
				}
			}
		}
		return !found
	})
	return found
}

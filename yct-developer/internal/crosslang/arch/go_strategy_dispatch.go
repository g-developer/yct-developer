package arch

import (
	"context"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

type switchStrategySite struct {
	file, sym, key string
	line, endLine  int
}

func switchHasBehaviorCalls(sw *ast.SwitchStmt) bool {
	if sw == nil || sw.Tag == nil || sw.Body == nil || len(sw.Body.List) < 3 {
		return false
	}
	callCases := 0
	for _, item := range sw.Body.List {
		cc, ok := item.(*ast.CaseClause)
		if ok && len(cc.List) > 0 && clauseHasCall(cc.Body) {
			callCases++
		}
	}
	return callCases >= 3
}

func clauseHasCall(stmts []ast.Stmt) bool {
	found := false
	ast.Inspect(&ast.BlockStmt{List: stmts}, func(n ast.Node) bool {
		if _, ok := n.(*ast.CallExpr); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

func canonicalSwitchDiscriminant(expr ast.Expr) string {
	switch x := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return ""
}

func isTrivialSwitchTagName(name string) bool {
	low := strings.ToLower(name)
	switch low {
	case "", "tok", "token", "op", "kind", "err", "code", "status", "len", "n", "i":
		return true
	}
	return len(low) <= 2
}

func collectSwitchSitesInFile(file protocol.WorkspaceSourceFile, byTag map[string][]switchStrategySite) {
	if file.LangKind != "go" || strings.HasSuffix(file.RelPath, "_test.go") {
		return
	}
	fs := token.NewFileSet()
	pf, err := parser.ParseFile(fs, file.RelPath, file.Content, 0)
	if err != nil || ast.IsGenerated(pf) {
		return
	}
	for _, decl := range pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		collectSwitchSitesInFunc(fs, pf.Name.Name, file.RelPath, fn, byTag)
	}
}

func collectSwitchSitesInFunc(fs *token.FileSet, pkgName, relPath string, fn *ast.FuncDecl, byTag map[string][]switchStrategySite) {
	sym := protocol.GoFuncQualifiedName(fn)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || !switchHasBehaviorCalls(sw) {
			return true
		}
		tag := canonicalSwitchDiscriminant(sw.Tag)
		if isTrivialSwitchTagName(tag) {
			return true
		}
		byTag[pkgName+"|"+tag] = append(byTag[pkgName+"|"+tag], switchStrategySite{
			file: relPath, sym: sym, key: tag,
			line: fs.Position(sw.Pos()).Line, endLine: fs.Position(sw.End()).Line,
		})
		return true
	})
}

func appendStrategySignalsForKey(sites []switchStrategySite, out *[]protocol.HighLevelSignal) {
	if len(sites) < 2 {
		return
	}
	distinctFiles := map[string]bool{}
	distinctSyms := map[string]bool{}
	for _, s := range sites {
		distinctFiles[s.file] = true
		distinctSyms[s.file+":"+s.sym] = true
	}
	if len(distinctSyms) < 2 || (len(distinctFiles) < 2 && len(sites) < 3) {
		return
	}
	peer := sites[0]
	for _, s := range sites {
		other := peer
		if s.file == peer.file && s.line == peer.line {
			other = sites[1]
		}
		*out = append(*out, protocol.HighLevelSignal{
			SignalID: protocol.SigArchBooleanOptions, Domain: protocol.DomainArchitecture, AdapterKind: "go",
			File: s.file, SectionOrSymbol: s.sym, LineStart: s.line, LineEnd: s.endLine,
			Severity: "advisory", Confidence: "medium",
			Detail: fmt.Sprintf("repeated behavioral switch on discriminant %q (also dispatched at %s:%d in %s); candidate for Strategy interface or dispatch table",
				s.key, other.file, other.line, other.sym),
			SuggestedAction: "Consider replacing repeated switch-based behavior dispatch on the same variant with a typed Strategy interface or handler registry.",
		})
	}
}

// AnalyzeGoRepeatedSwitchDispatch detects repeated behavioral switch chains on the same
// non-trivial discriminant across >=2 distinct functions/files without needing a Pre-Flight plan.
func AnalyzeGoRepeatedSwitchDispatch(ctx context.Context, files []protocol.WorkspaceSourceFile) ([]protocol.HighLevelSignal, error) {
	ordered := append([]protocol.WorkspaceSourceFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].RelPath < ordered[j].RelPath })
	byTag := map[string][]switchStrategySite{}
	for _, file := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		collectSwitchSitesInFile(file, byTag)
	}
	keys := make([]string, 0, len(byTag))
	for k := range byTag {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []protocol.HighLevelSignal
	for _, k := range keys {
		appendStrategySignalsForKey(byTag[k], &out)
	}
	return out, nil
}

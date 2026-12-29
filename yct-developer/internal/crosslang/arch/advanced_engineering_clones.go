package arch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"
)

// AnalyzeGoLogicClones consumes only the caller's admitted files; it never walks the filesystem.
// Fingerprint buckets compare normalized syntax, not semantic equivalence.
func AnalyzeGoLogicClones(ctx context.Context, files []protocol.WorkspaceSourceFile) ([]protocol.HighLevelSignal, error) {
	exactBuckets := map[[32]byte]protocol.CloneCandidate{}
	paramBuckets := map[[32]byte]protocol.CloneCandidate{}
	ordered := append([]protocol.WorkspaceSourceFile(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].RelPath < ordered[j].RelPath })
	var out []protocol.HighLevelSignal
	for _, input := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if input.LangKind != "go" || strings.HasSuffix(input.RelPath, "_test.go") {
			continue
		}
		signals, err := analyzeGoLogicClonesInFile(ctx, input, exactBuckets, paramBuckets)
		if err != nil {
			return nil, err
		}
		out = append(out, signals...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func analyzeGoLogicClonesInFile(
	ctx context.Context,
	input protocol.WorkspaceSourceFile,
	exactBuckets, paramBuckets map[[32]byte]protocol.CloneCandidate,
) ([]protocol.HighLevelSignal, error) {
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, input.RelPath, input.Content, parser.ParseComments)
	if err != nil || ast.IsGenerated(file) {
		return nil, nil
	}
	imports := map[string]string{}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		imports[name] = p
	}
	var out []protocol.HighLevelSignal
	for _, decl := range file.Decls {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		signals, err := analyzeGoCloneFunc(ctx, fs, input.RelPath, fn, imports, exactBuckets, paramBuckets)
		if err != nil {
			return nil, err
		}
		out = append(out, signals...)
	}
	return out, nil
}

func formatGoCloneDetail(prior, current protocol.CloneCandidate) string {
	return "Large normalized Go logic fragments match at " + prior.File + ":" + strconv.Itoa(prior.Line) +
		" (" + prior.Symbol + ") and " + current.File + ":" + strconv.Itoa(current.Line) +
		" (" + current.Symbol + "); this is a syntactic clone candidate, not proof of semantic equivalence."
}

func buildCloneFragments(stmts []ast.Stmt) [][]ast.Stmt {
	fragments := [][]ast.Stmt{stmts}
	if len(stmts) > 6 {
		for i := 0; i+6 <= len(stmts) && len(fragments) < 17; i += 6 {
			fragments = append(fragments, stmts[i:i+6])
		}
	}
	return fragments
}

func emitMatchedGoClone(
	prior, current protocol.CloneCandidate,
	reportedPeers map[string]bool,
) []protocol.HighLevelSignal {
	if prior.File == current.File && prior.Symbol == current.Symbol {
		return nil
	}
	peerKey := prior.File + "\x00" + prior.Symbol
	if reportedPeers[peerKey] {
		return nil
	}
	reportedPeers[peerKey] = true
	detail := formatGoCloneDetail(prior, current)
	out := make([]protocol.HighLevelSignal, 0, 2)
	for _, anchor := range []protocol.CloneCandidate{prior, current} {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigGoLogicClone, Domain: protocol.DomainArchitecture, AdapterKind: "go",
			File: anchor.File, SectionOrSymbol: anchor.Symbol, LineStart: anchor.Line, LineEnd: anchor.End,
			Severity: "advisory", Confidence: "medium", Detail: detail,
			SuggestedAction: "Compare ownership and variation; extract a shared parameterized helper only when their contracts align.",
		})
	}
	return out
}

func analyzeGoCloneFunc(
	ctx context.Context,
	fs *token.FileSet,
	relPath string,
	fn *ast.FuncDecl,
	imports map[string]string,
	exactBuckets, paramBuckets map[[32]byte]protocol.CloneCandidate,
) ([]protocol.HighLevelSignal, error) {
	seen := map[[32]byte]bool{}
	reportedPeers := map[string]bool{}
	var out []protocol.HighLevelSignal
	for idx, fragment := range buildCloneFragments(fn.Body.List) {
		fingerprint, ok, err := goCloneFragmentFingerprint(ctx, fs, fn, fragment, idx == 0, false, imports)
		if err != nil {
			return nil, err
		}
		if !ok || seen[fingerprint] {
			continue
		}
		seen[fingerprint] = true
		current := protocol.CloneCandidate{File: relPath, Symbol: protocol.GoFuncQualifiedName(fn), Line: fs.Position(fragment[0].Pos()).Line, End: fs.Position(fragment[len(fragment)-1].End()).Line}
		if prior, exists := exactBuckets[fingerprint]; !exists {
			exactBuckets[fingerprint] = current
		} else {
			out = append(out, emitMatchedGoClone(prior, current, reportedPeers)...)
		}
	}
	if len(out) == 0 && len(fn.Body.List) > 0 {
		pfp, ok, err := goCloneFragmentFingerprint(ctx, fs, fn, fn.Body.List, true, true, imports)
		if err != nil {
			return nil, err
		}
		if ok {
			current := protocol.CloneCandidate{File: relPath, Symbol: protocol.GoFuncQualifiedName(fn), Line: fs.Position(fn.Body.List[0].Pos()).Line, End: fs.Position(fn.Body.List[len(fn.Body.List)-1].End()).Line}
			if prior, exists := paramBuckets[pfp]; !exists {
				paramBuckets[pfp] = current
			} else {
				out = append(out, emitMatchedGoClone(prior, current, reportedPeers)...)
			}
		}
	}
	return out, nil
}

func collectCloneFragmentRefs(body *ast.BlockStmt, imports map[string]string) (map[*ast.Ident]string, map[*ast.Object]bool) {
	packageRefs := map[*ast.Ident]string{}
	callees := map[*ast.Object]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Obj == nil && imports[id.Name] != "" {
				packageRefs[id] = imports[id.Name]
			}
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Obj != nil {
				callees[id.Obj] = true
			}
		}
		return true
	})
	return packageRefs, callees
}

func normalizeCloneFragmentIdents(fn *ast.FuncDecl, body *ast.BlockStmt, packageRefs map[*ast.Ident]string, callees map[*ast.Object]bool) (map[*ast.Object]string, map[*ast.Ident]string) {
	bindings := map[*ast.Object]string{}
	planned := map[*ast.Ident]string{}
	ast.Inspect(body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		// Resolve id.Obj.Pos() before renaming any ident; mutating LHS id.Name alters obj.Pos() lookups.
		if id.Obj != nil && id.Obj.Kind == ast.Var && id.Obj.Pos() >= fn.Pos() && !callees[id.Obj] {
			name := bindings[id.Obj]
			if name == "" {
				name = "local" + strconv.Itoa(len(bindings))
				bindings[id.Obj] = name
			}
			planned[id] = name
		} else if p := packageRefs[id]; p != "" {
			planned[id] = fmt.Sprintf("import_%x", p)
		}
		return true
	})
	original := make(map[*ast.Ident]string, len(planned))
	for id, name := range planned {
		original[id] = id.Name
		id.Name = name
	}
	return bindings, original
}

func cloneFragmentTypeHeaders(ctx context.Context, fs *token.FileSet, bindings map[*ast.Object]string, callees map[*ast.Object]bool, imports map[string]string) string {
	var types []string
	for obj, name := range bindings {
		if field, ok := obj.Decl.(*ast.Field); ok {
			types = append(types, name+":"+advancedGoTypeKey(ctx, fs, field.Type, imports))
		}
	}
	for obj := range callees {
		if field, ok := obj.Decl.(*ast.Field); ok {
			types = append(types, "callee:"+obj.Name+":"+advancedGoTypeKey(ctx, fs, field.Type, imports))
		}
	}
	sort.Strings(types)
	return strings.Join(types, "\n")
}

func cloneFragmentSizeOK(ctx context.Context, body *ast.BlockStmt, fragment []ast.Stmt, wholeFunc, foldStrings bool) (bool, error) {
	nodes, stmts := 0, 0
	ast.Inspect(body, func(n ast.Node) bool {
		if n != nil {
			nodes++
			if _, isStmt := n.(ast.Stmt); isStmt {
				stmts++
			}
		}
		return ctx.Err() == nil
	})
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if foldStrings {
		return stmts-1 >= 8 && nodes >= 75, nil
	}
	if wholeFunc {
		// Exclude block node itself (+1) so a 6+ statement body inside nested if/for qualifies.
		return stmts-1 >= 6 && nodes >= 52, nil
	}
	return len(fragment) >= 6 && nodes >= 52, nil
}

func appendNormalizedGoTokens(ctx context.Context, src []byte, header string, foldStrings bool) ([]byte, error) {
	var lex scanner.Scanner
	lex.Init(token.NewFileSet().AddFile("", -1, len(src)), src, nil, 0)
	var normalized bytes.Buffer
	if header != "" {
		fmt.Fprintln(&normalized, header)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, tok, literal := lex.Scan()
		if tok == token.EOF {
			return normalized.Bytes(), nil
		}
		if tok == token.SEMICOLON {
			literal = ";"
		} else if foldStrings && tok == token.STRING {
			literal = "$STR"
		}
		normalized.WriteString(strconv.Itoa(int(tok)))
		normalized.WriteByte(':')
		normalized.WriteString(literal)
		normalized.WriteByte(0)
	}
}

func goCloneFragmentFingerprint(
	ctx context.Context,
	fs *token.FileSet,
	fn *ast.FuncDecl,
	fragment []ast.Stmt,
	wholeFunc, foldStrings bool,
	imports map[string]string,
) ([32]byte, bool, error) {
	if len(fragment) == 0 || (!wholeFunc && len(fragment) < 6) {
		return [32]byte{}, false, ctx.Err()
	}
	body := &ast.BlockStmt{List: fragment}
	okSize, err := cloneFragmentSizeOK(ctx, body, fragment, wholeFunc, foldStrings)
	if err != nil || !okSize {
		return [32]byte{}, false, err
	}
	packageRefs, callees := collectCloneFragmentRefs(body, imports)
	bindings, original := normalizeCloneFragmentIdents(fn, body, packageRefs, callees)
	var buf bytes.Buffer
	err = format.Node(&buf, fs, body)
	for id, name := range original {
		id.Name = name
	}
	if err != nil {
		return [32]byte{}, false, nil
	}
	normBytes, err := appendNormalizedGoTokens(ctx, buf.Bytes(), cloneFragmentTypeHeaders(ctx, fs, bindings, callees, imports), foldStrings)
	if err != nil {
		return [32]byte{}, false, err
	}
	return sha256.Sum256(normBytes), true, nil
}

func advancedGoTypeKey(ctx context.Context, fs *token.FileSet, typ ast.Expr, imports map[string]string) string {
	original := map[*ast.Ident]string{}
	ast.Inspect(typ, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Obj == nil && imports[id.Name] != "" {
				original[id] = id.Name
				id.Name = fmt.Sprintf("import_%x", imports[id.Name])
			}
		}
		return true
	})
	var out bytes.Buffer
	err := format.Node(&out, fs, typ)
	for id, name := range original {
		id.Name = name
	}
	if err != nil {
		return "unknown"
	}
	normBytes, err := appendNormalizedGoTokens(ctx, out.Bytes(), "", false)
	if err != nil {
		return "unknown"
	}
	return string(normBytes)
}

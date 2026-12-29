package analyzer

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func blockEndsWithReturn(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}

func checkGuardedEnumExpr(cur ast.Expr, target *string) bool {
	cur = astcore.UnwrapParens(cur)
	bin, ok := cur.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if bin.Op == token.LAND {
		return checkGuardedEnumExpr(bin.X, target) && checkGuardedEnumExpr(bin.Y, target)
	}
	if bin.Op != token.NEQ {
		return false
	}
	if _, ok := bin.Y.(*ast.BasicLit); !ok {
		return false
	}
	lhs := astcore.ExprTextApprox(bin.X)
	if lhs == "" || (*target != "" && *target != lhs) {
		return false
	}
	*target = lhs
	return true
}

func guardedEnumTarget(e ast.Expr) (string, bool) {
	var target string
	ok := checkGuardedEnumExpr(e, &target)
	return target, ok && target != ""
}

func extractEqualityCondLHS(e ast.Expr) string {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return ""
	}
	if _, isLit := bin.Y.(*ast.BasicLit); !isLit {
		return ""
	}
	return astcore.ExprTextApprox(bin.X)
}

func countElseIfEqualityChain(head *ast.IfStmt, seen map[*ast.IfStmt]bool) (int, string) {
	target := extractEqualityCondLHS(head.Cond)
	if target == "" {
		return 0, ""
	}
	count := 1
	cur := head
	for {
		next, ok := cur.Else.(*ast.IfStmt)
		if !ok {
			break
		}
		if seen != nil {
			seen[next] = true
		}
		if extractEqualityCondLHS(next.Cond) == target {
			count++
		}
		cur = next
	}
	return count, target
}

func hasDynamicStringConcatOrSprintf(e ast.Expr, constVars, staticMaps map[string]bool) bool {
	switch x := e.(type) {
	case *ast.BinaryExpr:
		return x.Op == token.ADD && !astcore.IsStaticStringExpr(x, constVars, staticMaps)
	case *ast.CallExpr:
		return astcore.ExprName(x.Fun) == "fmt.Sprintf" && !astcore.IsStaticStringExpr(x, constVars, staticMaps)
	default:
		return false
	}
}

func rootSelectorIdentName(e ast.Expr) string {
	for e != nil {
		if id, ok := e.(*ast.Ident); ok {
			return id.Name
		}
		e = stepRootSelectorExpr(e)
	}
	return ""
}

func stepRootSelectorExpr(e ast.Expr) ast.Expr {
	if idx, ok := e.(*ast.IndexExpr); ok {
		return idx.X
	}
	switch x := e.(type) {
	case *ast.SelectorExpr:
		return x.X
	case *ast.StarExpr:
		return x.X
	case *ast.ParenExpr:
		return x.X
	default:
		return nil
	}
}

func baseArrayIdentName(e ast.Expr) string {
	for e != nil {
		switch x := e.(type) {
		case *ast.IndexExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
	return ""
}

func hasGoEmbedComment(cg *ast.CommentGroup) bool {
	if cg == nil {
		return false
	}
	for _, c := range cg.List {
		if strings.HasPrefix(strings.TrimSpace(c.Text), "//go:embed") {
			return true
		}
	}
	return false
}

func collectPackageSymbols(filePath string, current *ast.File) (map[string]bool, map[string]bool, map[string]bool, map[string]bool) {
	return collectPackageSymbolsFromFiles(filePath, current, astcore.CollectPackageNonTestFiles(filePath, current))
}

func collectPackageSymbolsFromFiles(filePath string, current *ast.File, files []*ast.File) (map[string]bool, map[string]bool, map[string]bool, map[string]bool) {
	syms := astcore.PkgSymbolSets{
		ConstStrs:  make(map[string]bool),
		StaticMaps: make(map[string]bool),
		Ifaces:     make(map[string]bool),
		PkgVars:    make(map[string]bool),
	}
	for pass := 0; pass < 2; pass++ {
		collectPackageFilesPass(files, &syms)
	}
	if current != nil && len(current.Imports) > 0 {
		astcore.CollectImportedModuleSymbols(current, filepathDirFallback(filePath), &syms)
	}
	return syms.ConstStrs, syms.StaticMaps, syms.Ifaces, syms.PkgVars
}

func filepathDirFallback(filePath string) string {
	if filePath == "" {
		return "."
	}
	idx := strings.LastIndexAny(filePath, `/\`)
	if idx < 0 {
		return "."
	}
	if idx == 0 {
		return filePath[:1]
	}
	return filePath[:idx]
}

func collectPackageFilesPass(files []*ast.File, syms *astcore.PkgSymbolSets) {
	for _, f := range files {
		collectPackageFileSymbols(f, syms)
	}
}

func collectPackageFileSymbols(f *ast.File, syms *astcore.PkgSymbolSets) {
	for _, decl := range f.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			collectGenDeclSymbols(gd, syms)
		}
	}
}

func collectGenDeclSymbols(gd *ast.GenDecl, syms *astcore.PkgSymbolSets) {
	for _, spec := range gd.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if iface, ok := s.Type.(*ast.InterfaceType); ok && iface.Methods != nil && len(iface.Methods.List) > 1 {
				syms.Ifaces[s.Name.Name] = true
			}
		case *ast.ValueSpec:
			collectValueSpecSymbols(gd.Tok, s, syms)
		}
	}
}

func collectValueSpecSymbols(tok token.Token, s *ast.ValueSpec, syms *astcore.PkgSymbolSets) {
	if tok == token.VAR {
		for _, n := range s.Names {
			if n.Name != "_" {
				syms.PkgVars[n.Name] = true
			}
		}
	}
	for i, val := range s.Values {
		if i >= len(s.Names) {
			continue
		}
		if tok == token.CONST && astcore.IsStaticStringExpr(val, syms.ConstStrs, syms.StaticMaps) {
			syms.ConstStrs[s.Names[i].Name] = true
		}
		if astcore.IsStaticStringMapExprWithConsts(val, syms.ConstStrs) {
			syms.StaticMaps[s.Names[i].Name] = true
		}
	}
}

func isFixedLengthArrayType(typ, rhs ast.Expr) bool {
	if at, ok := typ.(*ast.ArrayType); ok && at.Len != nil {
		return true
	}
	if cl, ok := rhs.(*ast.CompositeLit); ok {
		if at, ok := cl.Type.(*ast.ArrayType); ok && at.Len != nil {
			return true
		}
	}
	return false
}

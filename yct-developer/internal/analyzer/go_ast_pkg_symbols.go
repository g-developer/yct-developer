package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

func blockEndsWithReturn(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}

func checkGuardedEnumExpr(cur ast.Expr, target *string) bool {
	cur = unwrapParens(cur)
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
	lhs := exprTextApprox(bin.X)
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

func constStrVarsNilSafe(m map[string]bool) map[string]bool {
	if m == nil {
		return map[string]bool{}
	}
	return m
}

func extractEqualityCondLHS(e ast.Expr) string {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return ""
	}
	if _, isLit := bin.Y.(*ast.BasicLit); !isLit {
		return ""
	}
	return exprTextApprox(bin.X)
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
		return x.Op == token.ADD && !isStaticStringExpr(x, constVars, staticMaps)
	case *ast.CallExpr:
		return exprName(x.Fun) == "fmt.Sprintf" && !isStaticStringExpr(x, constVars, staticMaps)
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
	return collectPackageSymbolsFromFiles(filePath, current, collectPackageNonTestFiles(filePath, current))
}

type pkgSymbolSets struct {
	constStrs  map[string]bool
	staticMaps map[string]bool
	ifaces     map[string]bool
	pkgVars    map[string]bool
}

func collectPackageSymbolsFromFiles(filePath string, current *ast.File, files []*ast.File) (map[string]bool, map[string]bool, map[string]bool, map[string]bool) {
	syms := pkgSymbolSets{
		constStrs:  make(map[string]bool),
		staticMaps: make(map[string]bool),
		ifaces:     make(map[string]bool),
		pkgVars:    make(map[string]bool),
	}
	for pass := 0; pass < 2; pass++ {
		collectPackageFilesPass(files, &syms)
	}
	if current != nil && len(current.Imports) > 0 {
		collectImportedModuleSymbols(current, filepathDirFallback(filePath), &syms)
	}
	return syms.constStrs, syms.staticMaps, syms.ifaces, syms.pkgVars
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

func collectPackageFilesPass(files []*ast.File, syms *pkgSymbolSets) {
	for _, f := range files {
		collectPackageFileSymbols(f, syms)
	}
}

func collectPackageFileSymbols(f *ast.File, syms *pkgSymbolSets) {
	for _, decl := range f.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			collectGenDeclSymbols(gd, syms)
		}
	}
}

func collectGenDeclSymbols(gd *ast.GenDecl, syms *pkgSymbolSets) {
	for _, spec := range gd.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if iface, ok := s.Type.(*ast.InterfaceType); ok && iface.Methods != nil && len(iface.Methods.List) > 1 {
				syms.ifaces[s.Name.Name] = true
			}
		case *ast.ValueSpec:
			collectValueSpecSymbols(gd.Tok, s, syms)
		}
	}
}

func collectValueSpecSymbols(tok token.Token, s *ast.ValueSpec, syms *pkgSymbolSets) {
	if tok == token.VAR {
		for _, n := range s.Names {
			if n.Name != "_" {
				syms.pkgVars[n.Name] = true
			}
		}
	}
	for i, val := range s.Values {
		if i >= len(s.Names) {
			continue
		}
		if tok == token.CONST && isStaticStringExpr(val, syms.constStrs, syms.staticMaps) {
			syms.constStrs[s.Names[i].Name] = true
		}
		if isStaticStringMapExprWithConsts(val, syms.constStrs) {
			syms.staticMaps[s.Names[i].Name] = true
		}
	}
}

func isStaticStringMapValueExpr(e ast.Expr, consts map[string]bool) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind == token.STRING
	case *ast.Ident:
		if consts != nil && consts[v.Name] {
			return true
		}
		return token.IsExported(v.Name)
	case *ast.SelectorExpr:
		return token.IsExported(v.Sel.Name)
	default:
		return false
	}
}

func isStaticStringMapExpr(e ast.Expr) bool {
	return isStaticStringMapExprWithConsts(e, nil)
}

func isStaticStringMapExprWithConsts(e ast.Expr, consts map[string]bool) bool {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	if mt, ok := cl.Type.(*ast.MapType); ok {
		return isStaticStringMapLit(mt, cl.Elts, consts)
	}
	if at, ok := cl.Type.(*ast.ArrayType); ok {
		return isStaticStringSliceLit(at, cl.Elts, consts)
	}
	return false
}

func isStaticStringMapLit(mt *ast.MapType, elts []ast.Expr, consts map[string]bool) bool {
	valIdent, ok := mt.Value.(*ast.Ident)
	if !ok || valIdent.Name != "string" || len(elts) == 0 {
		return false
	}
	for _, elt := range elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok || !isStaticStringMapValueExpr(kv.Value, consts) {
			return false
		}
	}
	return true
}

func isStaticStringSliceLit(at *ast.ArrayType, elts []ast.Expr, consts map[string]bool) bool {
	elemIdent, ok := at.Elt.(*ast.Ident)
	if !ok || elemIdent.Name != "string" || len(elts) == 0 {
		return false
	}
	for _, elt := range elts {
		if !isStaticStringMapValueExpr(elt, consts) {
			return false
		}
	}
	return true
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

func copyBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

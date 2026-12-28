package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

func readModuleNameFromGoMod(modRoot string) string {
	if !hasGoModFile(modRoot) {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(trim, "module "))
		}
	}
	return ""
}

func collectPackageNonTestFilesWithPos(filePath string, currentFset *token.FileSet, current *ast.File) []pkgASTFile {
	out := []pkgASTFile{{path: filepath.ToSlash(filePath), fset: currentFset, file: current}}
	dir, base := filepath.Dir(filePath), filepath.Base(filePath)
	if (dir == "" || dir == ".") && filePath != base {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if pf, ok := parseSiblingPkgFile(dir, base, ent, currentFset, current); ok {
			out = append(out, pf)
		}
	}
	return out
}

func parseSiblingPkgFile(dir, base string, ent os.DirEntry, fset *token.FileSet, current *ast.File) (pkgASTFile, bool) {
	name := ent.Name()
	if ent.IsDir() || name == base || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
		return pkgASTFile{}, false
	}
	fullPath := filepath.Join(dir, name)
	parsed, err := parser.ParseFile(fset, fullPath, nil, parser.SkipObjectResolution)
	if err != nil || parsed.Name == nil || current == nil || current.Name == nil || parsed.Name.Name != current.Name.Name {
		return pkgASTFile{}, false
	}
	return pkgASTFile{path: filepath.ToSlash(fullPath), fset: fset, file: parsed}, true
}

func extractPackageASTFiles(pkgFiles []pkgASTFile) []*ast.File {
	out := make([]*ast.File, 0, len(pkgFiles))
	for _, pf := range pkgFiles {
		if pf.file != nil {
			out = append(out, pf.file)
		}
	}
	return out
}

func collectFileMethodStats(pf pkgASTFile, counts map[string]int, locs map[string][]RelatedLocation) {
	if pf.file == nil {
		return
	}
	for _, decl := range pf.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		recvType := receiverTypeName(fn.Recv)
		if recvType == "" {
			continue
		}
		counts[recvType]++
		if pf.fset != nil && fn.Pos().IsValid() {
			p := pf.fset.Position(fn.Pos())
			fileName := pf.path
			if fileName == "" && p.Filename != "" {
				fileName = filepath.ToSlash(p.Filename)
			}
			locs[recvType] = append(locs[recvType], RelatedLocation{File: fileName, Line: p.Line})
		}
	}
}

func collectPackageMethodStats(pkgFiles []pkgASTFile) (map[string]int, map[string][]RelatedLocation) {
	counts := make(map[string]int)
	locs := make(map[string][]RelatedLocation)
	for _, pf := range pkgFiles {
		collectFileMethodStats(pf, counts, locs)
	}
	return counts, locs
}

func collectPackageNonTestFiles(filePath string, current *ast.File) []*ast.File {
	files := []*ast.File{current}
	dir, base := filepath.Dir(filePath), filepath.Base(filePath)
	if (dir == "" || dir == ".") && filePath != base {
		return files
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		if parsed := parseNonTestSiblingFile(dir, base, ent, fset, current); parsed != nil {
			files = append(files, parsed)
		}
	}
	return files
}

func parseNonTestSiblingFile(dir, base string, ent os.DirEntry, fset *token.FileSet, current *ast.File) *ast.File {
	name := ent.Name()
	if ent.IsDir() || name == base || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
		return nil
	}
	parsed, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
	if err != nil || parsed.Name == nil || current == nil || current.Name == nil || parsed.Name.Name != current.Name.Name {
		return nil
	}
	return parsed
}

func collectImportedModuleSymbols(current *ast.File, dir string, syms *pkgSymbolSets) {
	modRoot := findGoModRoot(dir)
	modName := readModuleNameFromGoMod(modRoot)
	if modName == "" {
		return
	}
	for _, imp := range current.Imports {
		collectSingleImportSymbols(imp, modRoot, modName, syms)
	}
}

func collectSingleImportSymbols(imp *ast.ImportSpec, modRoot, modName string, syms *pkgSymbolSets) {
	impPath := strings.Trim(imp.Path.Value, `"`)
	if !strings.HasPrefix(impPath, modName+"/") {
		return
	}
	subRel := strings.TrimPrefix(impPath, modName+"/")
	impFiles := parseNonTestPackageDir(filepath.Join(modRoot, filepath.FromSlash(subRel)))
	if len(impFiles) == 0 {
		return
	}
	alias := filepath.Base(impPath)
	if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" {
		alias = imp.Name.Name
	}
	impConsts := make(map[string]bool)
	for pass := 0; pass < 2; pass++ {
		collectImportFilesPass(impFiles, alias, impConsts, syms)
	}
}

func parseNonTestPackageDir(impDir string) []*ast.File {
	entries, err := os.ReadDir(impDir)
	if err != nil {
		return nil
	}
	fset := token.NewFileSet()
	var impFiles []*ast.File
	for _, ent := range entries {
		nm := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(nm, ".go") || strings.HasSuffix(nm, "_test.go") {
			continue
		}
		if parsed, pErr := parser.ParseFile(fset, filepath.Join(impDir, nm), nil, parser.SkipObjectResolution); pErr == nil {
			impFiles = append(impFiles, parsed)
		}
	}
	return impFiles
}

func collectImportFilesPass(impFiles []*ast.File, alias string, impConsts map[string]bool, syms *pkgSymbolSets) {
	for _, pf := range impFiles {
		collectImportFileSymbols(pf, alias, impConsts, syms)
	}
}

func collectImportFileSymbols(pf *ast.File, alias string, impConsts map[string]bool, syms *pkgSymbolSets) {
	for _, decl := range pf.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			collectImportGenDeclSymbols(gd, alias, impConsts, syms)
		}
	}
}

func collectImportGenDeclSymbols(gd *ast.GenDecl, alias string, impConsts map[string]bool, syms *pkgSymbolSets) {
	for _, spec := range gd.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			collectImportValueSpecSymbols(gd.Tok, vs, alias, impConsts, syms)
		}
	}
}

func collectImportValueSpecSymbols(tok token.Token, vs *ast.ValueSpec, alias string, impConsts map[string]bool, syms *pkgSymbolSets) {
	for i, val := range vs.Values {
		if i >= len(vs.Names) || !vs.Names[i].IsExported() {
			continue
		}
		sym := vs.Names[i].Name
		qualSym := alias + "." + sym
		if alias == "." {
			qualSym = sym
		}
		if tok == token.CONST && isStaticStringExpr(val, impConsts, nil) {
			impConsts[sym] = true
			syms.constStrs[qualSym] = true
		}
		if isStaticStringMapExprWithConsts(val, impConsts) {
			syms.staticMaps[qualSym] = true
		}
	}
}

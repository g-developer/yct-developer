package astcore

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// ReadModuleNameFromGoMod reads the module path from go.mod in modRoot.
func ReadModuleNameFromGoMod(modRoot string) string {
	if !HasGoModFile(modRoot) {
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

// CollectPackageNonTestFilesWithPos parses non-test sibling Go files in the same package directory.
func CollectPackageNonTestFilesWithPos(filePath string, currentFset *token.FileSet, current *ast.File) []PkgASTFile {
	out := []PkgASTFile{{Path: filepath.ToSlash(filePath), Fset: currentFset, File: current}}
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

func parseSiblingPkgFile(dir, base string, ent os.DirEntry, fset *token.FileSet, current *ast.File) (PkgASTFile, bool) {
	name := ent.Name()
	if ent.IsDir() || name == base || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
		return PkgASTFile{}, false
	}
	fullPath := filepath.Join(dir, name)
	parsed, err := parser.ParseFile(fset, fullPath, nil, parser.SkipObjectResolution)
	if err != nil || parsed.Name == nil || current == nil || current.Name == nil || parsed.Name.Name != current.Name.Name {
		return PkgASTFile{}, false
	}
	return PkgASTFile{Path: filepath.ToSlash(fullPath), Fset: fset, File: parsed}, true
}

// ExtractPackageASTFiles returns the non-nil *ast.File slice from pkgFiles.
func ExtractPackageASTFiles(pkgFiles []PkgASTFile) []*ast.File {
	out := make([]*ast.File, 0, len(pkgFiles))
	for _, pf := range pkgFiles {
		if pf.File != nil {
			out = append(out, pf.File)
		}
	}
	return out
}

func collectFileMethodStats(pf PkgASTFile, counts map[string]int, locs map[string][]RelatedLocation) {
	if pf.File == nil {
		return
	}
	for _, decl := range pf.File.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		recvType := ReceiverTypeName(fn.Recv)
		if recvType == "" {
			continue
		}
		counts[recvType]++
		if pf.Fset != nil && fn.Pos().IsValid() {
			p := pf.Fset.Position(fn.Pos())
			fileName := pf.Path
			if fileName == "" && p.Filename != "" {
				fileName = filepath.ToSlash(p.Filename)
			}
			locs[recvType] = append(locs[recvType], RelatedLocation{File: fileName, Line: p.Line})
		}
	}
}

// CollectPackageMethodStats counts methods per receiver type and records their locations.
func CollectPackageMethodStats(pkgFiles []PkgASTFile) (map[string]int, map[string][]RelatedLocation) {
	counts := make(map[string]int)
	locs := make(map[string][]RelatedLocation)
	for _, pf := range pkgFiles {
		collectFileMethodStats(pf, counts, locs)
	}
	return counts, locs
}

// CollectPackageNonTestFiles parses non-test sibling Go files in the same package directory as filePath.
func CollectPackageNonTestFiles(filePath string, current *ast.File) []*ast.File {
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

// CollectImportedModuleSymbols collects exported string constants and static maps from local module imports.
func CollectImportedModuleSymbols(current *ast.File, dir string, syms *PkgSymbolSets) {
	modRoot := FindGoModRoot(dir)
	modName := ReadModuleNameFromGoMod(modRoot)
	if modName == "" {
		return
	}
	for _, imp := range current.Imports {
		collectSingleImportSymbols(imp, modRoot, modName, syms)
	}
}

func collectSingleImportSymbols(imp *ast.ImportSpec, modRoot, modName string, syms *PkgSymbolSets) {
	impPath := strings.Trim(imp.Path.Value, `"`)
	if !strings.HasPrefix(impPath, modName+"/") {
		return
	}
	subRel := strings.TrimPrefix(impPath, modName+"/")
	impFiles := ParseNonTestPackageDir(filepath.Join(modRoot, filepath.FromSlash(subRel)))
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

// ParseNonTestPackageDir parses all non-test Go files in impDir.
func ParseNonTestPackageDir(impDir string) []*ast.File {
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

func collectImportFilesPass(impFiles []*ast.File, alias string, impConsts map[string]bool, syms *PkgSymbolSets) {
	for _, pf := range impFiles {
		collectImportFileSymbols(pf, alias, impConsts, syms)
	}
}

func collectImportFileSymbols(pf *ast.File, alias string, impConsts map[string]bool, syms *PkgSymbolSets) {
	for _, decl := range pf.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			collectImportGenDeclSymbols(gd, alias, impConsts, syms)
		}
	}
}

func collectImportGenDeclSymbols(gd *ast.GenDecl, alias string, impConsts map[string]bool, syms *PkgSymbolSets) {
	for _, spec := range gd.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			collectImportValueSpecSymbols(gd.Tok, vs, alias, impConsts, syms)
		}
	}
}

func collectImportValueSpecSymbols(tok token.Token, vs *ast.ValueSpec, alias string, impConsts map[string]bool, syms *PkgSymbolSets) {
	for i, val := range vs.Values {
		if i >= len(vs.Names) || !vs.Names[i].IsExported() {
			continue
		}
		sym := vs.Names[i].Name
		qualSym := alias + "." + sym
		if alias == "." {
			qualSym = sym
		}
		if tok == token.CONST && IsStaticStringExpr(val, impConsts, nil) {
			impConsts[sym] = true
			syms.ConstStrs[qualSym] = true
		}
		if IsStaticStringMapExprWithConsts(val, impConsts) {
			syms.StaticMaps[qualSym] = true
		}
	}
}

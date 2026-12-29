package gotx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// GoSourceReader abstracts Go workspace file reads across disk overlays and git trees.
type GoSourceReader interface {
	ReadFile(rel string) ([]byte, error)
	ListGoFiles(dirRel string) ([]string, error)
}

type DiskGoSourceReader struct {
	root    string
	overlay map[string][]byte
	deletes map[string]bool
}

// NewDiskGoSourceReader creates a GoSourceReader backed by disk with optional in-memory file overlays.
func NewDiskGoSourceReader(root string, overlay map[string][]byte, deletes map[string]bool) *DiskGoSourceReader {
	normOverlay := make(map[string][]byte, len(overlay))
	for k, v := range overlay {
		normOverlay[filepath.ToSlash(strings.TrimPrefix(filepath.Clean(k), "./"))] = v
	}
	normDeletes := make(map[string]bool, len(deletes))
	for k, v := range deletes {
		if v {
			normDeletes[filepath.ToSlash(strings.TrimPrefix(filepath.Clean(k), "./"))] = true
		}
	}
	return &DiskGoSourceReader{root: root, overlay: normOverlay, deletes: normDeletes}
}

func (d *DiskGoSourceReader) ReadFile(rel string) ([]byte, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	if d.deletes[norm] {
		return nil, os.ErrNotExist
	}
	if raw, ok := d.overlay[norm]; ok {
		return raw, nil
	}
	return os.ReadFile(filepath.Join(d.root, filepath.FromSlash(norm)))
}

func (d *DiskGoSourceReader) ListGoFiles(dirRel string) ([]string, error) {
	normDir := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(dirRel), "./"))
	if normDir == "" {
		normDir = "."
	}
	seen := make(map[string]bool)
	var out []string
	diskDir := d.root
	if normDir != "." {
		diskDir = filepath.Join(d.root, filepath.FromSlash(normDir))
	}
	if entries, err := os.ReadDir(diskDir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() || !isProdGoFilename(ent.Name()) {
				continue
			}
			rel := joinRelDirFile(normDir, ent.Name())
			if d.deletes[rel] {
				continue
			}
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for rel := range d.overlay {
		if d.deletes[rel] || seen[rel] || !isProdGoFilename(path.Base(rel)) {
			continue
		}
		if path.Dir(rel) == normDir {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return out, nil
}

type TreeGoSourceReader struct {
	filesByDir map[string][]string
	readFn     func(string) ([]byte, error)
}

// NewTreeGoSourceReader creates a GoSourceReader backed by an immutable file list and reader (e.g. git tree).
func NewTreeGoSourceReader(files []string, readFn func(string) ([]byte, error)) *TreeGoSourceReader {
	byDir := make(map[string][]string)
	for _, f := range files {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(f), "./"))
		if !isProdGoFilename(path.Base(norm)) {
			continue
		}
		dir := path.Dir(norm)
		byDir[dir] = append(byDir[dir], norm)
	}
	for dir := range byDir {
		slices.Sort(byDir[dir])
	}
	return &TreeGoSourceReader{filesByDir: byDir, readFn: readFn}
}

func (t *TreeGoSourceReader) ReadFile(rel string) ([]byte, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	return t.readFn(norm)
}

func (t *TreeGoSourceReader) ListGoFiles(dirRel string) ([]string, error) {
	normDir := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(dirRel), "./"))
	if normDir == "" {
		normDir = "."
	}
	return t.filesByDir[normDir], nil
}

func isProdGoFilename(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") &&
		!strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_")
}

func joinRelDirFile(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}

type resolvedGoPkg struct {
	dirRel  string
	pkgName string
	fset    *token.FileSet
	files   []*ast.File
	funcs   map[string]resolvedPkgFunc
}

type resolvedPkgFunc struct {
	decl    *ast.FuncDecl
	file    *ast.File
	imports map[string]string
	fset    *token.FileSet
}

// ResolvedTxTarget identifies a resolved same-package or cross-package function declaration.
type ResolvedTxTarget struct {
	Key     string
	PkgDir  string
	Decl    *ast.FuncDecl
	File    *ast.File
	Imports map[string]string
	Fset    *token.FileSet
}

// TxPackageResolver resolves same-package and cross-package same-repo Go functions for tx rollback analysis.
type TxPackageResolver struct {
	reader     GoSourceReader
	modRootRel string
	moduleName string
	pkgs       map[string]*resolvedGoPkg
	summaries  map[string]TxWrapperSummary
	visiting   map[string]bool
}

// NewTxPackageResolver initializes a cross-package Go helper resolver anchored at the enclosing go.mod.
func NewTxPackageResolver(reader GoSourceReader, hintRelPath string) *TxPackageResolver {
	r := &TxPackageResolver{
		reader:    reader,
		pkgs:      make(map[string]*resolvedGoPkg),
		summaries: make(map[string]TxWrapperSummary),
		visiting:  make(map[string]bool),
	}
	if reader != nil {
		r.modRootRel, r.moduleName = findGoModInReader(reader, hintRelPath)
	}
	return r
}

func findGoModInReader(reader GoSourceReader, hintRelPath string) (string, string) {
	dir := path.Dir(filepath.ToSlash(strings.TrimPrefix(filepath.Clean(hintRelPath), "./")))
	if dir == "" {
		dir = "."
	}
	for i := 0; i < 8; i++ {
		goModRel := joinRelDirFile(dir, "go.mod")
		if raw, err := reader.ReadFile(goModRel); err == nil {
			if mod := parseGoModModuleName(raw); mod != "" {
				return dir, mod
			}
		}
		if dir == "." {
			break
		}
		parent := path.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if raw, err := reader.ReadFile("go.mod"); err == nil {
		return ".", parseGoModModuleName(raw)
	}
	return "", ""
}

func parseGoModModuleName(raw []byte) string {
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "module ") {
			return strings.TrimSpace(strings.Trim(strings.TrimPrefix(trim, "module "), `"`))
		}
	}
	return ""
}

// SeedFile registers an already-parsed Go file into the resolver cache.
func (r *TxPackageResolver) SeedFile(relPath string, fset *token.FileSet, pf *ast.File) {
	if r == nil || pf == nil || pf.Name == nil {
		return
	}
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	r.ensureModInfo(norm)
	dirRel := path.Dir(norm)
	if dirRel == "" {
		dirRel = "."
	}
	pkg := r.loadPkg(dirRel)
	if pkg == nil {
		pkg = &resolvedGoPkg{
			dirRel:  dirRel,
			pkgName: pf.Name.Name,
			fset:    fset,
			funcs:   make(map[string]resolvedPkgFunc),
		}
		r.pkgs[dirRel] = pkg
	}
	registerASTFileInPkg(pkg, fset, pf)
}

func (r *TxPackageResolver) ensureModInfo(hintRel string) {
	if r == nil || r.reader == nil || r.moduleName != "" || hintRel == "" {
		return
	}
	r.modRootRel, r.moduleName = findGoModInReader(r.reader, hintRel)
}

func (r *TxPackageResolver) loadPkg(dirRel string) *resolvedGoPkg {
	if r == nil {
		return nil
	}
	normDir := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(dirRel), "./"))
	if normDir == "" {
		normDir = "."
	}
	if pkg, ok := r.pkgs[normDir]; ok {
		return pkg
	}
	if r.reader == nil {
		return nil
	}
	files, err := r.reader.ListGoFiles(normDir)
	if err != nil || len(files) == 0 {
		r.pkgs[normDir] = nil
		return nil
	}
	pkg := &resolvedGoPkg{
		dirRel: normDir,
		fset:   token.NewFileSet(),
		funcs:  make(map[string]resolvedPkgFunc),
	}
	for _, fRel := range files {
		raw, rErr := r.reader.ReadFile(fRel)
		if rErr != nil {
			continue
		}
		pf, pErr := parser.ParseFile(pkg.fset, fRel, raw, parser.SkipObjectResolution)
		if pErr != nil || pf.Name == nil {
			continue
		}
		if pkg.pkgName == "" {
			pkg.pkgName = pf.Name.Name
		} else if pf.Name.Name != pkg.pkgName {
			continue
		}
		registerASTFileInPkg(pkg, pkg.fset, pf)
	}
	if len(pkg.files) == 0 {
		r.pkgs[normDir] = nil
		return nil
	}
	r.pkgs[normDir] = pkg
	return pkg
}

func registerASTFileInPkg(pkg *resolvedGoPkg, fset *token.FileSet, pf *ast.File) {
	if slices.Contains(pkg.files, pf) {
		return
	}
	pkg.files = append(pkg.files, pf)
	imports := astcore.GoFileImports(pf)
	for _, decl := range pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil || fn.Body == nil {
			continue
		}
		entry := resolvedPkgFunc{decl: fn, file: pf, imports: imports, fset: fset}
		if recv := astcore.ReceiverTypeName(fn.Recv); recv != "" {
			pkg.funcs[recv+"."+fn.Name.Name] = entry
			continue
		}
		pkg.funcs[fn.Name.Name] = entry
	}
}

func (r *TxPackageResolver) resolveImportDir(impPath string) string {
	if r == nil || r.moduleName == "" || impPath == "" {
		return ""
	}
	if impPath == r.moduleName {
		if r.modRootRel == "" {
			return "."
		}
		return r.modRootRel
	}
	prefix := r.moduleName + "/"
	if !strings.HasPrefix(impPath, prefix) {
		return ""
	}
	sub := strings.TrimPrefix(impPath, prefix)
	return joinRelDirFile(r.modRootRel, sub)
}

func goFileImportAliasMap(f *ast.File) (explicit map[string]string, unaliased []string) {
	explicit = make(map[string]string)
	if f == nil {
		return explicit, nil
	}
	for _, imp := range f.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		if p == "" {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name != "_" && imp.Name.Name != "." {
				explicit[imp.Name.Name] = p
			}
			continue
		}
		unaliased = append(unaliased, p)
	}
	return explicit, unaliased
}

func (r *TxPackageResolver) findImportedPkg(callerFile *ast.File, pkgIdent string) *resolvedGoPkg {
	explicit, unaliased := goFileImportAliasMap(callerFile)
	if impPath, ok := explicit[pkgIdent]; ok {
		if dir := r.resolveImportDir(impPath); dir != "" {
			return r.loadPkg(dir)
		}
		return nil
	}
	for _, impPath := range unaliased {
		dir := r.resolveImportDir(impPath)
		if dir == "" {
			continue
		}
		if path.Base(impPath) == pkgIdent {
			if pkg := r.loadPkg(dir); pkg != nil {
				return pkg
			}
		}
	}
	for _, impPath := range unaliased {
		dir := r.resolveImportDir(impPath)
		if dir == "" {
			continue
		}
		if pkg := r.loadPkg(dir); pkg != nil && pkg.pkgName == pkgIdent {
			return pkg
		}
	}
	return nil
}

// ResolveCallee resolves a direct or package-qualified function/method call within the repo.
func (r *TxPackageResolver) ResolveCallee(
	callerDirRel string,
	callerFile *ast.File,
	callerFn *ast.FuncDecl,
	callee string,
) (ResolvedTxTarget, bool) {
	if r == nil || callee == "" {
		return ResolvedTxTarget{}, false
	}
	if callerDirRel != "" {
		r.ensureModInfo(joinRelDirFile(callerDirRel, "x.go"))
	}
	if !strings.Contains(callee, ".") {
		return r.resolveInPkg(callerDirRel, callee)
	}
	left, right, ok := strings.Cut(callee, ".")
	if !ok || strings.Contains(right, ".") {
		return ResolvedTxTarget{}, false
	}
	if pkg := r.findImportedPkg(callerFile, left); pkg != nil {
		if target, hit := r.lookupInLoadedPkg(pkg, right); hit {
			return target, true
		}
	}
	if target, hit := r.resolveLocalMethodTarget(callerDirRel, callerFile, callerFn, left, right); hit {
		return target, true
	}
	return r.resolveInPkg(callerDirRel, callee)
}

func (r *TxPackageResolver) resolveLocalMethodTarget(
	callerDirRel string,
	callerFile *ast.File,
	callerFn *ast.FuncDecl,
	varName, methodName string,
) (ResolvedTxTarget, bool) {
	pkgAlias, typeName := inferVarTypePkgAndName(callerFn, varName)
	if typeName == "" {
		return ResolvedTxTarget{}, false
	}
	if pkgAlias != "" {
		if pkg := r.findImportedPkg(callerFile, pkgAlias); pkg != nil {
			return r.lookupInLoadedPkg(pkg, typeName+"."+methodName)
		}
		return ResolvedTxTarget{}, false
	}
	return r.resolveInPkg(callerDirRel, typeName+"."+methodName)
}

func (r *TxPackageResolver) resolveInPkg(dirRel, fnKey string) (ResolvedTxTarget, bool) {
	pkg := r.loadPkg(dirRel)
	return r.lookupInLoadedPkg(pkg, fnKey)
}

func (r *TxPackageResolver) lookupInLoadedPkg(pkg *resolvedGoPkg, fnKey string) (ResolvedTxTarget, bool) {
	if pkg == nil {
		return ResolvedTxTarget{}, false
	}
	ent, ok := pkg.funcs[fnKey]
	if !ok {
		return ResolvedTxTarget{}, false
	}
	return ResolvedTxTarget{
		Key:     pkg.dirRel + "::" + fnKey,
		PkgDir:  pkg.dirRel,
		Decl:    ent.decl,
		File:    ent.file,
		Imports: ent.imports,
		Fset:    ent.fset,
	}, true
}

func inferVarTypePkgAndName(fn *ast.FuncDecl, varName string) (string, string) {
	if fn == nil || varName == "" {
		return "", ""
	}
	for _, fl := range []*ast.FieldList{fn.Recv, fn.Type.Params, fn.Type.Results} {
		if pkgAlias, typeName := matchFieldVarType(fl, varName); typeName != "" {
			return pkgAlias, typeName
		}
	}
	if fn.Body == nil {
		return "", ""
	}
	for _, st := range fn.Body.List {
		as, ok := st.(*ast.AssignStmt)
		if !ok || len(as.Lhs) == 0 || len(as.Rhs) == 0 {
			continue
		}
		if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name == varName {
			if pkgAlias, typeName := splitExprPkgAndType(as.Rhs[0]); typeName != "" {
				return pkgAlias, typeName
			}
		}
	}
	return "", ""
}

func matchFieldVarType(fl *ast.FieldList, varName string) (string, string) {
	if fl == nil {
		return "", ""
	}
	for _, f := range fl.List {
		for _, nm := range f.Names {
			if nm != nil && nm.Name == varName {
				return splitExprPkgAndType(f.Type)
			}
		}
	}
	return "", ""
}

func splitExprPkgAndType(e ast.Expr) (string, string) {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.UnaryExpr:
			e = x.X
		case *ast.CompositeLit:
			e = x.Type
		case *ast.Ident:
			return "", x.Name
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Sel != nil {
				return id.Name, x.Sel.Name
			}
			return "", ""
		default:
			return "", ""
		}
	}
}

// NewDefaultDiskTxResolver creates a TxPackageResolver backed by DiskGoSourceReader and seeded with pkgASTFiles.
func NewDefaultDiskTxResolver(repoRoot, path string, fset *token.FileSet, pkgASTFiles []astcore.PkgASTFile) *TxPackageResolver {
	root := repoRoot
	if root == "" {
		if mr := astcore.GoModuleRoot(filepath.Dir(path)); mr != "" {
			root = mr
		} else {
			root = filepath.Dir(path)
		}
	}
	relHint := astcore.ResolveLayerRelPath(root, path)
	r := NewTxPackageResolver(NewDiskGoSourceReader(root, nil, nil), relHint)
	for _, pf := range pkgASTFiles {
		pfRel := astcore.ResolveLayerRelPath(root, pf.Path)
		r.SeedFile(pfRel, pf.Fset, pf.File)
	}
	return r
}

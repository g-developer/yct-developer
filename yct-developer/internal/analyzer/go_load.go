package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/tools/go/packages"
)

// GoLoads shares parsed and typed packages within one analysis request.
type GoLoads struct {
	ctx          context.Context
	modules      map[string]*GoWorkspace
	targeted     map[string]*packages.Package
	targetedErrs map[string]error
}

type GoWorkspace struct {
	Root         string
	Packages     []*packages.Package
	byDir        map[string]*packages.Package
	Err          error
	SourceHashes map[string]string
	Generated    map[string]bool
}

func NewGoLoads(ctx context.Context) *GoLoads {
	return &GoLoads{
		ctx:          ctx,
		modules:      make(map[string]*GoWorkspace),
		targeted:     make(map[string]*packages.Package),
		targetedErrs: make(map[string]error),
	}
}

func GoModuleRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	root := findGoModRoot(abs)
	if root == "" {
		return ""
	}
	info, err := os.Stat(filepath.Join(root, "go.mod"))
	if err != nil || info.IsDir() {
		return ""
	}
	return root
}

func (loads *GoLoads) Workspace(root string) *GoWorkspace {
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	if ws := loads.modules[root]; ws != nil {
		return ws
	}
	ws := loadGoWorkspace(loads.ctx, root)
	loads.modules[root] = ws
	return ws
}

func loadGoWorkspace(ctx context.Context, root string) *GoWorkspace {
	var mu sync.Mutex
	hashes := make(map[string]string)
	generated := make(map[string]bool)
	cfg := &packages.Config{
		Context: ctx,
		Dir:     root,
		Env:     append(os.Environ(), "GOMAXPROCS=2"),
		Mode:    packages.LoadAllSyntax | packages.NeedModule | packages.NeedEmbedFiles,
		ParseFile: func(fset *token.FileSet, name string, src []byte) (*ast.File, error) {
			hash := sha256.Sum256(src)
			isGenerated := HasGeneratedHeader(src)
			mu.Lock()
			hashes[name] = hex.EncodeToString(hash[:])
			if isGenerated {
				generated[name] = true
			}
			mu.Unlock()
			return parser.ParseFile(fset, name, src, parser.AllErrors|parser.ParseComments)
		},
	}
	loaded, err := packages.Load(cfg, "./...")
	ws := &GoWorkspace{Root: root, Err: err, SourceHashes: hashes, Generated: generated, byDir: make(map[string]*packages.Package)}
	for _, pkg := range loaded {
		if pkg == nil || pkg.ForTest != "" || strings.HasSuffix(pkg.ID, ".test") {
			continue
		}
		ws.Packages = append(ws.Packages, pkg)
		dir := pkg.Dir
		if dir == "" && len(pkg.GoFiles) > 0 {
			dir = filepath.Dir(pkg.GoFiles[0])
		}
		if dir != "" {
			ws.byDir[filepath.Clean(dir)] = pkg
		}
	}
	return ws
}

// PreloadPackages batch-loads only the requested Go package directories per module root,
// avoiding full-workspace `./...` loads when a workspace snapshot has not already been built.
func (loads *GoLoads) PreloadPackages(pkgDirs []string) {
	byMod := loads.groupUnloadedByModule(pkgDirs)
	if len(byMod) == 0 {
		return
	}
	roots := make([]string, 0, len(byMod))
	for r := range byMod {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	for _, modRoot := range roots {
		loads.loadTargetedModulePkgs(modRoot, byMod[modRoot])
	}
}

func (loads *GoLoads) groupUnloadedByModule(pkgDirs []string) map[string]map[string]string {
	byMod := make(map[string]map[string]string)
	for _, rawDir := range pkgDirs {
		dir := canonicalDir(rawDir)
		if dir == "" {
			continue
		}
		if _, done := loads.targetedErrs[dir]; done {
			continue
		}
		root := canonicalDir(GoModuleRoot(dir))
		if root == "" || loads.modules[root] != nil {
			continue
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		pat := "."
		if slash := filepath.ToSlash(rel); slash != "" && slash != "." {
			pat = "./" + slash
		}
		if byMod[root] == nil {
			byMod[root] = make(map[string]string)
		}
		byMod[root][dir] = pat
	}
	return byMod
}

func (loads *GoLoads) loadTargetedModulePkgs(modRoot string, dirToPat map[string]string) {
	patterns := make([]string, 0, len(dirToPat))
	for _, pat := range dirToPat {
		patterns = append(patterns, pat)
	}
	sort.Strings(patterns)
	cfg := &packages.Config{
		Context: loads.ctx,
		Dir:     modRoot,
		Env:     append(os.Environ(), "GOMAXPROCS=2"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedDeps | packages.NeedTypes |
			packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedTypesSizes | packages.NeedModule,
		ParseFile: func(fset *token.FileSet, name string, src []byte) (*ast.File, error) {
			return parser.ParseFile(fset, name, src, parser.AllErrors|parser.ParseComments)
		},
	}
	loaded, err := packages.Load(cfg, patterns...)
	for absDir := range dirToPat {
		loads.targetedErrs[absDir] = err
	}
	for _, pkg := range loaded {
		if pkg == nil || pkg.ForTest != "" || strings.HasSuffix(pkg.ID, ".test") {
			continue
		}
		if dir := resolvedPackageDir(pkg); dir != "" {
			loads.targeted[dir] = pkg
		}
	}
}

func canonicalDir(raw string) string {
	abs, err := filepath.Abs(raw)
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(real)
	}
	return filepath.Clean(abs)
}

func resolvedPackageDir(pkg *packages.Package) string {
	dir := pkg.Dir
	if dir == "" && len(pkg.GoFiles) > 0 {
		dir = filepath.Dir(pkg.GoFiles[0])
	}
	if dir == "" {
		return ""
	}
	return canonicalDir(dir)
}

func (loads *GoLoads) loadWorkspacePackage(pkgDir string) (*packages.Package, error, bool) {
	dir := canonicalDir(pkgDir)
	if dir == "" {
		return nil, nil, false
	}
	root := canonicalDir(GoModuleRoot(dir))
	if root == "" {
		return nil, nil, false
	}
	if ws := loads.modules[root]; ws != nil {
		pkg := ws.byDir[dir]
		return pkg, ws.Err, pkg != nil && pkg.Fset != nil && len(pkg.Syntax) > 0 && pkg.TypesInfo != nil
	}
	if _, attempted := loads.targetedErrs[dir]; !attempted {
		loads.PreloadPackages([]string{dir})
	}
	pkg := loads.targeted[dir]
	err := loads.targetedErrs[dir]
	return pkg, err, pkg != nil && pkg.Fset != nil && len(pkg.Syntax) > 0 && pkg.TypesInfo != nil
}

func hasGoModFile(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil && !info.IsDir()
}

package crosslang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// WorkspaceSourceFile carries a discovered repository file for package-level cross-file analysis
// (Lock Order Graph + package/module dependency cycle & bidirectional coupling detection).
type WorkspaceSourceFile struct {
	RelPath  string
	LangKind string // go | python | typescript | java | ...
	Content  []byte
}

type depEdge struct {
	fromNode  string
	toNode    string
	file      string
	line      int
	snippet   string
	lang      string
	goImports []GoImportSite
}

// GoImportSite is a physical source location for one edge of a Go package cycle.
type GoImportSite struct {
	File    string
	Line    int
	EndLine int
	Snippet string
}

type goModEntry struct {
	dir     string
	modPath string
}

// AnalyzeWorkspacePackageGraph analyzes cross-file package/module dependency graphs across
// Go, Python, TypeScript, and Java files in a repository to detect:
//   - Direct package/module import cycles (A->B->A and A->B->C->A)
//   - Excessive package-level internal import fan-out (>= MaxPkgInternalImports)
func AnalyzeWorkspacePackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	return DeduplicateSignals(ObserveWorkspacePackageGraph(repoRoot, files))
}

// ObserveWorkspacePackageGraph returns the graph emissions before deduplication.
func ObserveWorkspacePackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	if len(files) == 0 {
		return nil
	}
	var signals []HighLevelSignal
	signals = append(signals, analyzeGoPackageGraph(repoRoot, files)...)
	signals = append(signals, analyzeScriptModuleCycles(files, "python")...)
	signals = append(signals, analyzeScriptModuleCycles(files, "typescript")...)
	signals = append(signals, analyzeJavaPackageCycles(files)...)
	return signals
}

func readGoModulePath(repoRoot, modDir string, seenModDirs map[string]bool, modPaths map[string]string) {
	if seenModDirs[modDir] || repoRoot == "" {
		return
	}
	seenModDirs[modDir] = true
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(modDir), "go.mod"))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "module ") {
			if mp := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "module ")), `"`); mp != "" {
				modPaths[modDir] = mp
			}
			return
		}
	}
}

func registerAncestorGoMods(repoRoot, startDir string, seenModDirs map[string]bool, modPaths map[string]string) {
	for dir := startDir; ; dir = path.Dir(dir) {
		readGoModulePath(repoRoot, dir, seenModDirs, modPaths)
		if dir == "." || dir == "/" || dir == "" {
			break
		}
	}
}

func discoverGoGraphFiles(repoRoot string, files []WorkspaceSourceFile) ([]WorkspaceSourceFile, []goModEntry, map[string]bool) {
	modPaths := make(map[string]string)
	seenModDirs := make(map[string]bool)
	var goFiles []WorkspaceSourceFile
	pkgDirsPresent := make(map[string]bool)
	for _, f := range files {
		if f.LangKind != "go" || strings.HasSuffix(f.RelPath, "_test.go") {
			continue
		}
		goFiles = append(goFiles, f)
		dir := path.Dir(f.RelPath)
		pkgDirsPresent[dir] = true
		registerAncestorGoMods(repoRoot, dir, seenModDirs, modPaths)
	}
	mods := make([]goModEntry, 0, len(modPaths))
	for dir, mp := range modPaths {
		mods = append(mods, goModEntry{dir: dir, modPath: mp})
	}
	sort.Slice(mods, func(i, j int) bool {
		if len(mods[i].modPath) != len(mods[j].modPath) {
			return len(mods[i].modPath) > len(mods[j].modPath)
		}
		return mods[i].modPath < mods[j].modPath
	})
	sort.Slice(goFiles, func(i, j int) bool { return goFiles[i].RelPath < goFiles[j].RelPath })
	return goFiles, mods, pkgDirsPresent
}

func matchModSubdirPkg(impPath string, m goModEntry, pkgDirsPresent map[string]bool) string {
	if impPath == m.modPath {
		return m.dir
	}
	if !strings.HasPrefix(impPath, m.modPath+"/") {
		return ""
	}
	sub := strings.TrimPrefix(impPath, m.modPath+"/")
	cand := sub
	if m.dir != "." && m.dir != "" {
		cand = path.Join(m.dir, sub)
	}
	if pkgDirsPresent[cand] {
		return cand
	}
	return ""
}

func resolveGoInternalPkg(impPath string, mods []goModEntry, pkgDirsPresent map[string]bool) string {
	for _, m := range mods {
		if matched := matchModSubdirPkg(impPath, m, pkgDirsPresent); matched != "" {
			return matched
		}
	}
	for dir := range pkgDirsPresent {
		if dir != "." && dir != "" && (impPath == dir || strings.HasSuffix(impPath, "/"+dir)) {
			return dir
		}
	}
	return ""
}

type goImportGraphBuilder struct {
	mods               []goModEntry
	pkgDirsPresent     map[string]bool
	adj                map[string]map[string]depEdge
	pkgInternalImports map[string]map[string]bool
	pkgAnchorFile      map[string]string
}

func (b *goImportGraphBuilder) recordFile(f WorkspaceSourceFile) {
	fromPkg := path.Dir(f.RelPath)
	if _, ok := b.pkgAnchorFile[fromPkg]; !ok {
		b.pkgAnchorFile[fromPkg] = f.RelPath
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, f.RelPath, f.Content, parser.ImportsOnly)
	if err != nil || strings.HasSuffix(pf.Name.Name, "_test") {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n")
	for _, imp := range pf.Imports {
		b.recordImport(f, fset, imp, lines, fromPkg)
	}
}

func (b *goImportGraphBuilder) recordImport(f WorkspaceSourceFile, fset *token.FileSet, imp *ast.ImportSpec, lines []string, fromPkg string) {
	impPath, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		return
	}
	toPkg := resolveGoInternalPkg(impPath, b.mods, b.pkgDirsPresent)
	if toPkg == "" || toPkg == fromPkg {
		return
	}
	ln := fset.PositionFor(imp.Pos(), false).Line
	end := fset.PositionFor(imp.End(), false).Line
	snip := ""
	if ln >= 1 && ln <= len(lines) {
		snip = strings.TrimSpace(lines[ln-1])
	}
	if b.adj[fromPkg] == nil {
		b.adj[fromPkg] = make(map[string]depEdge)
	}
	edge, exists := b.adj[fromPkg][toPkg]
	if !exists {
		edge = depEdge{fromNode: fromPkg, toNode: toPkg, file: f.RelPath, line: ln, snippet: snip, lang: "go"}
	}
	edge.goImports = append(edge.goImports, GoImportSite{File: f.RelPath, Line: ln, EndLine: end, Snippet: snip})
	b.adj[fromPkg][toPkg] = edge
	if b.pkgInternalImports[fromPkg] == nil {
		b.pkgInternalImports[fromPkg] = make(map[string]bool)
	}
	b.pkgInternalImports[fromPkg][toPkg] = true
}

func collectExcessiveFanoutSignals(pkgInternalImports map[string]map[string]bool, pkgAnchorFile map[string]string) []HighLevelSignal {
	maxInternal := policy.DefaultStructuralThresholds().MaxPkgInternalImports
	pkgList := make([]string, 0, len(pkgInternalImports))
	for p := range pkgInternalImports {
		pkgList = append(pkgList, p)
	}
	sort.Strings(pkgList)
	signals := make([]HighLevelSignal, 0, len(pkgList))
	for _, p := range pkgList {
		n := len(pkgInternalImports[p])
		if n < maxInternal {
			continue
		}
		detail := "package " + strconv.Quote(p) + " depends on " + strconv.Itoa(n) +
			" internal packages (>=" + strconv.Itoa(maxInternal) + " high coupling fan-out)"
		signals = append(signals, HighLevelSignal{
			SignalID:        SigArchExcessiveFanOut,
			Domain:          DomainArchitecture,
			AdapterKind:     "go",
			File:            pkgAnchorFile[p],
			SectionOrSymbol: "package:" + p,
			LineStart:       1,
			LineEnd:         1,
			Severity:        "advisory",
			Confidence:      "medium",
			Snippet:         "package " + path.Base(p),
			Detail:          detail,
			SuggestedAction: "Split orchestration responsibilities or introduce cohesive facade boundaries to lower efferent package coupling.",
		})
	}
	return signals
}

func analyzeGoPackageGraph(repoRoot string, files []WorkspaceSourceFile) []HighLevelSignal {
	goFiles, mods, pkgDirsPresent := discoverGoGraphFiles(repoRoot, files)
	if len(goFiles) == 0 {
		return nil
	}
	b := &goImportGraphBuilder{
		mods:               mods,
		pkgDirsPresent:     pkgDirsPresent,
		adj:                make(map[string]map[string]depEdge),
		pkgInternalImports: make(map[string]map[string]bool),
		pkgAnchorFile:      make(map[string]string),
	}
	for _, f := range goFiles {
		b.recordFile(f)
	}
	var signals []HighLevelSignal
	signals = append(signals, findDependencyCycles(b.adj, "go", "block", "Go package import cycle")...)
	signals = append(signals, collectExcessiveFanoutSignals(b.pkgInternalImports, b.pkgAnchorFile)...)
	return signals
}

func isGenericSharedSegment(seg string) bool {
	switch strings.ToLower(strings.TrimSpace(seg)) {
	case "", ".", "common", "shared", "util", "utils", "helper", "helpers", "types", "errors",
		"config", "cfg", "platform", "infra", "infrastructure", "core", "kernel", "model", "models",
		"domain", "pkg", "cmd", "app", "test", "tests", "testdata", "fixtures", "application", "configuration":
		return true
	}
	return false
}

package fsm

import (
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

type v3FileImage struct {
	src     []byte
	missing bool
}

type v3LockPackage struct {
	facts   archfacts.LocalGo
	signals []crosslang.HighLevelSignal
	inputs  string
	state   archfacts.CoverageState
}

type v3LockView struct {
	images   map[string]v3FileImage
	packages map[string]v3LockPackage
}

func newV3LockView(images map[string]v3FileImage) *v3LockView {
	if len(images) < 2 {
		return nil
	}
	return &v3LockView{images: images, packages: make(map[string]v3LockPackage)}
}

func (c evidenceCoordinator) localGoPackage(file string, src []byte, missing bool, view *v3LockView) v3LockPackage {
	e := c.engine
	if !localGoPackageFile(filepath.Base(file)) || (!missing && !crosslang.UnconditionalGoFile(file, src)) {
		return v3LockPackage{state: archfacts.UnsupportedDomain}
	}
	dir := filepath.Dir(file)
	if view == nil {
		return e.scanGoLockPackage(dir, map[string]v3FileImage{file: {src: src, missing: missing}})
	}
	pkg, ok := view.packages[dir]
	if !ok {
		pkg = e.scanGoLockPackage(dir, view.images)
		view.packages[dir] = pkg
	}
	return pkg
}

func localGoPackageFile(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") &&
		!strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_")
}

// 批内文件使用已核验的镜像。其它同包文件仍参与分析和输入摘要。
func (e *Engine) scanGoLockPackage(dir string, images map[string]v3FileImage) v3LockPackage {
	const maxEntries = 64
	const maxBytes = 1 << 20
	realDir, state := resolveSafeWorkspaceDir(e.opts.RepoRoot, dir)
	if state != archfacts.Complete {
		return v3LockPackage{state: state}
	}
	entries, state := readGoDirEntries(realDir, maxEntries)
	if state != archfacts.Complete {
		return v3LockPackage{state: state}
	}
	acc := newGoPkgAccumulator(dir, maxEntries, maxBytes)
	if state := acc.addImages(images); state != archfacts.Complete {
		return v3LockPackage{state: state}
	}
	if state := acc.addDirEntries(e.opts.RepoRoot, entries, images); state != archfacts.Complete {
		return v3LockPackage{state: state}
	}
	slices.Sort(acc.siblings)
	input, err := json.Marshal(acc.siblings)
	if err != nil {
		return v3LockPackage{state: archfacts.ExternalUnavailable}
	}
	signals, state := crosslang.AnalyzeGoPackageLockOrderWithCoverage(acc.files)
	if len(acc.files) == 1 {
		// 单文件信号由本地观察器提供，仍须保留枚举覆盖状态。
		signals = nil
	}
	return v3LockPackage{facts: acc.pkg, signals: signals, inputs: BlobSHA256(input), state: state}
}

func resolveSafeWorkspaceDir(repoRoot, dir string) (string, archfacts.CoverageState) {
	// 目录输入来自待分析文件名，先核验词法和真实路径边界，避免跟随工作区外符号链接。
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", archfacts.ExternalUnavailable
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", archfacts.ExternalUnavailable
	}
	fullDir := dir
	if !filepath.IsAbs(fullDir) {
		fullDir = filepath.Join(root, fullDir)
	}
	if isEscapingRelPath(root, fullDir) {
		return "", archfacts.ExternalUnavailable
	}
	realDir, err := filepath.EvalSymlinks(fullDir)
	if err != nil || isEscapingRelPath(root, realDir) {
		return "", archfacts.ExternalUnavailable
	}
	info, err := os.Stat(realDir)
	if err != nil || !info.IsDir() {
		return "", archfacts.ExternalUnavailable
	}
	return realDir, archfacts.Complete
}

func isEscapingRelPath(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func readGoDirEntries(realDir string, maxEntries int) ([]os.DirEntry, archfacts.CoverageState) {
	f, err := os.Open(realDir)
	if err != nil {
		return nil, archfacts.ExternalUnavailable
	}
	defer f.Close()
	entries, err := f.ReadDir(maxEntries + 1)
	if len(entries) > maxEntries {
		return nil, archfacts.Truncated
	}
	if err != nil && err != io.EOF {
		return nil, archfacts.ExternalUnavailable
	}
	return entries, archfacts.Complete
}

type goPkgAccumulator struct {
	dir        string
	maxEntries int
	maxBytes   int
	byteCount  int
	pkg        archfacts.LocalGo
	files      []crosslang.GoPackageFile
	siblings   []string
}

func newGoPkgAccumulator(dir string, maxEntries, maxBytes int) *goPkgAccumulator {
	return &goPkgAccumulator{
		dir:        dir,
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		pkg: archfacts.LocalGo{
			Decls: make(map[string]string), Refs: make(map[string][]string), Locals: make(map[string]map[string]string),
		},
	}
}

func (a *goPkgAccumulator) addFile(rel string, raw []byte, member bool) archfacts.CoverageState {
	a.byteCount += len(raw)
	if a.byteCount > a.maxBytes || len(a.files) >= a.maxEntries {
		return archfacts.Truncated
	}
	if !crosslang.UnconditionalGoFile(rel, raw) {
		return archfacts.UnsupportedDomain
	}
	parsed, err := archfacts.ParseLocalGo(rel, raw)
	if err != nil {
		return archfacts.SyntaxInvalid
	}
	if a.pkg.Package == "" {
		a.pkg.Package = parsed.Package
	} else if a.pkg.Package != parsed.Package {
		return archfacts.Partial
	}
	a.files = append(a.files, crosslang.GoPackageFile{RelPath: rel, Src: raw})
	a.pkg.Imports = append(a.pkg.Imports, parsed.Imports...)
	a.pkg.Build = append(a.pkg.Build, parsed.Build...)
	names := make([]string, 0, len(parsed.Decls))
	for decl, body := range parsed.Decls {
		if _, duplicate := a.pkg.Decls[decl]; duplicate {
			return archfacts.Partial
		}
		a.pkg.Decls[decl], a.pkg.Refs[decl] = body, parsed.Refs[decl]
		a.pkg.Locals[decl] = parsed.Locals[decl]
		names = append(names, decl)
	}
	if !member {
		a.siblings = append(a.siblings, archfacts.FactDigest{
			Subject: rel, Capability: "go-lock-order", Scope: a.dir,
			Build: parsed.Build, Dependencies: append(parsed.Imports, parsed.DeclarationDependencies(names...)...),
		}.ID())
	}
	return archfacts.Complete
}

func (a *goPkgAccumulator) addImages(images map[string]v3FileImage) archfacts.CoverageState {
	for _, rel := range slices.Sorted(maps.Keys(images)) {
		image := images[rel]
		if filepath.Dir(rel) != a.dir || !localGoPackageFile(filepath.Base(rel)) || image.missing {
			continue
		}
		if state := a.addFile(rel, image.src, true); state != archfacts.Complete {
			return state
		}
	}
	return archfacts.Complete
}

func (a *goPkgAccumulator) addDirEntries(repoRoot string, entries []os.DirEntry, images map[string]v3FileImage) archfacts.CoverageState {
	for _, entry := range entries {
		name := entry.Name()
		if !localGoPackageFile(name) {
			continue
		}
		rel := filepath.ToSlash(filepath.Join(a.dir, name))
		if _, member := images[rel]; member {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return archfacts.ExternalUnavailable
		}
		if info.Size() > int64(a.maxBytes-a.byteCount) {
			return archfacts.Truncated
		}
		norm, raw, err := crosslang.ReadWorkspaceFile(repoRoot, rel)
		if err != nil || norm != rel {
			return archfacts.ExternalUnavailable
		}
		if state := a.addFile(rel, raw, false); state != archfacts.Complete {
			return state
		}
	}
	return archfacts.Complete
}

func lockSubject(signal crosslang.HighLevelSignal, local archfacts.LocalGo) string {
	if len(signal.LockOrder) == 0 {
		return signal.SectionOrSymbol
	}
	edges := canonicalLockOrder(signal.LockOrder, local)
	order := make([]string, 0, len(edges))
	for _, edge := range edges {
		order = append(order, edge.From)
	}
	raw, err := json.Marshal(order)
	if err != nil {
		return signal.SectionOrSymbol
	}
	return string(raw)
}

func canonicalLockOrder(order []crosslang.GoLockWitness, local archfacts.LocalGo) []crosslang.GoLockWitness {
	out := slices.Clone(order)
	for i, edge := range out {
		canonical := func(lock string) string {
			name, rest, dot := strings.Cut(lock, ".")
			normalized := local.Locals[edge.Function][name]
			if normalized == "" {
				return lock
			}
			if dot {
				return normalized + "." + rest
			}
			return normalized
		}
		out[i].From, out[i].To = canonical(edge.From), canonical(edge.To)
	}
	// A cycle has a direction and an order, but any member can be its start.
	// Local aliases must not determine which member comes first.
	if len(out) > 1 {
		start := 0
		for i := 1; i < len(out); i++ {
			for j := range out {
				a, b := out[(i+j)%len(out)], out[(start+j)%len(out)]
				if c := strings.Compare(a.From, b.From); c != 0 {
					if c < 0 {
						start = i
					}
					break
				}
			}
		}
		out = append(out[start:len(out):len(out)], out[:start]...)
	}
	return out
}

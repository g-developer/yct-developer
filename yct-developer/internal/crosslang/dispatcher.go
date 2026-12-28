package crosslang

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func resolveWorkspaceRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func isWithinWorkspace(abs, target string) bool {
	rel, err := filepath.Rel(abs, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func resolveDirSegmentCase(dir, part string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return part
	}
	fallback := ""
	for _, ent := range entries {
		name := ent.Name()
		if name == part {
			return part
		}
		if fallback == "" && strings.EqualFold(name, part) {
			fallback = name
		}
	}
	if fallback != "" {
		return fallback
	}
	return part
}

func canonicalDiskRelPath(abs, rel string) string {
	slashRel := filepath.ToSlash(filepath.Clean(rel))
	if slashRel == "" || slashRel == "." {
		return slashRel
	}
	parts := strings.Split(slashRel, "/")
	cur := abs
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		matched := resolveDirSegmentCase(cur, part)
		out = append(out, matched)
		cur = filepath.Join(cur, matched)
	}
	return strings.Join(out, "/")
}

func hasSymlinkSegment(abs, slashRel string) bool {
	if slashRel == "" || slashRel == "." {
		return false
	}
	cur := abs
	for _, part := range strings.Split(slashRel, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// CanonicalWorkspaceRelPath normalizes on-disk directory/file casing within root without resolving symlinks.
// Symlinks remain un-resolved so V3 mutation guards continue rejecting symlinks inside root.
func CanonicalWorkspaceRelPath(root, name string) (string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("workspace root and file are required")
	}
	abs, err := resolveWorkspaceRoot(root)
	if err != nil {
		return "", err
	}
	full := name
	if !filepath.IsAbs(full) {
		full = filepath.Join(abs, full)
	}
	rel, err := filepath.Rel(abs, full)
	if err != nil || !isWithinWorkspace(abs, full) {
		return "", fmt.Errorf("file escapes workspace: %q", name)
	}
	slashRel := filepath.ToSlash(filepath.Clean(rel))
	if hasSymlinkSegment(abs, slashRel) {
		return slashRel, nil
	}
	return canonicalDiskRelPath(abs, rel), nil
}

func resolveWorkspaceFile(abs, name string) (string, string, error) {
	full := name
	if !filepath.IsAbs(full) {
		full = filepath.Join(abs, full)
	}
	if !isWithinWorkspace(abs, full) {
		return "", "", fmt.Errorf("file escapes workspace: %q", name)
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", err
	}
	realRel, err := filepath.Rel(abs, real)
	if err != nil || !isWithinWorkspace(abs, real) {
		return "", "", fmt.Errorf("file symlink escapes workspace: %q", name)
	}
	canonRel := canonicalDiskRelPath(abs, realRel)
	return filepath.Join(abs, filepath.FromSlash(canonRel)), canonRel, nil
}

// ReadWorkspaceFile resolves lexical and symlink boundaries before reading a regular file.
func ReadWorkspaceFile(root, name string) (string, []byte, error) {
	rel, real, err := ResolveWorkspaceFile(root, name)
	if err != nil {
		return "", nil, err
	}
	raw, err := os.ReadFile(real)
	return rel, raw, err
}

// ResolveWorkspaceFile identifies the regular file without reading its content.
func ResolveWorkspaceFile(root, name string) (string, string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(name) == "" {
		return "", "", fmt.Errorf("workspace root and file are required")
	}
	abs, err := resolveWorkspaceRoot(root)
	if err != nil {
		return "", "", err
	}
	real, realRel, err := resolveWorkspaceFile(abs, name)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("file is not regular: %q", name)
	}
	return realRel, real, nil
}

// AnalyzeFile dispatches relPath to the appropriate multi-language or infrastructure thin adapter
// and returns deterministically sorted HighLevelSignals.
func AnalyzeFile(relPath string, src []byte) []HighLevelSignal {
	return AnalyzeWorkspaceFile("", relPath, src)
}

// AnalyzeWorkspaceFile allows infrastructure adapters to resolve related files within root.
func AnalyzeWorkspaceFile(root, relPath string, src []byte, indexes ...*TableOwnershipIndex) []HighLevelSignal {
	signals, _ := ObserveWorkspaceFile(root, relPath, src, indexes...)
	return DeduplicateSignals(signals)
}

// ObserveWorkspaceFile returns the emissions before per-file deduplication.
func ObserveWorkspaceFile(root, relPath string, src []byte, indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	return ObserveWorkspaceFileWithInfraCoverage(root, relPath, src, nil, indexes...)
}

// ObserveWorkspaceFileWithInfraCoverage also reports gaps in scoped infrastructure evidence.
func ObserveWorkspaceFileWithInfraCoverage(root, relPath string, src []byte, gap func(InfraScopeGap), indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	return ObserveWorkspaceFileWithInfraEvidence(root, relPath, src, gap, nil, indexes...)
}

// ObserveWorkspaceFileWithInfraEvidence emits optional local facts from the same analysis as the signals and gaps.
func ObserveWorkspaceFileWithInfraEvidence(root, relPath string, src []byte, gap func(InfraScopeGap), fact func(archfacts.InfraFact), indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	return ObserveWorkspaceFileWithArchitectureEvidence(root, relPath, src, gap, fact, nil, indexes...)
}

// ObserveWorkspaceFileWithArchitectureEvidence keeps audit hints separate from rule emissions.
func ObserveWorkspaceFileWithArchitectureEvidence(root, relPath string, src []byte, gap func(InfraScopeGap), fact func(archfacts.InfraFact), architecture func(HighLevelSignal), indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	return ObserveWorkspaceFileWithArchitectureEvidenceContext(context.Background(), root, relPath, src, gap, fact, architecture, indexes...)
}

// ObserveWorkspaceFileWithArchitectureEvidenceContext bounds native work by the caller's budget.
func ObserveWorkspaceFileWithArchitectureEvidenceContext(ctx context.Context, root, relPath string, src []byte, gap func(InfraScopeGap), fact func(archfacts.InfraFact), architecture func(HighLevelSignal), indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	opts := observeFileOptions{
		ctx:          ctx,
		gap:          gap,
		fact:         fact,
		architecture: architecture,
	}
	if len(indexes) > 0 {
		opts.index = indexes[0]
	}
	if root == "" {
		return observeFileWithOptions(relPath, src, opts)
	}
	if opts.index == nil && strings.EqualFold(filepath.Ext(relPath), ".go") {
		opts.index = BuildTableOwnershipIndexFromRoot(root)
	}
	opts.readRelated = func(name string) ([]byte, error) {
		_, raw, err := ReadWorkspaceFile(root, name)
		return raw, err
	}
	return observeFileWithOptions(relPath, src, opts)
}

// NewWorkspaceObserver shares a lazily built ownership index for raw emissions within one local event.
func NewWorkspaceObserver(root string) func(string, []byte) []HighLevelSignal {
	var index *TableOwnershipIndex
	return func(rel string, src []byte) []HighLevelSignal {
		if index == nil && root != "" && strings.EqualFold(filepath.Ext(rel), ".go") {
			index = BuildTableOwnershipIndexFromRoot(root)
		}
		signals, _ := ObserveWorkspaceFile(root, rel, src, index)
		return signals
	}
}

// AnalyzeFileWithRelatedFiles reads sibling files from the same source as src (worktree or immutable Git tree).
func AnalyzeFileWithRelatedFiles(relPath string, src []byte, readRelated func(string) ([]byte, error), indexes ...*TableOwnershipIndex) []HighLevelSignal {
	signals, _ := ObserveFileWithRelatedFiles(relPath, src, readRelated, indexes...)
	return DeduplicateSignals(signals)
}

func ObserveFileWithRelatedFiles(relPath string, src []byte, readRelated func(string) ([]byte, error), indexes ...*TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	opts := observeFileOptions{readRelated: readRelated}
	if len(indexes) > 0 {
		opts.index = indexes[0]
	}
	return observeFileWithOptions(relPath, src, opts)
}

type observeFileOptions struct {
	ctx          context.Context
	readRelated  func(string) ([]byte, error)
	gap          func(InfraScopeGap)
	fact         func(archfacts.InfraFact)
	architecture func(HighLevelSignal)
	index        *TableOwnershipIndex
}

type extObserver func(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState)

var extObservers = map[string]extObserver{
	".go": func(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
		return analyzeGoFileWithOwnership(norm, src, opts.index)
	},
	".py": func(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
		if opts.ctx != nil {
			return analyzePythonFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
		}
		return analyzePythonFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
	},
	".ts":  observeTSFile,
	".tsx": observeTSFile,
	".js":  observeTSFile,
	".jsx": observeTSFile,
	".mjs": observeTSFile,
	".cjs": observeTSFile,
	".java": func(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
		if opts.ctx != nil {
			return analyzeJavaFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
		}
		return analyzeJavaFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
	},
}

func observeTSFile(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
	if opts.ctx != nil {
		return analyzeTypeScriptFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
	}
	return analyzeTypeScriptFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
}

func observeFileWithOptions(relPath string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	ext := strings.ToLower(filepath.Ext(norm))
	if fn, ok := extObservers[ext]; ok {
		return fn(norm, src, opts)
	}
	if DetectInfraKind(norm, src) != InfraUnknown {
		return analyzeInfraFile(norm, src, opts.readRelated, opts.gap, opts.fact), archfacts.UnsupportedDomain
	}
	return nil, archfacts.UnsupportedDomain
}

var adapterLanguageByExt = map[string]string{
	".go":   "go",
	".py":   "python",
	".ts":   "typescript",
	".tsx":  "typescript",
	".js":   "typescript",
	".jsx":  "typescript",
	".mjs":  "typescript",
	".cjs":  "typescript",
	".java": "java",
}

// AdapterLanguageForFile returns the canonical language/infra shard label for a file.
func AdapterLanguageForFile(relPath string, src []byte) string {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	ext := strings.ToLower(filepath.Ext(norm))
	if lang, ok := adapterLanguageByExt[ext]; ok {
		return lang
	}
	if k := DetectInfraKind(norm, src); k != InfraUnknown {
		return string(k)
	}
	return ""
}

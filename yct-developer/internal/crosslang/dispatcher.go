package crosslang

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/java"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/python"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/ts"
)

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
			return python.AnalyzePythonFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
		}
		return python.AnalyzePythonFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
	},
	".ts":  observeTSFile,
	".tsx": observeTSFile,
	".js":  observeTSFile,
	".jsx": observeTSFile,
	".mjs": observeTSFile,
	".cjs": observeTSFile,
	".java": func(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
		if opts.ctx != nil {
			return java.AnalyzeJavaFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
		}
		return java.AnalyzeJavaFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
	},
}

func observeTSFile(norm string, src []byte, opts observeFileOptions) ([]HighLevelSignal, archfacts.CoverageState) {
	if opts.ctx != nil {
		return ts.AnalyzeTypeScriptFileWithArchitecture(norm, src, opts.architecture, opts.ctx), archfacts.Complete
	}
	return ts.AnalyzeTypeScriptFileWithArchitecture(norm, src, opts.architecture), archfacts.Complete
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

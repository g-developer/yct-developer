package arch

import (
	"context"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

const (
	pkgFileBloatAdvisoryThreshold = 20
	pkgFileBloatAuditThreshold    = 35
)

var (
	milestoneFilenameRe = regexp.MustCompile(`^(?:(?:b\d+|phase\d+)(?:_.*)?|.*_(?:b\d+|phase\d+)(?:_.*)?)\.(?:go|py)$`)
	skippedLayoutDirs   = map[string]bool{
		".git":          true,
		".codegraph":    true,
		".serena":       true,
		".yct-dev":      true,
		".venv":         true,
		"venv":          true,
		"vendor":        true,
		"third_party":   true,
		"node_modules":  true,
		"testdata":      true,
		"fixtures":      true,
		"__snapshots__": true,
		"__pycache__":   true,
		"dist":          true,
		"build":         true,
		"target":        true,
	}
)

// AnalyzeRepoLayoutHygiene returns deduplicated package/repo layout hygiene signals.
func AnalyzeRepoLayoutHygiene(ctx context.Context, root string, files []protocol.WorkspaceSourceFile) []protocol.HighLevelSignal {
	return protocol.DeduplicateSignals(ObserveRepoLayoutHygiene(ctx, root, files))
}

// ObserveRepoLayoutHygiene detects deterministic package file bloat, nested duplicate Go module
// layouts (<root>/<name>/<name>/go.mod), and milestone-numbered source files.
func ObserveRepoLayoutHygiene(ctx context.Context, root string, files []protocol.WorkspaceSourceFile) []protocol.HighLevelSignal {
	var signals []protocol.HighLevelSignal
	signals = append(signals, analyzeGoPackageFileBloat(files)...)
	signals = append(signals, analyzeNestedDuplicateModuleLayout(ctx, root)...)
	signals = append(signals, analyzeMilestoneFileDrift(files)...)
	return signals
}

func isEmptyOrRootRel(rel string) bool {
	return rel == "" || rel == "."
}

func normalizeLayoutRel(rel string) string {
	norm := path.Clean(filepath.ToSlash(strings.TrimSpace(rel)))
	return strings.TrimPrefix(norm, "./")
}

func isSkippedLayoutDir(dir string) bool {
	if dir == "" || dir == "." {
		return false
	}
	for _, seg := range strings.Split(dir, "/") {
		low := strings.ToLower(seg)
		if skippedLayoutDirs[low] || strings.HasPrefix(low, ".worktrees") {
			return true
		}
	}
	return false
}

func isGeneratedGoLayoutFile(rel string, src []byte) bool {
	low := strings.ToLower(rel)
	base := path.Base(low)
	if strings.HasSuffix(base, "_test.go") || isSkippedLayoutDir(path.Dir(rel)) {
		return true
	}
	for _, suffix := range []string{".pb.go", ".pb.gw.go", "_gen.go", "_generated.go", "_mock.go"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	if base == "mock_gen.go" || strings.HasPrefix(base, "zz_generated.") {
		return true
	}
	return analyzer.HasGeneratedHeader(src)
}

func isGoWorkspaceFile(f protocol.WorkspaceSourceFile, rel string) bool {
	if f.LangKind != "" {
		return f.LangKind == "go"
	}
	return strings.HasSuffix(strings.ToLower(rel), ".go")
}

func isPythonWorkspaceFile(f protocol.WorkspaceSourceFile, rel string) bool {
	if f.LangKind != "" {
		return f.LangKind == "python"
	}
	return strings.HasSuffix(strings.ToLower(rel), ".py")
}

func analyzeGoPackageFileBloat(files []protocol.WorkspaceSourceFile) []protocol.HighLevelSignal {
	if len(files) == 0 {
		return nil
	}
	pkgFiles := make(map[string][]string)
	for _, f := range files {
		rel := normalizeLayoutRel(f.RelPath)
		if isEmptyOrRootRel(rel) || !isGoWorkspaceFile(f, rel) {
			continue
		}
		if isGeneratedGoLayoutFile(rel, f.Content) {
			continue
		}
		dir := path.Dir(rel)
		pkgFiles[dir] = append(pkgFiles[dir], rel)
	}
	dirs := make([]string, 0, len(pkgFiles))
	for dir, list := range pkgFiles {
		if len(list) >= pkgFileBloatAdvisoryThreshold {
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	signals := make([]protocol.HighLevelSignal, 0, len(dirs))
	for _, dir := range dirs {
		list := pkgFiles[dir]
		sort.Strings(list)
		count := len(list)
		sev := "advisory"
		thresholdDesc := fmt.Sprintf(">=%d advisory threshold", pkgFileBloatAdvisoryThreshold)
		if count >= pkgFileBloatAuditThreshold {
			sev = "audit_required"
			thresholdDesc = fmt.Sprintf(">=%d audit_required threshold", pkgFileBloatAuditThreshold)
		}
		signals = append(signals, protocol.HighLevelSignal{
			SignalID:        protocol.SigArchPackageFileBloat,
			Domain:          protocol.DomainArchitecture,
			AdapterKind:     "go",
			File:            list[0],
			SectionOrSymbol: "package:" + dir,
			LineStart:       1,
			LineEnd:         1,
			Severity:        sev,
			Confidence:      "high",
			Snippet:         fmt.Sprintf("package dir %s (%d non-test .go files)", dir, count),
			Detail:          fmt.Sprintf("Go package %q contains %d non-test .go files (%s), indicating mixed responsibilities in one flat directory", dir, count, thresholdDesc),
			SuggestedAction: "Split the package into cohesive sub-packages or capability-scoped modules with narrow interfaces.",
		})
	}
	return signals
}

func hasDuplicateAdjacentSegment(dir string) bool {
	if dir == "" || dir == "." {
		return false
	}
	segs := strings.Split(dir, "/")
	for i := 0; i+1 < len(segs); i++ {
		if segs[i] != "" && segs[i] == segs[i+1] {
			return true
		}
	}
	return false
}

func analyzeNestedDuplicateModuleLayout(ctx context.Context, root string) []protocol.HighLevelSignal {
	trimmedRoot := strings.TrimSpace(root)
	if trimmedRoot == "" {
		return nil
	}
	cleanRoot := filepath.Clean(trimmedRoot)
	rootBase := filepath.Base(cleanRoot)
	modDirs := make(map[string]bool)
	err := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return nil
		}
		rel, rErr := filepath.Rel(cleanRoot, p)
		if rErr != nil {
			return nil
		}
		rel = normalizeLayoutRel(rel)
		if isEmptyOrRootRel(rel) {
			return nil
		}
		if d.IsDir() {
			if isSkippedLayoutDir(rel) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			modDirs[path.Dir(rel)] = true
		}
		return nil
	})
	if err != nil {
		return nil
	}
	hasRootMod := modDirs["."]
	dirs := make([]string, 0, len(modDirs))
	for dir := range modDirs {
		if hasDuplicateAdjacentSegment(dir) || (hasRootMod && dir != "." && dir == rootBase) {
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	signals := make([]protocol.HighLevelSignal, 0, len(dirs))
	for _, dir := range dirs {
		goModRel := path.Join(dir, "go.mod")
		signals = append(signals, protocol.HighLevelSignal{
			SignalID:        protocol.SigArchNestedModuleLayout,
			Domain:          protocol.DomainArchitecture,
			AdapterKind:     "go",
			File:            goModRel,
			SectionOrSymbol: "module:" + dir,
			LineStart:       1,
			LineEnd:         1,
			Severity:        "audit_required",
			Confidence:      "high",
			Snippet:         goModRel,
			Detail:          fmt.Sprintf("nested duplicate Go module directory detected at %q", goModRel),
			SuggestedAction: "Flatten the duplicated nested module directory so a single authoritative module root owns the source tree.",
		})
	}
	return signals
}

func analyzeMilestoneFileDrift(files []protocol.WorkspaceSourceFile) []protocol.HighLevelSignal {
	if len(files) == 0 {
		return nil
	}
	sorted := append([]protocol.WorkspaceSourceFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RelPath < sorted[j].RelPath })
	var signals []protocol.HighLevelSignal
	for _, f := range sorted {
		rel := normalizeLayoutRel(f.RelPath)
		if isEmptyOrRootRel(rel) || isSkippedLayoutDir(path.Dir(rel)) || analyzer.IsStandardTestFileName(rel) {
			continue
		}
		lang := ""
		switch {
		case isGoWorkspaceFile(f, rel):
			if isGeneratedGoLayoutFile(rel, f.Content) {
				continue
			}
			lang = "go"
		case isPythonWorkspaceFile(f, rel):
			lang = "python"
		default:
			continue
		}
		base := path.Base(rel)
		if !milestoneFilenameRe.MatchString(base) {
			continue
		}
		signals = append(signals, protocol.HighLevelSignal{
			SignalID:        protocol.SigArchMilestoneFileDrift,
			Domain:          protocol.DomainArchitecture,
			AdapterKind:     lang,
			File:            rel,
			SectionOrSymbol: "file:" + base,
			LineStart:       1,
			LineEnd:         1,
			Severity:        "advisory",
			Confidence:      "high",
			Snippet:         rel,
			Detail:          fmt.Sprintf("source file %q uses a milestone/phase-numbered filename token instead of a capability-oriented name", rel),
			SuggestedAction: "Rename the file to reflect its cohesive domain capability rather than an implementation batch or phase.",
		})
	}
	return signals
}

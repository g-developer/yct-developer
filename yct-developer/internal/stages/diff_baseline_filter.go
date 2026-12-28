package stages

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func sanitizedGitEnv() []string {
	base := os.Environ()
	env := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "GIT_OPTIONAL_LOCKS=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_OPTIONAL_LOCKS=0")
}

func gitShowFileBytes(ctx context.Context, root, ref, rel string) ([]byte, bool) {
	if root == "" || rel == "" {
		return nil, false
	}
	if ref == "" {
		ref = "HEAD"
	}
	gCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gCtx, "git", "--no-optional-locks", "-C", root, "show", ref+":"+filepath.ToSlash(rel))
	cmd.Env = sanitizedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	return out, true
}

// gitHeadPathAbsent proves absence without reading the blob. A failed blob read
// (for example, a missing object) is not evidence that a file is new.
func gitHeadPathAbsent(ctx context.Context, root, rel string) bool {
	gCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gCtx, "git", "--no-optional-locks", "--literal-pathspecs", "-C", root,
		"ls-tree", "--full-tree", "-z", "HEAD", "--", rel)
	cmd.Env = sanitizedGitEnv()
	out, err := cmd.Output()
	if err == nil {
		return len(out) == 0
	}
	return analyzer.GitHeadIsUnborn(ctx, root)
}

func parseGitPorcelainPath(line string) string {
	if len(line) < 4 {
		return ""
	}
	pathPart := strings.TrimSpace(line[3:])
	if idx := strings.LastIndex(pathPart, " -> "); idx >= 0 {
		pathPart = strings.TrimSpace(pathPart[idx+4:])
	}
	pathPart = strings.Trim(pathPart, `"`)
	return filepath.ToSlash(strings.TrimPrefix(pathPart, "./"))
}

func gitDirtyRelPaths(ctx context.Context, root string) []string {
	if root == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return nil
	}
	gCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gCtx, "git", "--no-optional-locks", "-C", root, "status", "--porcelain")
	cmd.Env = sanitizedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var res []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\n") {
		if pathPart := parseGitPorcelainPath(line); pathPart != "" {
			res = append(res, pathPart)
		}
	}
	return res
}

type sessionScopeState struct {
	PlanID     string   `json:"plan_id,omitempty"`
	ExtraFiles []string `json:"extra_files,omitempty"`
}

func readSessionScopeRaw(path, legacyPath string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil && os.IsNotExist(err) && filepath.Clean(legacyPath) != filepath.Clean(path) {
		raw, err = os.ReadFile(legacyPath)
	}
	return raw, err
}

func loadSessionScopeSeen(path, legacyPath, planID string) map[string]bool {
	seen := make(map[string]bool)
	raw, err := readSessionScopeRaw(path, legacyPath)
	if err != nil {
		return seen
	}
	var state sessionScopeState
	if json.Unmarshal(raw, &state) == nil && state.PlanID == planID {
		for _, f := range state.ExtraFiles {
			if f != "" {
				seen[f] = true
			}
		}
	}
	return seen
}

func updateSessionScopeExtra(root, sessionID, planID string, currentExtra []string, readOnly bool) []string {
	slug := safeSessionSlug(sessionID)
	if slug == "" {
		slug = "default"
	}
	path := filepath.Join(policy.RuntimeStateDir(root), "sessions", "scope-"+slug+".json")
	legacyPath := filepath.Join(root, ".yct-dev", "sessions", "scope-"+slug+".json")
	seen := loadSessionScopeSeen(path, legacyPath, planID)
	for _, f := range currentExtra {
		if f != "" {
			seen[f] = true
		}
	}
	merged := make([]string, 0, len(seen))
	for f := range seen {
		merged = append(merged, f)
	}
	sort.Strings(merged)
	if !readOnly && len(merged) > 0 {
		if b, err := json.MarshalIndent(sessionScopeState{PlanID: planID, ExtraFiles: merged}, "", "  "); err == nil && os.MkdirAll(filepath.Dir(path), 0o755) == nil {
			if writeErr := writeAtomicFile(path, b); writeErr != nil {
				return merged
			}
		}
	}
	return merged
}

type diffScopeMode string

const (
	diffScopeHunk         diffScopeMode = "hunk"
	diffScopeWholeChanged diffScopeMode = "whole_changed"
	diffScopeAuditAll     diffScopeMode = "audit_all"
	diffScopeNoGit        diffScopeMode = "no_git"
)

func resolveDiffScopeMode(opts PostOptions, isGitRepo bool) diffScopeMode {
	switch {
	case opts.AuditAll && !(opts.FailOnNewOnly && isGitRepo):
		return diffScopeAuditAll
	case !isGitRepo:
		return diffScopeNoGit
	case opts.DeepReview:
		return diffScopeWholeChanged
	default:
		return diffScopeHunk
	}
}

type diffTargetSpec struct {
	absRoot  string
	fullPath string
	relPath  string
	lang     string // "go" | "other"
	src      []byte
	baseSrc  []byte
}

type lazyBaselineCache struct {
	matcher     *baselineMatcher
	goBase      *analyzer.FileAnalysis
	baseChecked bool
	goChecked   bool
}

type fileDiffBaselineFilterInput struct {
	scopeMode     diffScopeMode
	isGo          bool
	absRoot       string
	fullPath      string
	relPath       string
	src           []byte
	baseSrc       []byte
	rt            policy.RuntimeConfig
	clf           *analyzer.RepoFileClassifier
	fileHunkLines map[int]bool
}

// fileDiffBaselineFilter unifies diff-hunk & HEAD-baseline classification across Go and non-Go files.
type fileDiffBaselineFilter struct {
	mode          diffScopeMode
	target        diffTargetSpec
	rt            policy.RuntimeConfig
	clf           *analyzer.RepoFileClassifier
	fileHunkLines map[int]bool
	spans         []funcSpan
	touchedFuncs  map[string]bool
	cache         lazyBaselineCache
}

func newFileDiffBaselineFilter(in fileDiffBaselineFilterInput) *fileDiffBaselineFilter {
	mode := in.scopeMode
	if mode == "" {
		mode = diffScopeHunk
	}
	lang := "other"
	if in.isGo {
		lang = "go"
	}
	f := &fileDiffBaselineFilter{
		mode: mode,
		target: diffTargetSpec{
			absRoot:  in.absRoot,
			fullPath: in.fullPath,
			relPath:  in.relPath,
			lang:     lang,
			src:      in.src,
			baseSrc:  in.baseSrc,
		},
		rt:            in.rt,
		clf:           in.clf,
		fileHunkLines: in.fileHunkLines,
	}
	if lang == "go" && mode == diffScopeHunk && len(in.fileHunkLines) > 0 {
		f.spans = parseGoFuncSpans(in.src)
		f.touchedFuncs = touchedFunctionSet(f.spans, in.fileHunkLines)
	}
	return f
}

func (bf *fileDiffBaselineFilter) ensureMatcher() *baselineMatcher {
	if bf.cache.baseChecked || bf.mode == diffScopeNoGit || len(bf.target.baseSrc) == 0 {
		return bf.cache.matcher
	}
	bf.cache.baseChecked = true
	if bf.target.lang == "go" {
		if baseFA := bf.goBaseAnalysis(); baseFA != nil {
			bf.cache.matcher = newBaselineMatcher(bf.target.baseSrc, bf.target.src, baseFA.Findings)
		}
		return bf.cache.matcher
	}
	baseCls := analyzer.FileClassification{File: bf.target.relPath, Classification: analyzer.FileClassFirstParty}
	if bf.clf != nil {
		baseCls = bf.clf.ClassifyFile(bf.target.relPath, bf.target.baseSrc)
	}
	var baseFindings []analyzer.Finding
	if strings.HasSuffix(strings.ToLower(bf.target.relPath), ".sql") {
		baseFindings = append(baseFindings, analyzer.AnalyzeSQLDDL(bf.target.relPath, bf.target.baseSrc)...)
	}
	baseFA, bErr := analyzer.AnalyzeNonGoFileWithClassification(bf.target.fullPath, bf.target.baseSrc, baseCls)
	if bErr == nil {
		baseFindings = append(baseFindings, baseFA.Findings...)
	}
	if bErr == nil || len(baseFindings) > 0 {
		bf.cache.matcher = newBaselineMatcher(bf.target.baseSrc, bf.target.src, baseFindings)
	}
	return bf.cache.matcher
}

func (bf *fileDiffBaselineFilter) goBaseAnalysis() *analyzer.FileAnalysis {
	if !bf.cache.goChecked && bf.mode != diffScopeNoGit && len(bf.target.baseSrc) > 0 {
		bf.cache.goChecked = true
		if baseFA, err := analyzer.AnalyzeGoFileInRepo(bf.target.absRoot, bf.target.fullPath, bf.target.baseSrc, bf.rt); err == nil {
			bf.cache.goBase = &baseFA
		}
	}
	return bf.cache.goBase
}

func (bf *fileDiffBaselineFilter) isInTouchedGoFunc(f analyzer.Finding) bool {
	if bf.touchedFuncs[f.Symbol] {
		return true
	}
	for _, sp := range bf.spans {
		if f.Line >= sp.StartLine && f.Line <= sp.EndLine && (bf.touchedFuncs[sp.Name] || bf.touchedFuncs[sp.ShortName]) {
			return true
		}
	}
	return false
}

func (bf *fileDiffBaselineFilter) isWholeFileScope() bool {
	return bf.mode == diffScopeAuditAll || bf.mode == diffScopeWholeChanged || len(bf.fileHunkLines) == 0 || bf.fileHunkLines[0]
}

// isBaseline returns true when a finding is pre-existing outside changed diff hunks.
func (bf *fileDiffBaselineFilter) isBaseline(f analyzer.Finding) bool {
	if f.RuleID == policy.RuleDependencyLayerRisk || bf.isWholeFileScope() {
		return false
	}
	if f.Line <= 0 || f.Symbol == "deep_js_nesting" {
		if m := bf.ensureMatcher(); m != nil {
			return m.matchAndConsume(f)
		}
		return false
	}
	if bf.fileHunkLines[f.Line] {
		return false
	}
	if bf.target.lang == "go" && !bf.isInTouchedGoFunc(f) {
		return true
	}
	if m := bf.ensureMatcher(); m != nil {
		return m.matchAndConsume(f)
	}
	return bf.target.lang != "go"
}

func primaryLocationTouched(primaryRel string, line int, changedSet map[string]bool, diffLines map[string]map[int]bool) bool {
	if !changedSet[primaryRel] || line <= 0 {
		return false
	}
	h := diffLines[primaryRel]
	return len(h) == 0 || h[0] || h[line]
}

// reanchorFindingByRelated binds a multi-location finding (e.g. god_struct_srp) to a touched/added
// related location (method/field) when its primary declaration line sits outside the git diff hunk.
func reanchorFindingByRelated(
	absRoot string,
	f analyzer.Finding,
	primaryRel string,
	changedSet map[string]bool,
	diffLines map[string]map[int]bool,
) (outRel string, outLine int, matchedRelated bool) {
	outRel, outLine = primaryRel, f.Line
	if len(f.RelatedLocations) == 0 || primaryLocationTouched(primaryRel, f.Line, changedSet, diffLines) {
		return outRel, outLine, false
	}
	for _, rl := range f.RelatedLocations {
		rlRel := normalizeRelPath(absRoot, rl.File)
		if rlRel == "" || !changedSet[rlRel] {
			continue
		}
		h := diffLines[rlRel]
		if len(h) == 0 || h[0] || (rl.Line > 0 && h[rl.Line]) {
			outRel = rlRel
			if rl.Line > 0 {
				outLine = rl.Line
			}
			matchedRelated = true
		}
	}
	return outRel, outLine, matchedRelated
}

// reanchorFindingInChangedLines re-anchors a multi-location finding in hook mode when a newly added
// method/field in changedAfter expands an existing type whose declaration line is untouched.
func reanchorFindingInChangedLines(absRoot string, f analyzer.Finding, activeRel string, changedAfter map[int]bool) (int, bool) {
	if len(f.RelatedLocations) == 0 || len(changedAfter) == 0 {
		return f.Line, false
	}
	if f.Line > 0 && changedAfter[f.Line] {
		return f.Line, false
	}
	matchedLine := f.Line
	matched := false
	for _, rl := range f.RelatedLocations {
		rlRel := normalizeRelPath(absRoot, rl.File)
		if rlRel == activeRel && rl.Line > 0 && changedAfter[rl.Line] {
			matchedLine = rl.Line
			matched = true
		}
	}
	return matchedLine, matched
}

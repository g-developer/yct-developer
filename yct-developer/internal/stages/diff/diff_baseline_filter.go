// Package diff provides line-level diff, git baseline filtering, and freeze-gate verification.
package diff

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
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

// GitShowFileBytes reads the contents of rel at git ref inside root.
func GitShowFileBytes(ctx context.Context, root, ref, rel string) ([]byte, bool) {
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

// GitHeadPathAbsent proves absence without reading the blob. A failed blob read
// (for example, a missing object) is not evidence that a file is new.
func GitHeadPathAbsent(ctx context.Context, root, rel string) bool {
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

// GitDirtyRelPaths returns repository-relative dirty paths reported by git status --porcelain.
func GitDirtyRelPaths(ctx context.Context, root string) []string {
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

// UpdateSessionScopeExtra merges and persists out-of-plan dirty files seen for the active session.
func UpdateSessionScopeExtra(root, sessionID, planID string, currentExtra []string, readOnly bool) []string {
	slug := contracts.SafeSessionSlug(sessionID)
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
			if writeErr := contracts.WriteAtomicFile(path, b); writeErr != nil {
				return merged
			}
		}
	}
	return merged
}

// DiffScopeMode controls whether baseline filtering operates per hunk, whole changed file, full repo, or without git.
type DiffScopeMode string

const (
	DiffScopeHunk         DiffScopeMode = "hunk"
	DiffScopeWholeChanged DiffScopeMode = "whole_changed"
	DiffScopeAuditAll     DiffScopeMode = "audit_all"
	DiffScopeNoGit        DiffScopeMode = "no_git"
)

// ResolveDiffScopeMode determines the diff attribution mode from PostOptions and repository git presence.
func ResolveDiffScopeMode(opts contracts.PostOptions, isGitRepo bool) DiffScopeMode {
	switch {
	case opts.AuditAll && !(opts.FailOnNewOnly && isGitRepo):
		return DiffScopeAuditAll
	case !isGitRepo:
		return DiffScopeNoGit
	case opts.DeepReview:
		return DiffScopeWholeChanged
	default:
		return DiffScopeHunk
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
	matcher     *BaselineMatcher
	goBase      *analyzer.FileAnalysis
	baseChecked bool
	goChecked   bool
}

// FileDiffBaselineFilterInput parameterizes NewFileDiffBaselineFilter.
type FileDiffBaselineFilterInput struct {
	ScopeMode     DiffScopeMode
	IsGo          bool
	AbsRoot       string
	FullPath      string
	RelPath       string
	Src           []byte
	BaseSrc       []byte
	Rt            policy.RuntimeConfig
	Clf           *analyzer.RepoFileClassifier
	FileHunkLines map[int]bool
}

// FileDiffBaselineFilter unifies diff-hunk & HEAD-baseline classification across Go and non-Go files.
type FileDiffBaselineFilter struct {
	mode          DiffScopeMode
	target        diffTargetSpec
	rt            policy.RuntimeConfig
	clf           *analyzer.RepoFileClassifier
	fileHunkLines map[int]bool
	spans         []FuncSpan
	touchedFuncs  map[string]bool
	cache         lazyBaselineCache
}

// NewFileDiffBaselineFilter constructs a baseline filter for one Go or non-Go file.
func NewFileDiffBaselineFilter(in FileDiffBaselineFilterInput) *FileDiffBaselineFilter {
	mode := in.ScopeMode
	if mode == "" {
		mode = DiffScopeHunk
	}
	lang := "other"
	if in.IsGo {
		lang = "go"
	}
	f := &FileDiffBaselineFilter{
		mode: mode,
		target: diffTargetSpec{
			absRoot:  in.AbsRoot,
			fullPath: in.FullPath,
			relPath:  in.RelPath,
			lang:     lang,
			src:      in.Src,
			baseSrc:  in.BaseSrc,
		},
		rt:            in.Rt,
		clf:           in.Clf,
		fileHunkLines: in.FileHunkLines,
	}
	if lang == "go" && mode == DiffScopeHunk && len(in.FileHunkLines) > 0 {
		f.spans = ParseGoFuncSpans(in.Src)
		f.touchedFuncs = TouchedFunctionSet(f.spans, in.FileHunkLines)
	}
	return f
}

func (bf *FileDiffBaselineFilter) ensureMatcher() *BaselineMatcher {
	if bf.cache.baseChecked || bf.mode == DiffScopeNoGit || len(bf.target.baseSrc) == 0 {
		return bf.cache.matcher
	}
	bf.cache.baseChecked = true
	if bf.target.lang == "go" {
		if baseFA := bf.GoBaseAnalysis(); baseFA != nil {
			bf.cache.matcher = NewBaselineMatcher(bf.target.baseSrc, bf.target.src, baseFA.Findings)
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
		bf.cache.matcher = NewBaselineMatcher(bf.target.baseSrc, bf.target.src, baseFindings)
	}
	return bf.cache.matcher
}

// GoBaseAnalysis lazily analyzes the baseline Go file bytes when available.
func (bf *FileDiffBaselineFilter) GoBaseAnalysis() *analyzer.FileAnalysis {
	if !bf.cache.goChecked && bf.mode != DiffScopeNoGit && len(bf.target.baseSrc) > 0 {
		bf.cache.goChecked = true
		if baseFA, err := analyzer.AnalyzeGoFileInRepo(bf.target.absRoot, bf.target.fullPath, bf.target.baseSrc, bf.rt); err == nil {
			bf.cache.goBase = &baseFA
		}
	}
	return bf.cache.goBase
}

func (bf *FileDiffBaselineFilter) isInTouchedGoFunc(f analyzer.Finding) bool {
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

func (bf *FileDiffBaselineFilter) isWholeFileScope() bool {
	return bf.mode == DiffScopeAuditAll || bf.mode == DiffScopeWholeChanged || len(bf.fileHunkLines) == 0 || bf.fileHunkLines[0]
}

// IsBaseline returns true when a finding is pre-existing outside changed diff hunks.
func (bf *FileDiffBaselineFilter) IsBaseline(f analyzer.Finding) bool {
	if f.RuleID == policy.RuleDependencyLayerRisk || bf.isWholeFileScope() {
		return false
	}
	if f.Line <= 0 || f.Symbol == "deep_js_nesting" {
		if m := bf.ensureMatcher(); m != nil {
			return m.MatchAndConsume(f)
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
		return m.MatchAndConsume(f)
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

// ReanchorFindingByRelated binds a multi-location finding (e.g. god_struct_srp) to a touched/added
// related location (method/field) when its primary declaration line sits outside the git diff hunk.
func ReanchorFindingByRelated(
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
		rlRel := contracts.NormalizeRelPath(absRoot, rl.File)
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

// ReanchorFindingInChangedLines re-anchors a multi-location finding in hook mode when a newly added
// method/field in changedAfter expands an existing type whose declaration line is untouched.
func ReanchorFindingInChangedLines(absRoot string, f analyzer.Finding, activeRel string, changedAfter map[int]bool) (int, bool) {
	if len(f.RelatedLocations) == 0 || len(changedAfter) == 0 {
		return f.Line, false
	}
	if f.Line > 0 && changedAfter[f.Line] {
		return f.Line, false
	}
	matchedLine := f.Line
	matched := false
	for _, rl := range f.RelatedLocations {
		rlRel := contracts.NormalizeRelPath(absRoot, rl.File)
		if rlRel == activeRel && rl.Line > 0 && changedAfter[rl.Line] {
			matchedLine = rl.Line
			matched = true
		}
	}
	return matchedLine, matched
}

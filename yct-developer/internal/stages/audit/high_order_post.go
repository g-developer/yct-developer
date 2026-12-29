package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
)

// RunPostHighOrder executes high-order architecture/layout/concurrency checks without explicit git line diffs.
func RunPostHighOrder(ctx context.Context, rep *contracts.GateReport, pol policy.Policy, opts contracts.PostOptions, changed []string, classifier *analyzer.RepoFileClassifier) {
	RunPostHighOrderWithDiff(ctx, rep, pol, opts, changed, PostHighOrderDiff{}, classifier)
}

func resolvePostHighOrderPackages(root string, pkgs, changed []string) []string {
	if len(pkgs) == 0 || len(changed) == 0 {
		return pkgs
	}
	changedDirs := make([]string, 0, len(changed))
	seenDirs := make(map[string]bool, len(changed))
	for _, cf := range changed {
		dir := filepath.ToSlash(filepath.Dir(cf))
		if !seenDirs[dir] {
			seenDirs[dir] = true
			changedDirs = append(changedDirs, dir)
		}
	}
	resolved := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		resolved = append(resolved, resolveSingleHighOrderPkg(root, pkg, seenDirs, changedDirs))
	}
	return resolved
}

func resolveSingleHighOrderPkg(root, pkg string, seenDirs map[string]bool, changedDirs []string) string {
	trimmed := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pkg)), "./")
	if trimmed == "" || trimmed == "." || contracts.DirExists(root, strings.TrimSuffix(trimmed, "/...")) {
		return pkg
	}
	if seenDirs[trimmed] {
		return "./" + trimmed
	}
	for _, dir := range changedDirs {
		if strings.HasSuffix(dir, "/"+trimmed) {
			return "./" + dir
		}
	}
	return pkg
}

// PostHighOrderDiff captures git diff line maps and rename metadata for high-order attribution.
type PostHighOrderDiff struct {
	Lines        map[string]map[int]bool
	DeletedAfter map[string]map[int]bool
	Untracked    map[string]bool
	RenamedFrom  map[string]string
	GitScoped    bool
	Err          error
}

func (d PostHighOrderDiff) wholeFileChanged(file string) bool {
	return d.Untracked[file] || MovedAcrossPackageDirs(d.RenamedFrom[file], file)
}

func (d PostHighOrderDiff) touchesFileEvidence(file string, start, end int) bool {
	return d.wholeFileChanged(file) || lineSpanTouchesDiff(start, end, d.Lines[file]) ||
		(end > start && lineSpanTouchesDiff(start, end-1, d.DeletedAfter[file]))
}

func reanchorGoImportCycle(signal *crosslang.HighLevelSignal, scope *crosslang.HighOrderScope, d PostHighOrderDiff) bool {
	hasDiffInfo := len(d.Lines) > 0 || len(d.Untracked) > 0 || len(d.RenamedFrom) > 0
	var anchor crosslang.GoImportSite
	for _, site := range signal.GoImportCycle {
		var selected bool
		if d.GitScoped || hasDiffInfo {
			file := filepath.ToSlash(filepath.Clean(site.File))
			selected = d.wholeFileChanged(file) || lineSpanTouchesDiff(site.Line, site.EndLine, d.Lines[file])
		} else {
			selected = scope.IncludesFile(site.File)
		}
		if selected && (anchor.File == "" || site.File < anchor.File || (site.File == anchor.File && site.Line < anchor.Line)) {
			anchor = site
		}
	}
	if anchor.File == "" {
		return !d.GitScoped && scope.IncludesFile(signal.File)
	}
	signal.File, signal.LineStart, signal.LineEnd, signal.Snippet = anchor.File, anchor.Line, anchor.EndLine, anchor.Snippet
	return true
}

func collectRelevantHighOrderSignals(scope *crosslang.HighOrderScope, workspace []crosslang.HighLevelSignal, d PostHighOrderDiff) []crosslang.HighLevelSignal {
	var relevant []crosslang.HighLevelSignal
	repl := strings.NewReplacer("<->", " ", "->", " ", ":", " ", "(", " ", ")", " ", "[", " ", "]", " ", ",", " ", "\"", " ")
	for _, signal := range workspace {
		if len(signal.GoImportCycle) > 0 {
			if reanchorGoImportCycle(&signal, scope, d) {
				relevant = append(relevant, signal)
			}
		} else if isHighOrderSignalRelevant(scope, signal, repl) {
			relevant = append(relevant, signal)
		}
	}
	return relevant
}

var highOrderSignalRelevanceRegistry = map[string]func(*crosslang.HighOrderScope, crosslang.HighLevelSignal, *strings.Replacer) bool{
	crosslang.SigConcLockOrderInversion: func(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, _ *strings.Replacer) bool {
		return signal.GoLockOrderCycle.TouchesFile(scope.IncludesFile)
	},
	crosslang.SigArchPackageFileBloat: func(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, _ *strings.Replacer) bool {
		return scope.IncludesPackage(filepath.ToSlash(filepath.Dir(signal.File)))
	},
	crosslang.SigArchNestedModuleLayout: func(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, _ *strings.Replacer) bool {
		return scope.IncludesPackage(filepath.ToSlash(filepath.Dir(signal.File)))
	},
	crosslang.SigArchCrossLayerCoupling: func(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, repl *strings.Replacer) bool {
		for _, node := range strings.Fields(repl.Replace(signal.SectionOrSymbol + " " + signal.Detail)) {
			if scope.IntersectsDirectory(node) {
				return true
			}
		}
		return false
	},
}

func isHighOrderSignalRelevant(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, repl *strings.Replacer) bool {
	if scope.IncludesFile(signal.File) {
		return true
	}
	if fn, ok := highOrderSignalRelevanceRegistry[signal.SignalID]; ok {
		return fn(scope, signal, repl)
	}
	return false
}

// PostHighOrderScopeInput parameterizes RunPostHighOrderWithScope.
type PostHighOrderScopeInput struct {
	Rep        *contracts.GateReport
	Pol        policy.Policy
	Opts       contracts.PostOptions
	Changed    []string
	ChangedSet map[string]bool
	IsGitRepo  bool
	Untracked  map[string]bool
	DiffLines  map[string]map[int]bool
	Diff       PostHighOrderDiff
	Classifier *analyzer.RepoFileClassifier
}

// RunPostHighOrderWithDiff runs Post-Flight high-order checks using a PostHighOrderDiff.
func RunPostHighOrderWithDiff(ctx context.Context, rep *contracts.GateReport, pol policy.Policy, opts contracts.PostOptions, changed []string, d PostHighOrderDiff, classifier *analyzer.RepoFileClassifier) {
	RunPostHighOrderWithScope(ctx, PostHighOrderScopeInput{
		Rep: rep, Pol: pol, Opts: opts, Changed: changed,
		Untracked: d.Untracked, DiffLines: d.Lines, Diff: d, Classifier: classifier,
	})
}

func normalizePostHighOrderInput(in *PostHighOrderScopeInput) {
	if in.DiffLines == nil {
		in.DiffLines = in.Diff.Lines
	}
	if in.Untracked == nil {
		in.Untracked = in.Diff.Untracked
	}
}

func observeScopedHighOrderFiles(
	ctx context.Context,
	root string,
	scope *crosslang.HighOrderScope,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	d PostHighOrderDiff,
	deepReview bool,
) ([]crosslang.HighOrderIssue, []crosslang.HighOrderGap) {
	var issues []crosslang.HighOrderIssue
	var gaps []crosslang.HighOrderGap
	for _, file := range files {
		if !scope.IncludesFile(file.RelPath) {
			continue
		}
		var found []crosslang.HighOrderIssue
		var missing []crosslang.HighOrderGap
		if deepReview {
			_, _, found, missing = crosslang.ObserveDeepPostHighOrderFile(ctx, root, file.RelPath, file.Content, index)
		} else {
			_, _, found, missing = crosslang.ObservePostHighOrderFile(ctx, root, file.RelPath, file.Content, index)
		}
		if d.GitScoped && inFlightLangRegistry[file.LangKind].filterCrossLayerByEdit {
			found = slices.DeleteFunc(found, func(iss crosslang.HighOrderIssue) bool {
				return inFlightEditScopedIssueIDs[iss.ID] && !d.touchesFileEvidence(file.RelPath, iss.Line, iss.EndLine)
			})
		}
		issues = append(issues, found...)
		gaps = append(gaps, missing...)
	}
	return issues, gaps
}

// RunPostHighOrderWithScope executes Post-Flight high-order workspace and file observations.
func RunPostHighOrderWithScope(ctx context.Context, in PostHighOrderScopeInput) {
	normalizePostHighOrderInput(&in)
	rep, pol, opts, changed, untracked, diffLines, d, classifier := in.Rep, in.Pol, in.Opts, in.Changed, in.Untracked, in.DiffLines, in.Diff, in.Classifier
	if !opts.AuditAll && len(changed) == 0 && len(opts.Packages) == 0 {
		contracts.SetCheck(rep, "high_order_design", "skipped", "no target files or packages")
		return
	}
	enforce := pol.EffectiveStrict(opts.Strict) || pol.Runtime.EffectiveStopMode() == "enforce"
	pkgs := resolvePostHighOrderPackages(rep.Root, opts.Packages, changed)
	scope := crosslang.NewHighOrderScope(opts.AuditAll, changed, pkgs)
	files, allGaps, nonRuntimeDirs := scope.CollectWorkspaceDetailed(ctx, rep.Root, classifier)
	gaps := scope.CoverageGapsWithNonRuntimeDirs(files, allGaps, nonRuntimeDirs)
	if d.Err != nil {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: fmt.Sprintf("无法读取架构审查的 Git 行差异：%v", d.Err)})
	}
	index := crosslang.BuildTableOwnershipIndexFromFiles(files)
	index.RepoScoped = index.RepoScoped && len(allGaps) == 0
	projectFn := crosslang.ProjectPostHighOrderIssues
	if opts.DeepReview {
		projectFn = crosslang.ProjectDeepHighOrderIssues
	}
	issues, fileGaps := observeScopedHighOrderFiles(ctx, rep.Root, &scope, files, index, d, opts.DeepReview)
	gaps = append(gaps, fileGaps...)
	workspace, workspaceGaps, err := scope.ObserveWorkspace(ctx, rep.Root, files)
	gaps = append(gaps, workspaceGaps...)
	if err != nil {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: err.Error()})
	}
	relevant := collectRelevantHighOrderSignals(&scope, workspace, d)
	issues = append(issues, projectFn(relevant)...)
	if opts.AuditAll && opts.FailOnNewOnly && in.IsGitRepo {
		diffIssues, baselineIssues, diffGaps, baselineGaps := partitionPostHighOrderByDiff(ctx, rep.Root, in, files, index, issues, gaps)
		appendHighOrderIssues(rep, pol, diffIssues, diffGaps, enforce)
		emitBaselineHighOrderItems(rep, pol, baselineIssues, baselineGaps)
		return
	}
	issues = FilterPostHighOrderIssuesByDiffWithScope(issues, opts.AuditAll, opts.DeepReview, files, untracked, diffLines)
	issues = suppressBaselineGodFiles(ctx, rep.Root, opts, files, index, issues)
	issues = suppressBaselineLayoutDrift(ctx, rep.Root, in, issues)
	appendHighOrderIssues(rep, pol, issues, gaps, enforce)
}

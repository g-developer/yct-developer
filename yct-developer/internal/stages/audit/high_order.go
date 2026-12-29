// Package audit implements high-order architecture/layout/concurrency audits and dependent transaction-caller checks.
package audit

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
)

func highOrderIssueKey(f crosslang.HighOrderIssue) string {
	return f.ID + "|" + f.File + "|" + strconv.Itoa(f.Line) + "|" + f.Detail
}

var highOrderInFlightStrictRules = map[string]bool{
	crosslang.SigArchGodFile:         true,
	crosslang.SigArchBooleanOptions:  true,
	crosslang.SigArchStatefulClosure: true,
	crosslang.SigArchTransportSQL:    true,
}

func resolveHighOrderSeverity(repStage policy.Stage, pol policy.Policy, finding crosslang.HighOrderIssue, enforce bool) (policy.Severity, bool) {
	force := enforce
	if repStage == policy.StageInFlight && highOrderInFlightStrictRules[finding.ID] {
		force = pol.EffectiveStrict(false) || pol.Runtime.EffectiveStopMode() == "enforce"
	}
	sev := policy.SeverityAuditRequired
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case string(policy.SeverityAdvisory):
		sev = policy.SeverityAdvisory
		force = false
	case string(policy.SeverityBlock):
		sev = policy.SeverityBlock
	}
	return sev, force
}

func appendSingleHighOrderFinding(rep *contracts.GateReport, pol policy.Policy, finding crosslang.HighOrderIssue, enforce bool, seen map[string]bool) (bool, bool) {
	// In/Post already evaluated GodStruct with configured thresholds, changed lines, and waivers.
	if finding.ID == crosslang.SigArchGodStruct {
		return false, false
	}
	k := highOrderIssueKey(finding)
	if seen[k] {
		return false, false
	}
	seen[k] = true
	sev, force := resolveHighOrderSeverity(rep.Stage, pol, finding, enforce)
	sevMode := contracts.SeverityPreserveExact
	if force {
		sevMode = contracts.SeverityForceBlock
	}
	prefix := "MUST_FIX"
	if sev == policy.SeverityAdvisory {
		prefix = "ADVISORY"
	}
	rep.HighOrderIssues = append(rep.HighOrderIssues, finding)
	contracts.AppendIssue(rep, pol, contracts.Issue{
		RuleID:       finding.ID,
		Stage:        rep.Stage,
		Scope:        "diff",
		File:         finding.File,
		Line:         finding.Line,
		Severity:     sev,
		SeverityMode: sevMode,
		ReasonCode:   "high_order_design",
		Message:      prefix + " [" + finding.ID + "] " + finding.Detail + " Action: " + finding.Action,
	})
	return force || sev == policy.SeverityBlock, sev == policy.SeverityAuditRequired
}

func appendHighOrderIssues(rep *contracts.GateReport, pol policy.Policy, issues []crosslang.HighOrderIssue, gaps []crosslang.HighOrderGap, enforce bool) {
	hasBlocking := rep.Checks["high_order_design"].Status == "block"
	hasAudit := rep.Checks["high_order_design"].Status == "audit_required"
	seen := make(map[string]bool, len(rep.HighOrderIssues)+len(issues))
	for _, existing := range rep.HighOrderIssues {
		seen[highOrderIssueKey(existing)] = true
		if existing.Severity == string(policy.SeverityBlock) {
			hasBlocking = true
		} else if existing.Severity != string(policy.SeverityAdvisory) {
			hasAudit = true
		}
	}
	for _, finding := range issues {
		blk, aud := appendSingleHighOrderFinding(rep, pol, finding, enforce, seen)
		hasBlocking = hasBlocking || blk
		hasAudit = hasAudit || aud
	}
	for _, gap := range gaps {
		rep.HighOrderGaps = append(rep.HighOrderGaps, gap)
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			Scope:        "diff",
			File:         gap.File,
			Severity:     policy.SeverityAuditRequired,
			SeverityMode: contracts.ForceBlockMode(enforce),
			ReasonCode:   "high_order_analysis_incomplete",
			Message:      "高阶分析覆盖不完整：" + gap.Reason,
		})
	}
	updateHighOrderCheckStatus(rep, len(gaps), hasBlocking, hasAudit)
}

func updateHighOrderCheckStatus(rep *contracts.GateReport, gapCount int, hasBlocking, hasAudit bool) {
	if gapCount > 0 {
		contracts.SetCheck(rep, "high_order_design", "degraded", fmt.Sprintf("issues=%d coverage_gaps=%d", len(rep.HighOrderIssues), len(rep.HighOrderGaps)))
		return
	}
	if len(rep.HighOrderIssues) == 0 {
		contracts.SetCheck(rep, "high_order_design", "pass", "shared native observation completed")
		return
	}
	status := "advisory"
	if hasBlocking {
		status = "block"
	} else if hasAudit {
		status = "audit_required"
	}
	contracts.SetCheck(rep, "high_order_design", status, fmt.Sprintf("issues=%d", len(rep.HighOrderIssues)))
}

func repositoryTableOwnership(s *contracts.InFlightRunState) *crosslang.TableOwnershipIndex {
	if s.Muts.TableOwnership == nil {
		s.Muts.TableOwnership = crosslang.BuildTableOwnershipIndexFromOverlay(s.Env.AbsRoot, s.Muts.OverlayFiles, s.Muts.FinalDeleted)
	}
	return s.Muts.TableOwnership
}

// MovedAcrossPackageDirs reports whether oldPath and newPath belong to different directories.
func MovedAcrossPackageDirs(oldPath, newPath string) bool {
	return oldPath != "" && filepath.Dir(oldPath) != filepath.Dir(newPath)
}

func highOrderIssueTouchesSpan(iss crosslang.HighOrderIssue, touches func(int, int) bool) bool {
	if iss.Line <= 0 {
		return false
	}
	if touches(iss.Line, iss.EndLine) {
		return true
	}
	for _, ln := range iss.Lines {
		if touches(ln, ln) {
			return true
		}
	}
	return false
}

func highOrderIssuesToFindings(issues []crosslang.HighOrderIssue) []analyzer.Finding {
	out := make([]analyzer.Finding, 0, len(issues))
	for _, iss := range issues {
		out = append(out, analyzer.Finding{
			RuleID:  iss.ID,
			File:    iss.File,
			Line:    iss.Line,
			Message: iss.Detail,
		})
	}
	return out
}

func classifyInHighOrderIssues(
	s *contracts.InFlightRunState,
	file, lang string,
	src, baseline []byte,
	issues []crosslang.HighOrderIssue,
	changed map[int]bool,
	touches func(int, int) bool,
) (diffIssues, baselineIssues []crosslang.HighOrderIssue) {
	if len(issues) == 0 {
		return nil, nil
	}
	baseIndex := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{{RelPath: file, LangKind: lang, Content: baseline}})
	baseIndex.RepoScoped = false
	_, _, baseIssues, _ := crosslang.ObserveHighOrderFile(s.Env.Ctx, s.Env.AbsRoot, file, baseline, baseIndex)
	matcher := diff.NewBaselineMatcher(baseline, src, highOrderIssuesToFindings(baseIssues))
	baseHasGodFile := false
	for _, bi := range baseIssues {
		if bi.ID == crosslang.SigArchGodFile {
			baseHasGodFile = true
			break
		}
	}
	nonGrowingGod := bytes.Count(src, []byte{'\n'}) <= bytes.Count(baseline, []byte{'\n'})

	var goSpans []diff.FuncSpan
	var goTouchedFuncs map[string]bool
	if lang == "go" {
		goSpans = diff.ParseGoFuncSpans(src)
		goTouchedFuncs = diff.TouchedFunctionSet(goSpans, changed)
	}

	for _, iss := range issues {
		if lang == "go" && iss.ID == crosslang.SigArchCrossLayerCoupling {
			diffIssues = append(diffIssues, iss)
			continue
		}
		if iss.ID == crosslang.SigArchGodFile {
			if baseHasGodFile && nonGrowingGod {
				baselineIssues = append(baselineIssues, iss)
			} else {
				diffIssues = append(diffIssues, iss)
			}
			continue
		}
		if iss.Line > 0 && highOrderIssueTouchesSpan(iss, touches) {
			diffIssues = append(diffIssues, iss)
			continue
		}
		if lang == "go" && iss.Line > 0 && spanSliceOverlaps(goSpans, goTouchedFuncs, iss.Line, max(iss.EndLine, iss.Line)) {
			diffIssues = append(diffIssues, iss)
			continue
		}
		f := analyzer.Finding{RuleID: iss.ID, File: iss.File, Line: iss.Line, Message: iss.Detail}
		if iss.Line <= 0 && !matcher.MatchAndConsume(f) {
			diffIssues = append(diffIssues, iss)
			continue
		}
		_ = matcher.MatchAndConsume(f)
		baselineIssues = append(baselineIssues, iss)
	}
	return diffIssues, baselineIssues
}

// RunInHighOrder runs high-order checks on a single in-flight file mutation and separates diff vs baseline findings.
func RunInHighOrder(s *contracts.InFlightRunState, file string, src, baseline []byte, baseState contracts.MutationBaseState, moved bool) {
	lang := crosslang.AdapterLanguageForFile(file, src)
	index := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{{RelPath: file, LangKind: lang, Content: src}})
	index.RepoScoped = false
	var changed map[int]bool
	var untouched map[int]int
	touches := func(start, end int) bool {
		if moved || baseState != contracts.MutationBasePresent {
			return true
		}
		if changed == nil {
			changed, untouched = diff.ComputeLineDiff(baseline, src)
		}
		if lineSpanTouchesDiff(start, end, changed) {
			return true
		}
		// A gap between surviving lines inside the span is a deletion in the evidence.
		for ln := start; ln < end; ln++ {
			if before := untouched[ln]; before > 0 && untouched[ln+1] > before+1 {
				return true
			}
		}
		return false
	}
	if lang == "go" {
		index.LimitWritesToEdit(touches, func() *crosslang.TableOwnershipIndex {
			return repositoryTableOwnership(s)
		})
	}
	_, _, issues, gaps := crosslang.ObserveHighOrderFile(s.Env.Ctx, s.Env.AbsRoot, file, src, index)
	if lang == "go" {
		baselineMissing := false
		issues = slices.DeleteFunc(issues, func(iss crosslang.HighOrderIssue) bool {
			if iss.ID != crosslang.SigArchCrossLayerCoupling {
				return false
			}
			if !moved && baseState == contracts.MutationBaseUnavailable {
				baselineMissing = true
				return true
			}
			return !touches(iss.Line, iss.EndLine)
		})
		if baselineMissing {
			gaps = append(gaps, crosslang.HighOrderGap{File: file, Reason: "无法读取 Go 跨层证据的基线，也无法确认该文件为新增"})
		}
	}
	diffIssues := issues
	var baselineIssues []crosslang.HighOrderIssue
	if baseState == contracts.MutationBasePresent && !moved && len(issues) > 0 {
		if changed == nil {
			changed, untouched = diff.ComputeLineDiff(baseline, src)
		}
		diffIssues, baselineIssues = classifyInHighOrderIssues(s, file, lang, src, baseline, issues, changed, touches)
	}
	appendHighOrderIssues(s.Env.Rep, s.Env.Pol, diffIssues, gaps, true)
	for _, iss := range baselineIssues {
		if iss.ID == crosslang.SigArchGodStruct {
			continue
		}
		s.EmitUnique(contracts.Issue{
			RuleID:     iss.ID,
			Stage:      policy.StageInFlight,
			Severity:   policy.SeverityAdvisory,
			Scope:      "baseline",
			File:       file,
			Line:       iss.Line,
			ReasonCode: "high_order_design",
			Message:    "[baseline] [" + iss.ID + "] " + iss.Detail,
			Waived:     true,
			WaiveNote:  "pre-existing baseline finding in untouched lines",
		})
	}
}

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

func isHighOrderSignalRelevant(scope *crosslang.HighOrderScope, signal crosslang.HighLevelSignal, repl *strings.Replacer) bool {
	if scope.IncludesFile(signal.File) {
		return true
	}
	if signal.SignalID == crosslang.SigConcLockOrderInversion {
		return signal.GoLockOrderCycle.TouchesFile(scope.IncludesFile)
	}
	if signal.SignalID == crosslang.SigArchPackageFileBloat || signal.SignalID == crosslang.SigArchNestedModuleLayout {
		return scope.IncludesPackage(filepath.ToSlash(filepath.Dir(signal.File)))
	}
	if signal.SignalID == crosslang.SigArchCrossLayerCoupling {
		for _, node := range strings.Fields(repl.Replace(signal.SectionOrSymbol + " " + signal.Detail)) {
			if scope.IntersectsDirectory(node) {
				return true
			}
		}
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
		if d.GitScoped && file.LangKind == "go" {
			found = slices.DeleteFunc(found, func(iss crosslang.HighOrderIssue) bool {
				return iss.ID == crosslang.SigArchCrossLayerCoupling && !d.touchesFileEvidence(file.RelPath, iss.Line, iss.EndLine)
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

func collectNonGrowingGodMap(
	ctx context.Context,
	root string,
	opts contracts.PostOptions,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	issues []crosslang.HighOrderIssue,
) map[string]map[string]bool {
	baseRef := strings.TrimSpace(opts.BaseRef)
	if baseRef == "" {
		baseRef = "HEAD"
	}
	currByRel := make(map[string][]byte, len(files))
	for _, f := range files {
		currByRel[filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))] = f.Content
	}
	baseMatched := make(map[string]map[string]bool)
	for _, iss := range issues {
		if iss.ID != crosslang.SigArchGodFile && iss.ID != crosslang.SigArchGodStruct {
			continue
		}
		rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
		if _, checked := baseMatched[rel]; checked {
			continue
		}
		currSrc, okCurr := currByRel[rel]
		if !okCurr {
			baseMatched[rel] = nil
			continue
		}
		baseMatched[rel] = baseNonGrowingGodIssueIDs(ctx, root, baseRef, rel, currSrc, index)
	}
	return baseMatched
}

func partitionPostHighOrderByDiff(
	ctx context.Context,
	root string,
	in PostHighOrderScopeInput,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	issues []crosslang.HighOrderIssue,
	gaps []crosslang.HighOrderGap,
) (diffIssues, baselineIssues []crosslang.HighOrderIssue, diffGaps, baselineGaps []crosslang.HighOrderGap) {
	changedSet := in.ChangedSet
	if changedSet == nil {
		changedSet = make(map[string]bool, len(in.Changed))
		for _, cf := range in.Changed {
			changedSet[filepath.ToSlash(strings.TrimPrefix(cf, "./"))] = true
		}
	}
	changedPkgDirs := make(map[string]bool, len(changedSet))
	for cf := range changedSet {
		changedPkgDirs[contracts.PackageDirForFile(cf)] = true
	}
	for uf, ok := range in.Untracked {
		if ok {
			changedPkgDirs[contracts.PackageDirForFile(uf)] = true
		}
	}
	noChanges := len(in.Changed) == 0 && len(in.Untracked) == 0
	var funcCache *goTouchedFuncCache
	var nonGrowingGod map[string]map[string]bool
	if !noChanges {
		if !in.Opts.DeepReview {
			funcCache = buildGoTouchedFuncCache(files)
		}
		nonGrowingGod = collectNonGrowingGodMap(ctx, root, in.Opts, files, index, issues)
	}
	for _, iss := range issues {
		if noChanges {
			baselineIssues = append(baselineIssues, iss)
			continue
		}
		if isAuditFailOnNewDiffHighOrderIssue(ctx, root, iss, in, changedSet, changedPkgDirs, funcCache, nonGrowingGod) {
			diffIssues = append(diffIssues, iss)
		} else {
			baselineIssues = append(baselineIssues, iss)
		}
	}
	for _, gap := range gaps {
		relGap := contracts.NormalizeRelPath(root, gap.File)
		if gap.File == "." || changedSet[relGap] || in.Untracked[relGap] {
			diffGaps = append(diffGaps, gap)
		} else {
			baselineGaps = append(baselineGaps, gap)
		}
	}
	return diffIssues, baselineIssues, diffGaps, baselineGaps
}

func isAuditFailOnNewDiffHighOrderIssue(
	ctx context.Context,
	root string,
	iss crosslang.HighOrderIssue,
	in PostHighOrderScopeInput,
	changedSet, changedPkgDirs map[string]bool,
	funcCache *goTouchedFuncCache,
	nonGrowingGod map[string]map[string]bool,
) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
	if iss.ID == crosslang.SigArchCrossLayerCoupling {
		return changedSet[rel] && (in.Diff.touchesFileEvidence(rel, iss.Line, iss.EndLine) || len(in.DiffLines[rel]) == 0)
	}
	if iss.ID == crosslang.SigArchGodFile || iss.ID == crosslang.SigArchGodStruct {
		hasDiff := len(in.DiffLines[rel]) > 0 || in.Untracked[rel]
		return hasDiff && !nonGrowingGod[rel][iss.ID]
	}
	baseRef := effectiveBaseRef(in.Opts.BaseRef)
	if iss.ID == crosslang.SigArchPackageFileBloat {
		return changedPkgDirs[contracts.PackageDirForFile(rel)] && pkgGainedGoSourceFileInDiff(ctx, root, baseRef, contracts.PackageDirForFile(rel), in)
	}
	if iss.ID == crosslang.SigArchMilestoneFileDrift {
		return shouldAdmitDiffHighOrderIssue(iss, in.Opts.DeepReview, in.Untracked, in.DiffLines, funcCache) &&
			isNewlyIntroducedFileInDiff(ctx, root, baseRef, rel, in)
	}
	if highOrderDiffScopeRegistry[iss.ID] == diffScopePkgWide {
		return changedPkgDirs[contracts.PackageDirForFile(rel)]
	}
	return shouldAdmitDiffHighOrderIssue(iss, in.Opts.DeepReview, in.Untracked, in.DiffLines, funcCache)
}

func emitBaselineHighOrderItems(rep *contracts.GateReport, pol policy.Policy, baselineIssues []crosslang.HighOrderIssue, baselineGaps []crosslang.HighOrderGap) {
	seen := make(map[string]bool, len(baselineIssues))
	for _, iss := range baselineIssues {
		if iss.ID == crosslang.SigArchGodStruct {
			continue
		}
		k := highOrderIssueKey(iss)
		if seen[k] {
			continue
		}
		seen[k] = true
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       iss.ID,
			Stage:        rep.Stage,
			File:         iss.File,
			Line:         iss.Line,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: contracts.SeverityPreserveExact,
			Scope:        "baseline",
			ReasonCode:   "high_order_design",
			Message:      "[baseline] [" + iss.ID + "] " + iss.Detail,
			Waived:       true,
			WaiveNote:    "pre-existing repo baseline finding",
		})
	}
	for _, gap := range baselineGaps {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			File:         gap.File,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: contracts.SeverityPreserveExact,
			Scope:        "baseline",
			ReasonCode:   "high_order_analysis_incomplete",
			Message:      "[baseline] 高阶分析覆盖不完整：" + gap.Reason,
			Waived:       true,
			WaiveNote:    "pre-existing repo baseline coverage gap",
		})
	}
}

func suppressBaselineGodFiles(
	ctx context.Context,
	root string,
	opts contracts.PostOptions,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	issues []crosslang.HighOrderIssue,
) []crosslang.HighOrderIssue {
	if opts.AuditAll {
		return issues
	}
	baseRef := strings.TrimSpace(opts.BaseRef)
	if baseRef == "" {
		baseRef = "HEAD"
	}
	currByRel := make(map[string][]byte, len(files))
	for _, f := range files {
		currByRel[filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))] = f.Content
	}
	baseMatched := make(map[string]map[string]bool)
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		if iss.ID != crosslang.SigArchGodFile && iss.ID != crosslang.SigArchGodStruct {
			out = append(out, iss)
			continue
		}
		rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
		currSrc, okCurr := currByRel[rel]
		if !okCurr {
			out = append(out, iss)
			continue
		}
		seenIDs, checked := baseMatched[rel]
		if !checked {
			seenIDs = baseNonGrowingGodIssueIDs(ctx, root, baseRef, rel, currSrc, index)
			baseMatched[rel] = seenIDs
		}
		if seenIDs[iss.ID] {
			continue
		}
		out = append(out, iss)
	}
	return out
}

func baseNonGrowingGodIssueIDs(
	ctx context.Context,
	root, baseRef, rel string,
	currSrc []byte,
	index *crosslang.TableOwnershipIndex,
) map[string]bool {
	baseBytes, ok := diff.GitShowFileBytes(ctx, root, baseRef, rel)
	if !ok || bytes.Count(currSrc, []byte{'\n'}) > bytes.Count(baseBytes, []byte{'\n'}) {
		return nil
	}
	_, _, baseIssues, _ := crosslang.ObservePostHighOrderFile(ctx, root, rel, baseBytes, index)
	matched := make(map[string]bool, len(baseIssues))
	for _, bi := range baseIssues {
		if bi.ID == crosslang.SigArchGodFile || bi.ID == crosslang.SigArchGodStruct {
			matched[bi.ID] = true
		}
	}
	return matched
}

func effectiveBaseRef(baseRef string) string {
	trimmed := strings.TrimSpace(baseRef)
	if trimmed == "" {
		return "HEAD"
	}
	return trimmed
}

func isNewlyIntroducedFileInDiff(ctx context.Context, root, baseRef, rel string, in PostHighOrderScopeInput) bool {
	if !in.IsGitRepo {
		return true
	}
	if in.Untracked[rel] {
		return true
	}
	if oldRel := in.Diff.RenamedFrom[rel]; oldRel != "" && oldRel != rel {
		return true
	}
	_, existsAtBase := diff.GitShowFileBytes(ctx, root, baseRef, rel)
	return !existsAtBase
}

func pkgGainedGoSourceFileInDiff(ctx context.Context, root, baseRef, pkgDir string, in PostHighOrderScopeInput) bool {
	if !in.IsGitRepo {
		return true
	}
	checked := make(map[string]bool)
	checkCandidate := func(raw string) bool {
		rel := filepath.ToSlash(strings.TrimPrefix(raw, "./"))
		if checked[rel] || contracts.PackageDirForFile(rel) != pkgDir {
			return false
		}
		checked[rel] = true
		low := strings.ToLower(rel)
		if !strings.HasSuffix(low, ".go") || strings.HasSuffix(low, "_test.go") {
			return false
		}
		if in.Untracked[rel] || MovedAcrossPackageDirs(in.Diff.RenamedFrom[rel], rel) {
			return true
		}
		_, existsAtBase := diff.GitShowFileBytes(ctx, root, baseRef, rel)
		return !existsAtBase
	}
	for _, cf := range in.Changed {
		if checkCandidate(cf) {
			return true
		}
	}
	for uf, ok := range in.Untracked {
		if ok && checkCandidate(uf) {
			return true
		}
	}
	return false
}

func suppressBaselineLayoutDrift(ctx context.Context, root string, in PostHighOrderScopeInput, issues []crosslang.HighOrderIssue) []crosslang.HighOrderIssue {
	if in.Opts.AuditAll || !in.IsGitRepo || len(issues) == 0 {
		return issues
	}
	baseRef := effectiveBaseRef(in.Opts.BaseRef)
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
		switch iss.ID {
		case crosslang.SigArchMilestoneFileDrift:
			if !isNewlyIntroducedFileInDiff(ctx, root, baseRef, rel, in) {
				continue
			}
		case crosslang.SigArchPackageFileBloat:
			if !pkgGainedGoSourceFileInDiff(ctx, root, baseRef, contracts.PackageDirForFile(rel), in) {
				continue
			}
		}
		out = append(out, iss)
	}
	return out
}

func lineSpanTouchesDiff(start, end int, hunk map[int]bool) bool {
	if hunk[0] {
		return true
	}
	for ln := start; ln <= max(start, end); ln++ {
		if hunk[ln] {
			return true
		}
	}
	return false
}

func highOrderIssueTouchesDiff(iss crosslang.HighOrderIssue, hunk map[int]bool) bool {
	if iss.Line <= 0 || lineSpanTouchesDiff(iss.Line, iss.EndLine, hunk) {
		return true
	}
	for _, ln := range iss.Lines {
		if hunk[ln] {
			return true
		}
	}
	return false
}

// FilterPostHighOrderIssuesByDiff filters high-order issues against diffLines when auditAll is false.
func FilterPostHighOrderIssuesByDiff(issues []crosslang.HighOrderIssue, auditAll bool, diffLines map[string]map[int]bool) []crosslang.HighOrderIssue {
	return FilterPostHighOrderIssuesByDiffWithUntracked(issues, auditAll, nil, diffLines)
}

// FilterPostHighOrderIssuesByDiffWithUntracked filters high-order issues while admitting untracked files.
func FilterPostHighOrderIssuesByDiffWithUntracked(issues []crosslang.HighOrderIssue, auditAll bool, untracked map[string]bool, diffLines map[string]map[int]bool) []crosslang.HighOrderIssue {
	return FilterPostHighOrderIssuesByDiffWithScope(issues, auditAll, false, nil, untracked, diffLines)
}

type goTouchedFuncCache struct {
	spansByRel map[string][]diff.FuncSpan
	touched    map[string]map[string]bool
}

func (c *goTouchedFuncCache) issueInTouchedFunc(iss crosslang.HighOrderIssue, rel string, hunk map[int]bool) bool {
	if c == nil || !strings.HasSuffix(rel, ".go") || iss.Line <= 0 || len(hunk) == 0 {
		return false
	}
	spans, ok := c.spansByRel[rel]
	if !ok {
		return false
	}
	tFuncs, cached := c.touched[rel]
	if !cached {
		tFuncs = diff.TouchedFunctionSet(spans, hunk)
		c.touched[rel] = tFuncs
	}
	return spanSliceOverlaps(spans, tFuncs, iss.Line, max(iss.EndLine, iss.Line))
}

func spanSliceOverlaps(spans []diff.FuncSpan, tFuncs map[string]bool, startLine, endLine int) bool {
	for _, sp := range spans {
		if (tFuncs[sp.Name] || tFuncs[sp.ShortName]) && startLine <= sp.EndLine && endLine >= sp.StartLine {
			return true
		}
	}
	return false
}

func buildGoTouchedFuncCache(files []crosslang.WorkspaceSourceFile) *goTouchedFuncCache {
	if len(files) == 0 {
		return nil
	}
	c := &goTouchedFuncCache{
		spansByRel: make(map[string][]diff.FuncSpan, len(files)),
		touched:    make(map[string]map[string]bool, len(files)),
	}
	for _, f := range files {
		rel := filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))
		if strings.HasSuffix(rel, ".go") && len(f.Content) > 0 {
			c.spansByRel[rel] = diff.ParseGoFuncSpans(f.Content)
		}
	}
	return c
}

type highOrderDiffScope uint8

const (
	diffScopeDefaultHunk highOrderDiffScope = iota
	diffScopePkgWide
	diffScopeFileTouch
)

var highOrderDiffScopeRegistry = map[string]highOrderDiffScope{
	crosslang.SigArchCrossLayerCoupling: diffScopePkgWide,
	crosslang.SigConcLockOrderInversion: diffScopePkgWide,
	crosslang.SigArchPackageFileBloat:   diffScopePkgWide,
	crosslang.SigArchNestedModuleLayout: diffScopePkgWide,
	crosslang.SigArchGodFile:            diffScopeFileTouch,
	crosslang.SigArchGodStruct:          diffScopeFileTouch,
	crosslang.SigArchExcessiveFanOut:    diffScopeFileTouch,
	crosslang.SigArchInterfaceBloat:     diffScopeFileTouch,
	crosslang.SigArchMilestoneFileDrift: diffScopeFileTouch,
}

func shouldAdmitDiffHighOrderIssue(
	iss crosslang.HighOrderIssue,
	deepReview bool,
	untracked map[string]bool,
	diffLines map[string]map[int]bool,
	funcCache *goTouchedFuncCache,
) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
	hunk, hasDiff := diffLines[rel]
	switch highOrderDiffScopeRegistry[iss.ID] {
	case diffScopePkgWide:
		return true
	case diffScopeFileTouch:
		return hasDiff || untracked[rel]
	}
	if untracked[rel] {
		return true
	}
	if !hasDiff {
		return false
	}
	return deepReview || highOrderIssueTouchesDiff(iss, hunk) || funcCache.issueInTouchedFunc(iss, rel, hunk)
}

// FilterPostHighOrderIssuesByDiffWithScope filters high-order issues using scope rules and Go function span overlap.
func FilterPostHighOrderIssuesByDiffWithScope(
	issues []crosslang.HighOrderIssue,
	auditAll, deepReview bool,
	files []crosslang.WorkspaceSourceFile,
	untracked map[string]bool,
	diffLines map[string]map[int]bool,
) []crosslang.HighOrderIssue {
	if auditAll || len(diffLines) == 0 {
		return issues
	}
	var funcCache *goTouchedFuncCache
	if !deepReview {
		funcCache = buildGoTouchedFuncCache(files)
	}
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		if shouldAdmitDiffHighOrderIssue(iss, deepReview, untracked, diffLines, funcCache) {
			out = append(out, iss)
		}
	}
	return out
}

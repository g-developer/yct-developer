package stages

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

func appendSingleHighOrderFinding(rep *GateReport, pol policy.Policy, finding crosslang.HighOrderIssue, enforce bool, seen map[string]bool) (bool, bool) {
	// In/Post 已按配置阈值、变更行和豁免检查同一个结构体，避免重复或覆盖其结论。
	if finding.ID == crosslang.SigArchGodStruct {
		return false, false
	}
	k := highOrderIssueKey(finding)
	if seen[k] {
		return false, false
	}
	seen[k] = true
	sev, force := resolveHighOrderSeverity(rep.Stage, pol, finding, enforce)
	sevMode := SeverityPreserveExact
	if force {
		sevMode = SeverityForceBlock
	}
	prefix := "MUST_FIX"
	if sev == policy.SeverityAdvisory {
		prefix = "ADVISORY"
	}
	rep.HighOrderIssues = append(rep.HighOrderIssues, finding)
	appendIssue(rep, pol, Issue{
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

func appendHighOrderIssues(rep *GateReport, pol policy.Policy, issues []crosslang.HighOrderIssue, gaps []crosslang.HighOrderGap, enforce bool) {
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
		appendIssue(rep, pol, Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			Scope:        "diff",
			File:         gap.File,
			Severity:     policy.SeverityAuditRequired,
			SeverityMode: forceBlockMode(enforce),
			ReasonCode:   "high_order_analysis_incomplete",
			Message:      "高阶分析覆盖不完整：" + gap.Reason,
		})
	}
	updateHighOrderCheckStatus(rep, len(gaps), hasBlocking, hasAudit)
}

func updateHighOrderCheckStatus(rep *GateReport, gapCount int, hasBlocking, hasAudit bool) {
	if gapCount > 0 {
		setCheck(rep, "high_order_design", "degraded", fmt.Sprintf("issues=%d coverage_gaps=%d", len(rep.HighOrderIssues), len(rep.HighOrderGaps)))
		return
	}
	if len(rep.HighOrderIssues) == 0 {
		setCheck(rep, "high_order_design", "pass", "shared native observation completed")
		return
	}
	status := "advisory"
	if hasBlocking {
		status = "block"
	} else if hasAudit {
		status = "audit_required"
	}
	setCheck(rep, "high_order_design", status, fmt.Sprintf("issues=%d", len(rep.HighOrderIssues)))
}

func (s *inFlightRunState) repositoryTableOwnership() *crosslang.TableOwnershipIndex {
	if s.muts.tableOwnership == nil {
		s.muts.tableOwnership = crosslang.BuildTableOwnershipIndexFromOverlay(s.env.absRoot, s.muts.overlayFiles, s.muts.finalDeleted)
	}
	return s.muts.tableOwnership
}

func movedAcrossPackageDirs(oldPath, newPath string) bool {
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

func (s *inFlightRunState) classifyInHighOrderIssues(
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
	_, _, baseIssues, _ := crosslang.ObserveHighOrderFile(s.env.ctx, s.env.absRoot, file, baseline, baseIndex)
	matcher := newBaselineMatcher(baseline, src, highOrderIssuesToFindings(baseIssues))
	baseHasGodFile := false
	for _, bi := range baseIssues {
		if bi.ID == crosslang.SigArchGodFile {
			baseHasGodFile = true
			break
		}
	}
	nonGrowingGod := bytes.Count(src, []byte{'\n'}) <= bytes.Count(baseline, []byte{'\n'})

	var goSpans []funcSpan
	var goTouchedFuncs map[string]bool
	if lang == "go" {
		goSpans = parseGoFuncSpans(src)
		goTouchedFuncs = touchedFunctionSet(goSpans, changed)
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
		if iss.Line <= 0 && !matcher.matchAndConsume(f) {
			diffIssues = append(diffIssues, iss)
			continue
		}
		_ = matcher.matchAndConsume(f)
		baselineIssues = append(baselineIssues, iss)
	}
	return diffIssues, baselineIssues
}

func (s *inFlightRunState) runInHighOrder(file string, src, baseline []byte, baseState mutationBaseState, moved bool) {
	lang := crosslang.AdapterLanguageForFile(file, src)
	index := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{{RelPath: file, LangKind: lang, Content: src}})
	index.RepoScoped = false
	var changed map[int]bool
	var untouched map[int]int
	touches := func(start, end int) bool {
		if moved || baseState != mutationBasePresent {
			return true
		}
		if changed == nil {
			changed, untouched = computeLineDiff(baseline, src)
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
		index.LimitWritesToEdit(touches, s.repositoryTableOwnership)
	}
	_, _, issues, gaps := crosslang.ObserveHighOrderFile(s.env.ctx, s.env.absRoot, file, src, index)
	if lang == "go" {
		baselineMissing := false
		issues = slices.DeleteFunc(issues, func(iss crosslang.HighOrderIssue) bool {
			if iss.ID != crosslang.SigArchCrossLayerCoupling {
				return false
			}
			if !moved && baseState == mutationBaseUnavailable {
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
	if baseState == mutationBasePresent && !moved && len(issues) > 0 {
		if changed == nil {
			changed, untouched = computeLineDiff(baseline, src)
		}
		diffIssues, baselineIssues = s.classifyInHighOrderIssues(file, lang, src, baseline, issues, changed, touches)
	}
	appendHighOrderIssues(s.env.rep, s.env.pol, diffIssues, gaps, true)
	for _, iss := range baselineIssues {
		if iss.ID == crosslang.SigArchGodStruct {
			continue
		}
		s.emitUnique(Issue{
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

func runPostHighOrder(ctx context.Context, rep *GateReport, pol policy.Policy, opts PostOptions, changed []string, classifier *analyzer.RepoFileClassifier) {
	runPostHighOrderWithDiff(ctx, rep, pol, opts, changed, postHighOrderDiff{}, classifier)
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
	if trimmed == "" || trimmed == "." || dirExists(root, strings.TrimSuffix(trimmed, "/...")) {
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

type postHighOrderDiff struct {
	lines        map[string]map[int]bool
	deletedAfter map[string]map[int]bool
	untracked    map[string]bool
	renamedFrom  map[string]string
	gitScoped    bool
	err          error
}

func (d postHighOrderDiff) wholeFileChanged(file string) bool {
	return d.untracked[file] || movedAcrossPackageDirs(d.renamedFrom[file], file)
}

func (d postHighOrderDiff) touchesFileEvidence(file string, start, end int) bool {
	return d.wholeFileChanged(file) || lineSpanTouchesDiff(start, end, d.lines[file]) ||
		(end > start && lineSpanTouchesDiff(start, end-1, d.deletedAfter[file]))
}

func reanchorGoImportCycle(signal *crosslang.HighLevelSignal, scope *crosslang.HighOrderScope, diff postHighOrderDiff) bool {
	hasDiffInfo := len(diff.lines) > 0 || len(diff.untracked) > 0 || len(diff.renamedFrom) > 0
	var anchor crosslang.GoImportSite
	for _, site := range signal.GoImportCycle {
		var selected bool
		if diff.gitScoped || hasDiffInfo {
			file := filepath.ToSlash(filepath.Clean(site.File))
			selected = diff.wholeFileChanged(file) || lineSpanTouchesDiff(site.Line, site.EndLine, diff.lines[file])
		} else {
			selected = scope.IncludesFile(site.File)
		}
		if selected && (anchor.File == "" || site.File < anchor.File || (site.File == anchor.File && site.Line < anchor.Line)) {
			anchor = site
		}
	}
	if anchor.File == "" {
		return !diff.gitScoped && scope.IncludesFile(signal.File)
	}
	signal.File, signal.LineStart, signal.LineEnd, signal.Snippet = anchor.File, anchor.Line, anchor.EndLine, anchor.Snippet
	return true
}

func collectRelevantHighOrderSignals(scope *crosslang.HighOrderScope, workspace []crosslang.HighLevelSignal, diff postHighOrderDiff) []crosslang.HighLevelSignal {
	var relevant []crosslang.HighLevelSignal
	repl := strings.NewReplacer("<->", " ", "->", " ", ":", " ", "(", " ", ")", " ", "[", " ", "]", " ", ",", " ", "\"", " ")
	for _, signal := range workspace {
		if len(signal.GoImportCycle) > 0 {
			if reanchorGoImportCycle(&signal, scope, diff) {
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

type postHighOrderScopeInput struct {
	rep        *GateReport
	pol        policy.Policy
	opts       PostOptions
	changed    []string
	changedSet map[string]bool
	isGitRepo  bool
	untracked  map[string]bool
	diffLines  map[string]map[int]bool
	diff       postHighOrderDiff
	classifier *analyzer.RepoFileClassifier
}

func runPostHighOrderWithDiff(ctx context.Context, rep *GateReport, pol policy.Policy, opts PostOptions, changed []string, diff postHighOrderDiff, classifier *analyzer.RepoFileClassifier) {
	runPostHighOrderWithScope(ctx, postHighOrderScopeInput{
		rep: rep, pol: pol, opts: opts, changed: changed,
		untracked: diff.untracked, diffLines: diff.lines, diff: diff, classifier: classifier,
	})
}

func normalizePostHighOrderInput(in *postHighOrderScopeInput) {
	if in.diffLines == nil {
		in.diffLines = in.diff.lines
	}
	if in.untracked == nil {
		in.untracked = in.diff.untracked
	}
}

func observeScopedHighOrderFiles(
	ctx context.Context,
	root string,
	scope *crosslang.HighOrderScope,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	diff postHighOrderDiff,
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
		if diff.gitScoped && file.LangKind == "go" {
			found = slices.DeleteFunc(found, func(iss crosslang.HighOrderIssue) bool {
				return iss.ID == crosslang.SigArchCrossLayerCoupling && !diff.touchesFileEvidence(file.RelPath, iss.Line, iss.EndLine)
			})
		}
		issues = append(issues, found...)
		gaps = append(gaps, missing...)
	}
	return issues, gaps
}

func runPostHighOrderWithScope(ctx context.Context, in postHighOrderScopeInput) {
	normalizePostHighOrderInput(&in)
	rep, pol, opts, changed, untracked, diffLines, diff, classifier := in.rep, in.pol, in.opts, in.changed, in.untracked, in.diffLines, in.diff, in.classifier
	if !opts.AuditAll && len(changed) == 0 && len(opts.Packages) == 0 {
		setCheck(rep, "high_order_design", "skipped", "no target files or packages")
		return
	}
	enforce := pol.EffectiveStrict(opts.Strict) || pol.Runtime.EffectiveStopMode() == "enforce"
	pkgs := resolvePostHighOrderPackages(rep.Root, opts.Packages, changed)
	scope := crosslang.NewHighOrderScope(opts.AuditAll, changed, pkgs)
	files, allGaps, nonRuntimeDirs := scope.CollectWorkspaceDetailed(ctx, rep.Root, classifier)
	gaps := scope.CoverageGapsWithNonRuntimeDirs(files, allGaps, nonRuntimeDirs)
	if diff.err != nil {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: fmt.Sprintf("无法读取架构审查的 Git 行差异：%v", diff.err)})
	}
	index := crosslang.BuildTableOwnershipIndexFromFiles(files)
	index.RepoScoped = index.RepoScoped && len(allGaps) == 0
	projectFn := crosslang.ProjectPostHighOrderIssues
	if opts.DeepReview {
		projectFn = crosslang.ProjectDeepHighOrderIssues
	}
	issues, fileGaps := observeScopedHighOrderFiles(ctx, rep.Root, &scope, files, index, diff, opts.DeepReview)
	gaps = append(gaps, fileGaps...)
	workspace, workspaceGaps, err := scope.ObserveWorkspace(ctx, rep.Root, files)
	gaps = append(gaps, workspaceGaps...)
	if err != nil {
		gaps = append(gaps, crosslang.HighOrderGap{File: ".", Reason: err.Error()})
	}
	relevant := collectRelevantHighOrderSignals(&scope, workspace, diff)
	issues = append(issues, projectFn(relevant)...)
	if opts.AuditAll && opts.FailOnNewOnly && in.isGitRepo {
		diffIssues, baselineIssues, diffGaps, baselineGaps := partitionPostHighOrderByDiff(ctx, rep.Root, in, files, index, issues, gaps)
		appendHighOrderIssues(rep, pol, diffIssues, diffGaps, enforce)
		emitBaselineHighOrderItems(rep, pol, baselineIssues, baselineGaps)
		return
	}
	issues = filterPostHighOrderIssuesByDiffWithScope(issues, opts.AuditAll, opts.DeepReview, files, untracked, diffLines)
	issues = suppressBaselineGodFiles(ctx, rep.Root, opts, files, index, issues)
	issues = suppressBaselineLayoutDrift(ctx, rep.Root, in, issues)
	appendHighOrderIssues(rep, pol, issues, gaps, enforce)
}

func collectNonGrowingGodMap(
	ctx context.Context,
	root string,
	opts PostOptions,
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
	in postHighOrderScopeInput,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	issues []crosslang.HighOrderIssue,
	gaps []crosslang.HighOrderGap,
) (diffIssues, baselineIssues []crosslang.HighOrderIssue, diffGaps, baselineGaps []crosslang.HighOrderGap) {
	changedSet := in.changedSet
	if changedSet == nil {
		changedSet = make(map[string]bool, len(in.changed))
		for _, cf := range in.changed {
			changedSet[filepath.ToSlash(strings.TrimPrefix(cf, "./"))] = true
		}
	}
	changedPkgDirs := make(map[string]bool, len(changedSet))
	for cf := range changedSet {
		changedPkgDirs[PackageDirForFile(cf)] = true
	}
	for uf, ok := range in.untracked {
		if ok {
			changedPkgDirs[PackageDirForFile(uf)] = true
		}
	}
	noChanges := len(in.changed) == 0 && len(in.untracked) == 0
	var funcCache *goTouchedFuncCache
	var nonGrowingGod map[string]map[string]bool
	if !noChanges {
		if !in.opts.DeepReview {
			funcCache = buildGoTouchedFuncCache(files)
		}
		nonGrowingGod = collectNonGrowingGodMap(ctx, root, in.opts, files, index, issues)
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
		relGap := normalizeRelPath(root, gap.File)
		if gap.File == "." || changedSet[relGap] || in.untracked[relGap] {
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
	in postHighOrderScopeInput,
	changedSet, changedPkgDirs map[string]bool,
	funcCache *goTouchedFuncCache,
	nonGrowingGod map[string]map[string]bool,
) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
	if iss.ID == crosslang.SigArchCrossLayerCoupling {
		return changedSet[rel] && (in.diff.touchesFileEvidence(rel, iss.Line, iss.EndLine) || len(in.diffLines[rel]) == 0)
	}
	if iss.ID == crosslang.SigArchGodFile || iss.ID == crosslang.SigArchGodStruct {
		hasDiff := len(in.diffLines[rel]) > 0 || in.untracked[rel]
		return hasDiff && !nonGrowingGod[rel][iss.ID]
	}
	baseRef := effectiveBaseRef(in.opts.BaseRef)
	if iss.ID == crosslang.SigArchPackageFileBloat {
		return changedPkgDirs[PackageDirForFile(rel)] && pkgGainedGoSourceFileInDiff(ctx, root, baseRef, PackageDirForFile(rel), in)
	}
	if iss.ID == crosslang.SigArchMilestoneFileDrift {
		return shouldAdmitDiffHighOrderIssue(iss, in.opts.DeepReview, in.untracked, in.diffLines, funcCache) &&
			isNewlyIntroducedFileInDiff(ctx, root, baseRef, rel, in)
	}
	if highOrderDiffScopeRegistry[iss.ID] == diffScopePkgWide {
		return changedPkgDirs[PackageDirForFile(rel)]
	}
	return shouldAdmitDiffHighOrderIssue(iss, in.opts.DeepReview, in.untracked, in.diffLines, funcCache)
}

func emitBaselineHighOrderItems(rep *GateReport, pol policy.Policy, baselineIssues []crosslang.HighOrderIssue, baselineGaps []crosslang.HighOrderGap) {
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
		appendIssue(rep, pol, Issue{
			RuleID:       iss.ID,
			Stage:        rep.Stage,
			File:         iss.File,
			Line:         iss.Line,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: SeverityPreserveExact,
			Scope:        "baseline",
			ReasonCode:   "high_order_design",
			Message:      "[baseline] [" + iss.ID + "] " + iss.Detail,
			Waived:       true,
			WaiveNote:    "pre-existing repo baseline finding",
		})
	}
	for _, gap := range baselineGaps {
		appendIssue(rep, pol, Issue{
			RuleID:       "high_order_analysis_incomplete",
			Stage:        rep.Stage,
			File:         gap.File,
			Severity:     policy.SeverityAdvisory,
			SeverityMode: SeverityPreserveExact,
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
	opts PostOptions,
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
	baseBytes, ok := gitShowFileBytes(ctx, root, baseRef, rel)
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

func isNewlyIntroducedFileInDiff(ctx context.Context, root, baseRef, rel string, in postHighOrderScopeInput) bool {
	if !in.isGitRepo {
		return true
	}
	if in.untracked[rel] {
		return true
	}
	if oldRel := in.diff.renamedFrom[rel]; oldRel != "" && oldRel != rel {
		return true
	}
	_, existsAtBase := gitShowFileBytes(ctx, root, baseRef, rel)
	return !existsAtBase
}

func pkgGainedGoSourceFileInDiff(ctx context.Context, root, baseRef, pkgDir string, in postHighOrderScopeInput) bool {
	if !in.isGitRepo {
		return true
	}
	checked := make(map[string]bool)
	checkCandidate := func(raw string) bool {
		rel := filepath.ToSlash(strings.TrimPrefix(raw, "./"))
		if checked[rel] || PackageDirForFile(rel) != pkgDir {
			return false
		}
		checked[rel] = true
		low := strings.ToLower(rel)
		if !strings.HasSuffix(low, ".go") || strings.HasSuffix(low, "_test.go") {
			return false
		}
		if in.untracked[rel] || movedAcrossPackageDirs(in.diff.renamedFrom[rel], rel) {
			return true
		}
		_, existsAtBase := gitShowFileBytes(ctx, root, baseRef, rel)
		return !existsAtBase
	}
	for _, cf := range in.changed {
		if checkCandidate(cf) {
			return true
		}
	}
	for uf, ok := range in.untracked {
		if ok && checkCandidate(uf) {
			return true
		}
	}
	return false
}

func suppressBaselineLayoutDrift(ctx context.Context, root string, in postHighOrderScopeInput, issues []crosslang.HighOrderIssue) []crosslang.HighOrderIssue {
	if in.opts.AuditAll || !in.isGitRepo || len(issues) == 0 {
		return issues
	}
	baseRef := effectiveBaseRef(in.opts.BaseRef)
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
		switch iss.ID {
		case crosslang.SigArchMilestoneFileDrift:
			if !isNewlyIntroducedFileInDiff(ctx, root, baseRef, rel, in) {
				continue
			}
		case crosslang.SigArchPackageFileBloat:
			if !pkgGainedGoSourceFileInDiff(ctx, root, baseRef, PackageDirForFile(rel), in) {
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

func filterPostHighOrderIssuesByDiff(issues []crosslang.HighOrderIssue, auditAll bool, diffLines map[string]map[int]bool) []crosslang.HighOrderIssue {
	return filterPostHighOrderIssuesByDiffWithUntracked(issues, auditAll, nil, diffLines)
}

func filterPostHighOrderIssuesByDiffWithUntracked(issues []crosslang.HighOrderIssue, auditAll bool, untracked map[string]bool, diffLines map[string]map[int]bool) []crosslang.HighOrderIssue {
	return filterPostHighOrderIssuesByDiffWithScope(issues, auditAll, false, nil, untracked, diffLines)
}

type goTouchedFuncCache struct {
	spansByRel map[string][]funcSpan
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
		tFuncs = touchedFunctionSet(spans, hunk)
		c.touched[rel] = tFuncs
	}
	return spanSliceOverlaps(spans, tFuncs, iss.Line, max(iss.EndLine, iss.Line))
}

func spanSliceOverlaps(spans []funcSpan, tFuncs map[string]bool, startLine, endLine int) bool {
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
		spansByRel: make(map[string][]funcSpan, len(files)),
		touched:    make(map[string]map[string]bool, len(files)),
	}
	for _, f := range files {
		rel := filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))
		if strings.HasSuffix(rel, ".go") && len(f.Content) > 0 {
			c.spansByRel[rel] = parseGoFuncSpans(f.Content)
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

func filterPostHighOrderIssuesByDiffWithScope(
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

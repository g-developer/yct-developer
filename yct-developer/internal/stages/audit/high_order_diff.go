package audit

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
)

var godGrowthRules = map[string]bool{
	crosslang.SigArchGodFile:   true,
	crosslang.SigArchGodStruct: true,
}

func collectNonGrowingGodMap(
	ctx context.Context,
	root string,
	opts contracts.PostOptions,
	files []crosslang.WorkspaceSourceFile,
	index *crosslang.TableOwnershipIndex,
	issues []crosslang.HighOrderIssue,
) map[string]map[string]bool {
	baseRef := effectiveBaseRef(opts.BaseRef)
	currByRel := make(map[string][]byte, len(files))
	for _, f := range files {
		currByRel[filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))] = f.Content
	}
	baseMatched := make(map[string]map[string]bool)
	for _, iss := range issues {
		if !godGrowthRules[iss.ID] {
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
	actx := auditNewDiffContext{
		ctx:            ctx,
		root:           root,
		in:             in,
		changedSet:     changedSet,
		changedPkgDirs: changedPkgDirs,
		funcCache:      funcCache,
		nonGrowingGod:  nonGrowingGod,
	}
	for _, iss := range issues {
		if noChanges {
			baselineIssues = append(baselineIssues, iss)
			continue
		}
		if isAuditFailOnNewDiffHighOrderIssue(actx, iss) {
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

type auditNewDiffContext struct {
	ctx            context.Context
	root           string
	in             PostHighOrderScopeInput
	changedSet     map[string]bool
	changedPkgDirs map[string]bool
	funcCache      *goTouchedFuncCache
	nonGrowingGod  map[string]map[string]bool
}

var auditNewDiffPolicyRegistry = map[string]func(auditNewDiffContext, crosslang.HighOrderIssue, string) bool{
	crosslang.SigArchCrossLayerCoupling: func(actx auditNewDiffContext, iss crosslang.HighOrderIssue, rel string) bool {
		return actx.changedSet[rel] && (actx.in.Diff.touchesFileEvidence(rel, iss.Line, iss.EndLine) || len(actx.in.DiffLines[rel]) == 0)
	},
	crosslang.SigArchGodFile:   auditNewDiffGodPolicy,
	crosslang.SigArchGodStruct: auditNewDiffGodPolicy,
	crosslang.SigArchPackageFileBloat: func(actx auditNewDiffContext, _ crosslang.HighOrderIssue, rel string) bool {
		pkgDir := contracts.PackageDirForFile(rel)
		return actx.changedPkgDirs[pkgDir] && pkgGainedGoSourceFileInDiff(actx.ctx, actx.root, effectiveBaseRef(actx.in.Opts.BaseRef), pkgDir, actx.in)
	},
	crosslang.SigArchMilestoneFileDrift: func(actx auditNewDiffContext, iss crosslang.HighOrderIssue, rel string) bool {
		return shouldAdmitDiffHighOrderIssue(iss, actx.in.Opts.DeepReview, actx.in.Untracked, actx.in.DiffLines, actx.funcCache) &&
			isNewlyIntroducedFileInDiff(actx.ctx, actx.root, effectiveBaseRef(actx.in.Opts.BaseRef), rel, actx.in)
	},
}

func auditNewDiffGodPolicy(actx auditNewDiffContext, iss crosslang.HighOrderIssue, rel string) bool {
	hasDiff := len(actx.in.DiffLines[rel]) > 0 || actx.in.Untracked[rel]
	return hasDiff && !actx.nonGrowingGod[rel][iss.ID]
}

func isAuditFailOnNewDiffHighOrderIssue(actx auditNewDiffContext, iss crosslang.HighOrderIssue) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
	if pred, ok := auditNewDiffPolicyRegistry[iss.ID]; ok {
		return pred(actx, iss, rel)
	}
	if highOrderDiffScopeRegistry[iss.ID] == diffScopePkgWide {
		return actx.changedPkgDirs[contracts.PackageDirForFile(rel)]
	}
	return shouldAdmitDiffHighOrderIssue(iss, actx.in.Opts.DeepReview, actx.in.Untracked, actx.in.DiffLines, actx.funcCache)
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
	baseRef := effectiveBaseRef(opts.BaseRef)
	currByRel := make(map[string][]byte, len(files))
	for _, f := range files {
		currByRel[filepath.ToSlash(strings.TrimPrefix(f.RelPath, "./"))] = f.Content
	}
	baseMatched := make(map[string]map[string]bool)
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		if !godGrowthRules[iss.ID] {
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
		if godGrowthRules[bi.ID] {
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

var baselineLayoutDriftValidators = map[string]func(context.Context, string, string, string, PostHighOrderScopeInput) bool{
	crosslang.SigArchMilestoneFileDrift: func(ctx context.Context, root, baseRef, rel string, in PostHighOrderScopeInput) bool {
		return isNewlyIntroducedFileInDiff(ctx, root, baseRef, rel, in)
	},
	crosslang.SigArchPackageFileBloat: func(ctx context.Context, root, baseRef, rel string, in PostHighOrderScopeInput) bool {
		return pkgGainedGoSourceFileInDiff(ctx, root, baseRef, contracts.PackageDirForFile(rel), in)
	},
}

func suppressBaselineLayoutDrift(ctx context.Context, root string, in PostHighOrderScopeInput, issues []crosslang.HighOrderIssue) []crosslang.HighOrderIssue {
	if in.Opts.AuditAll || !in.IsGitRepo || len(issues) == 0 {
		return issues
	}
	baseRef := effectiveBaseRef(in.Opts.BaseRef)
	out := make([]crosslang.HighOrderIssue, 0, len(issues))
	for _, iss := range issues {
		rel := filepath.ToSlash(strings.TrimPrefix(iss.File, "./"))
		if keepFn, ok := baselineLayoutDriftValidators[iss.ID]; ok && !keepFn(ctx, root, baseRef, rel, in) {
			continue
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

package audit

import (
	"bytes"
	"path/filepath"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
)

type inFlightLangPolicy struct {
	limitWritesToEdit       bool
	filterCrossLayerByEdit  bool
	alwaysDiffCrossLayer    bool
	supportsFuncSpanOverlap bool
}

var inFlightLangRegistry = map[string]inFlightLangPolicy{
	"go": {
		limitWritesToEdit:       true,
		filterCrossLayerByEdit:  true,
		alwaysDiffCrossLayer:    true,
		supportsFuncSpanOverlap: true,
	},
}

type inIssueClassifyPolicy uint8

const (
	inClassifyDefault inIssueClassifyPolicy = iota
	inClassifyForceDiffIfLangSupports
	inClassifyGodFileNonGrowing
)

var inIssueClassifyRegistry = map[string]inIssueClassifyPolicy{
	crosslang.SigArchCrossLayerCoupling: inClassifyForceDiffIfLangSupports,
	crosslang.SigArchGodFile:            inClassifyGodFileNonGrowing,
}

var inFlightEditScopedIssueIDs = map[string]bool{
	crosslang.SigArchCrossLayerCoupling: true,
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

type inHighOrderClassifyInput struct {
	s        *contracts.InFlightRunState
	file     string
	lang     string
	src      []byte
	baseline []byte
	issues   []crosslang.HighOrderIssue
	changed  map[int]bool
	touches  func(int, int) bool
}

type inHighOrderClassifier struct {
	langPolicy     inFlightLangPolicy
	matcher        *diff.BaselineMatcher
	baseHasGodFile bool
	nonGrowingGod  bool
	goSpans        []diff.FuncSpan
	goTouchedFuncs map[string]bool
	touches        func(int, int) bool
}

func (c *inHighOrderClassifier) isDiffIssue(iss crosslang.HighOrderIssue) bool {
	switch inIssueClassifyRegistry[iss.ID] {
	case inClassifyForceDiffIfLangSupports:
		if c.langPolicy.alwaysDiffCrossLayer {
			return true
		}
	case inClassifyGodFileNonGrowing:
		return !(c.baseHasGodFile && c.nonGrowingGod)
	}
	if iss.Line > 0 && highOrderIssueTouchesSpan(iss, c.touches) {
		return true
	}
	if c.langPolicy.supportsFuncSpanOverlap && iss.Line > 0 && spanSliceOverlaps(c.goSpans, c.goTouchedFuncs, iss.Line, max(iss.EndLine, iss.Line)) {
		return true
	}
	f := analyzer.Finding{RuleID: iss.ID, File: iss.File, Line: iss.Line, Message: iss.Detail}
	matched := c.matcher.MatchAndConsume(f)
	return iss.Line <= 0 && !matched
}

func classifyInHighOrderIssues(in inHighOrderClassifyInput) (diffIssues, baselineIssues []crosslang.HighOrderIssue) {
	if len(in.issues) == 0 {
		return nil, nil
	}
	baseIndex := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{{RelPath: in.file, LangKind: in.lang, Content: in.baseline}})
	baseIndex.RepoScoped = false
	_, _, baseIssues, _ := crosslang.ObserveHighOrderFile(in.s.Env.Ctx, in.s.Env.AbsRoot, in.file, in.baseline, baseIndex)
	baseHasGodFile := false
	for _, bi := range baseIssues {
		if inIssueClassifyRegistry[bi.ID] == inClassifyGodFileNonGrowing {
			baseHasGodFile = true
			break
		}
	}
	langPolicy := inFlightLangRegistry[in.lang]
	var goSpans []diff.FuncSpan
	var goTouchedFuncs map[string]bool
	if langPolicy.supportsFuncSpanOverlap {
		goSpans = diff.ParseGoFuncSpans(in.src)
		goTouchedFuncs = diff.TouchedFunctionSet(goSpans, in.changed)
	}
	clf := &inHighOrderClassifier{
		langPolicy:     langPolicy,
		matcher:        diff.NewBaselineMatcher(in.baseline, in.src, highOrderIssuesToFindings(baseIssues)),
		baseHasGodFile: baseHasGodFile,
		nonGrowingGod:  bytes.Count(in.src, []byte{'\n'}) <= bytes.Count(in.baseline, []byte{'\n'}),
		goSpans:        goSpans,
		goTouchedFuncs: goTouchedFuncs,
		touches:        in.touches,
	}
	for _, iss := range in.issues {
		if clf.isDiffIssue(iss) {
			diffIssues = append(diffIssues, iss)
		} else {
			baselineIssues = append(baselineIssues, iss)
		}
	}
	return diffIssues, baselineIssues
}

func makeInFlightTouches(baseline, src []byte, baseState contracts.MutationBaseState, moved bool) (func(int, int) bool, func() map[int]bool) {
	var changed map[int]bool
	var untouched map[int]int
	ensureDiff := func() map[int]bool {
		if changed == nil {
			changed, untouched = diff.ComputeLineDiff(baseline, src)
		}
		return changed
	}
	touches := func(start, end int) bool {
		if moved || baseState != contracts.MutationBasePresent {
			return true
		}
		if lineSpanTouchesDiff(start, end, ensureDiff()) {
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
	return touches, ensureDiff
}

func filterInFlightEditScopedIssues(issues []crosslang.HighOrderIssue, file string, baseState contracts.MutationBaseState, moved bool, touches func(int, int) bool) ([]crosslang.HighOrderIssue, []crosslang.HighOrderGap) {
	baselineMissing := false
	issues = slices.DeleteFunc(issues, func(iss crosslang.HighOrderIssue) bool {
		if !inFlightEditScopedIssueIDs[iss.ID] {
			return false
		}
		if !moved && baseState == contracts.MutationBaseUnavailable {
			baselineMissing = true
			return true
		}
		return !touches(iss.Line, iss.EndLine)
	})
	if baselineMissing {
		return issues, []crosslang.HighOrderGap{{File: file, Reason: "无法读取 Go 跨层证据的基线，也无法确认该文件为新增"}}
	}
	return issues, nil
}

// RunInHighOrder runs high-order checks on a single in-flight file mutation and separates diff vs baseline findings.
func RunInHighOrder(s *contracts.InFlightRunState, file string, src, baseline []byte, baseState contracts.MutationBaseState, moved bool) {
	lang := crosslang.AdapterLanguageForFile(file, src)
	langPolicy := inFlightLangRegistry[lang]
	index := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{{RelPath: file, LangKind: lang, Content: src}})
	index.RepoScoped = false
	touches, ensureChanged := makeInFlightTouches(baseline, src, baseState, moved)
	if langPolicy.limitWritesToEdit {
		index.LimitWritesToEdit(touches, func() *crosslang.TableOwnershipIndex {
			return repositoryTableOwnership(s)
		})
	}
	_, _, issues, gaps := crosslang.ObserveHighOrderFile(s.Env.Ctx, s.Env.AbsRoot, file, src, index)
	if langPolicy.filterCrossLayerByEdit {
		var extraGaps []crosslang.HighOrderGap
		issues, extraGaps = filterInFlightEditScopedIssues(issues, file, baseState, moved, touches)
		gaps = append(gaps, extraGaps...)
	}
	diffIssues := issues
	var baselineIssues []crosslang.HighOrderIssue
	if baseState == contracts.MutationBasePresent && !moved && len(issues) > 0 {
		diffIssues, baselineIssues = classifyInHighOrderIssues(inHighOrderClassifyInput{
			s: s, file: file, lang: lang, src: src, baseline: baseline,
			issues: issues, changed: ensureChanged(), touches: touches,
		})
	}
	appendHighOrderIssues(s.Env.Rep, s.Env.Pol, diffIssues, gaps, true)
	for _, iss := range baselineIssues {
		if suppressedDirectEmissionRules[iss.ID] {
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

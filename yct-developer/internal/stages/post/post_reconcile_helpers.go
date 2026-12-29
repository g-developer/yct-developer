package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/runner"
)


type postFindingRouteAction string

const (
	postRouteDefault           postFindingRouteAction = ""
	postRouteCompareComplexity postFindingRouteAction = "compare_complexity"
	postRouteDeferMethodSRP    postFindingRouteAction = "defer_method_srp"
	postRouteAnchorByLockHunk  postFindingRouteAction = "anchor_by_lock_hunk"
)

var postFindingRouteRegistry = map[string]postFindingRouteAction{
	policy.RuleFunctionComplexityWarn: postRouteCompareComplexity,
	policy.RuleGodStructSRP:           postRouteDeferMethodSRP,
	policy.RuleIOInsideLock:           postRouteAnchorByLockHunk,
}

func lookupPostFindingRouteSpec(ruleID string) postFindingRouteAction {
	return postFindingRouteRegistry[ruleID]
}

func emitPostSigBreak(emitUnique func(contracts.Issue), baseRef, dir, filePath string, br analyzer.SignatureBreak) {
	sev := br.Severity
	if sev == "" {
		sev = policy.SeverityBlock
	}
	emitUnique(contracts.Issue{
		RuleID: policy.RuleExportSignatureBreak, Stage: policy.StagePostFlight, Severity: sev,
		ReasonCode: br.ReasonCode, SeverityMode: contracts.SeverityPreserveExact, File: filePath, Symbol: br.Symbol,
		Message: contracts.FormatSignatureBreakMessage(baseRef, dir, br),
	})
}

func collectPkgSigBreaks(ctx context.Context, emitUnique func(contracts.Issue), absRoot, baseRef, pkgRel string, currGoMap map[string][]byte) (wireMutations int, publicBreaks int) {
	for _, br := range analyzer.DetectPackageSignatureBreaks(ctx, absRoot, baseRef, pkgRel, currGoMap) {
		if br.WireCompat {
			wireMutations++
		}
		if br.Severity == "" || br.Severity == policy.SeverityBlock {
			publicBreaks++
		}
		emitPostSigBreak(emitUnique, baseRef, pkgRel, pkgRel, br)
	}
	return wireMutations, publicBreaks
}

func mergeTestOutcomes(dst, src map[string]string) {
	for k, v := range src {
		dst[k] = worseOutcomeStr(dst[k], v)
	}
}

func hasHTTPServerRegistration(calledSymbols []string) bool {
	for _, sym := range calledSymbols {
		low := strings.ToLower(sym)
		if contracts.ContainsAny(low, "listenandserve", "handlefunc", "http.handle", "http.serve", "gin.", "echo.", "chi.") {
			return true
		}
	}
	return false
}

func isLineInTouchedGoFunc(srcBytes []byte, fileHunkLines map[int]bool, sym string, line int) bool {
	spans := diff.ParseGoFuncSpans(srcBytes)
	tFuncs := diff.TouchedFunctionSet(spans, fileHunkLines)
	if tFuncs[sym] {
		return true
	}
	for _, sp := range spans {
		if line >= sp.StartLine && line <= sp.EndLine && (tFuncs[sp.Name] || tFuncs[sp.ShortName]) {
			return true
		}
	}
	return false
}

type pendingMethodSRP struct {
	rel string
	bf  *diff.FileDiffBaselineFilter
	f   analyzer.Finding
}

type postFileFindingsInput struct {
	fa                   analyzer.FileAnalysis
	bf                   *diff.FileDiffBaselineFilter
	absRoot              string
	fullPath             string
	rel                  string
	scopeMode            diff.DiffScopeMode
	forceBaseline        bool
	compareComplexity    bool
	changedSet           map[string]bool
	diffLines            map[string]map[int]bool
	pendingFileMethodSRP map[string][]pendingMethodSRP
	emitUnique           func(contracts.Issue)
}

func emitSinglePostFileFinding(in postFileFindingsInput, f analyzer.Finding) {
	var comparison *analyzer.ComplexityComparison
	spec := lookupPostFindingRouteSpec(f.RuleID)
	if !in.forceBaseline && in.compareComplexity && spec == postRouteCompareComplexity {
		comparison = in.fa.CompareFunctionComplexity(in.bf.GoBaseAnalysis(), f)
	}
	if comparison.CyclomaticIncreased() {
		in.emitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAuditRequired,
			SeverityMode: contracts.SeverityPreserveExact, ReasonCode: "cyclomatic_complexity_increased",
			Confidence: f.Confidence, Scope: "diff", File: in.rel, Line: f.Line, Symbol: f.Symbol,
			Message:     fmt.Sprintf("%s (cyclomatic complexity increased %d -> %d, threshold %d)", f.Message, comparison.Before.Cyclomatic, comparison.After.Cyclomatic, comparison.After.CyclomaticThreshold),
			RawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	if spec == postRouteDeferMethodSRP && strings.Contains(f.Message, "methods") {
		dir := filepath.Dir(in.fullPath)
		in.pendingFileMethodSRP[dir] = append(in.pendingFileMethodSRP[dir], pendingMethodSRP{rel: in.rel, bf: in.bf, f: f})
		return
	}
	outRel, outLine, matchedRelated := in.rel, f.Line, false
	if !in.forceBaseline && in.scopeMode == diff.DiffScopeHunk && len(f.RelatedLocations) > 0 {
		outRel, outLine, matchedRelated = diff.ReanchorFindingByRelated(in.absRoot, f, in.rel, in.changedSet, in.diffLines)
	}
	if in.forceBaseline || (!matchedRelated && in.bf.IsBaseline(f)) {
		in.emitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
			Confidence: f.Confidence, Scope: "baseline", File: in.rel, Line: f.Line, Symbol: f.Symbol,
			Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing finding outside changed git hunks",
			RawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	in.emitUnique(contracts.Issue{
		RuleID: f.RuleID, Stage: policy.StagePostFlight, Confidence: f.Confidence, Scope: "diff",
		File: outRel, Line: outLine, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		RawMessages: f.RawMessages, ComplexityComparison: comparison,
	})
}

func emitPostFileAnalysisFindings(in postFileFindingsInput) {
	for _, f := range in.fa.Findings {
		emitSinglePostFileFinding(in, f)
	}
}

type postPkgFindingsInput struct {
	pkgFindings         []analyzer.Finding
	absRoot             string
	scopeMode           diff.DiffScopeMode
	auditFailOnNewOnly  bool
	changedSet          map[string]bool
	diffLines           map[string]map[int]bool
	skipHeuristicsFiles map[string]bool
	emitUnique          func(contracts.Issue)
	emit                func(contracts.Issue, string)
}

func reanchorPkgFindingOrDrop(in postPkgFindingsInput, f analyzer.Finding, relFile string) (string, int, bool, bool) {
	if in.scopeMode != diff.DiffScopeHunk || len(f.RelatedLocations) == 0 {
		return relFile, f.Line, false, true
	}
	anchor, line, matched := diff.ReanchorFindingByRelated(in.absRoot, f, relFile, in.changedSet, in.diffLines)
	if lookupPostFindingRouteSpec(f.RuleID) == postRouteAnchorByLockHunk {
		if h := in.diffLines[relFile]; !matched && len(h) > 0 && !h[0] && !h[f.Line] {
			return "", 0, false, false
		}
		return relFile, f.Line, matched, true
	}
	return anchor, line, matched, true
}

func resolvePkgFindingLocation(in postPkgFindingsInput, f analyzer.Finding) (string, int, bool, bool) {
	relFile := contracts.NormalizeRelPath(in.absRoot, f.File)
	relFile, line, matchedRelated, keep := reanchorPkgFindingOrDrop(in, f, relFile)
	if !keep || in.skipHeuristicsFiles[relFile] {
		return "", 0, false, false
	}
	if !in.auditFailOnNewOnly && in.scopeMode != diff.DiffScopeAuditAll && len(in.changedSet) > 0 && !in.changedSet[relFile] && !matchedRelated {
		return "", 0, false, false
	}
	return relFile, line, matchedRelated, true
}

func isPkgFindingBaseline(in postPkgFindingsInput, f analyzer.Finding, relFile string, matchedRelated bool) bool {
	if in.auditFailOnNewOnly && !in.changedSet[relFile] && !matchedRelated {
		return true
	}
	if in.scopeMode != diff.DiffScopeHunk || matchedRelated || f.RuleID == policy.RuleSiblingInvariantMismatch {
		return false
	}
	fileHunkLines := in.diffLines[relFile]
	if !in.changedSet[relFile] || len(fileHunkLines) == 0 || fileHunkLines[0] || f.Line <= 0 || fileHunkLines[f.Line] {
		return false
	}
	srcBytes, readErr := os.ReadFile(filepath.Join(in.absRoot, relFile))
	if readErr != nil {
		return false
	}
	return !isLineInTouchedGoFunc(srcBytes, fileHunkLines, f.Symbol, f.Line)
}

func emitSinglePostPkgFinding(in postPkgFindingsInput, f analyzer.Finding) {
	relFile, line, matchedRelated, keep := resolvePkgFindingLocation(in, f)
	if !keep {
		return
	}
	f.Line = line
	if isPkgFindingBaseline(in, f, relFile, matchedRelated) {
		in.emitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
			Confidence: f.Confidence, Scope: "baseline", File: relFile, Line: f.Line, Symbol: f.Symbol,
			Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing package finding outside changed hunks",
		})
		return
	}
	in.emit(contracts.Issue{
		RuleID: f.RuleID, Stage: policy.StagePostFlight, Confidence: f.Confidence, Scope: "diff",
		File: relFile, Line: f.Line, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
	}, f.HeldLock)
}

func emitPostPkgSemanticFindings(in postPkgFindingsInput) {
	for _, f := range in.pkgFindings {
		emitSinglePostPkgFinding(in, f)
	}
}

type flushMethodSRPInput struct {
	pending            map[string][]pendingMethodSRP
	pkgSemanticsOK     map[string]bool
	absRoot            string
	scopeMode          diff.DiffScopeMode
	auditFailOnNewOnly bool
	changedSet         map[string]bool
	diffLines          map[string]map[int]bool
	emitUnique         func(contracts.Issue)
}

func flushPendingMethodSRP(in flushMethodSRPInput) {
	for pkgDir, items := range in.pending {
		if in.pkgSemanticsOK[pkgDir] {
			continue
		}
		for _, item := range items {
			outRel, outLine, matchedRelated := item.rel, item.f.Line, false
			if in.scopeMode == diff.DiffScopeHunk && len(item.f.RelatedLocations) > 0 {
				outRel, outLine, matchedRelated = diff.ReanchorFindingByRelated(in.absRoot, item.f, item.rel, in.changedSet, in.diffLines)
			}
			isBaseline := (in.auditFailOnNewOnly && !in.changedSet[outRel] && !matchedRelated) || (!matchedRelated && item.bf.IsBaseline(item.f))
			if isBaseline {
				in.emitUnique(contracts.Issue{
					RuleID: item.f.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
					Confidence: item.f.Confidence, Scope: "baseline", File: item.rel, Line: item.f.Line, Symbol: item.f.Symbol,
					Message: "[baseline] " + item.f.Message, Waived: true, WaiveNote: "pre-existing finding outside changed git hunks",
				})
				continue
			}
			in.emitUnique(contracts.Issue{
				RuleID: item.f.RuleID, Stage: policy.StagePostFlight, Confidence: item.f.Confidence, Scope: "diff",
				File: outRel, Line: outLine, Symbol: item.f.Symbol, Message: item.f.Message, Waived: item.f.Waived, WaiveNote: item.f.WaiveNote,
			})
		}
	}
}

type postSuiteStepsInput struct {
	steps            []runner.StepResult
	modRoot          string
	absRoot          string
	diffLines        map[string]map[int]bool
	auditAll         bool
	pol              policy.Policy
	rep              *contracts.GateReport
	observedTests    map[string]string
	observedPkgTests map[string]string
}

type postSuiteStepSummary struct {
	buildVetRan    bool
	buildVetFailed bool
	ranGoTest      bool
	execFailed     bool
}

type suiteStepSpec struct {
	ruleID      string
	label       string
	buildVet    bool
	emitVetTool bool
	recordTests bool
}

func lookupPostSuiteStepSpec(name string) (suiteStepSpec, bool) {
	switch name {
	case "go_build", "go_vet":
		return suiteStepSpec{
			ruleID:      policy.RuleBuildAndVet,
			label:       name,
			buildVet:    true,
			emitVetTool: name == "go_vet",
		}, true
	case "go_test":
		return suiteStepSpec{ruleID: policy.RuleAffectedUnitTests, label: "go_test", recordTests: true}, true
	case "go_test_race":
		return suiteStepSpec{ruleID: policy.RuleTargetedRace, label: "targeted -race"}, true
	case "go_bench":
		return suiteStepSpec{ruleID: policy.RulePerfBenchRegression, label: "benchmark run"}, true
	}
	return suiteStepSpec{}, false
}

func recordPostSuiteStep(in postSuiteStepsInput, st runner.StepResult, out *postSuiteStepSummary) {
	spec, ok := lookupPostSuiteStepSpec(st.Name)
	if spec.buildVet && !st.Skipped {
		out.buildVetRan = true
	}
	if spec.emitVetTool {
		vetTool := runner.BuildGoVetToolResult(st, in.modRoot, in.absRoot, in.diffLines, in.auditAll, true)
		in.rep.ExternalTools = append(in.rep.ExternalTools, vetTool)
	}
	if spec.recordTests && !st.Skipped {
		out.ranGoTest = true
		mergeTestOutcomes(in.observedTests, st.TestOutcomes)
		mergeTestOutcomes(in.observedPkgTests, st.PackageOutcomes)
	}
	if st.Skipped || st.Passed {
		return
	}
	out.execFailed = true
	if ok {
		if spec.buildVet {
			out.buildVetFailed = true
		}
		contracts.AppendIssue(in.rep, in.pol, contracts.Issue{
			RuleID:  spec.ruleID,
			Stage:   policy.StagePostFlight,
			Message: spec.label + " failed in " + in.modRoot + ":\n" + st.Output,
		})
	}
}

func collectPostSuiteSteps(in postSuiteStepsInput) postSuiteStepSummary {
	var out postSuiteStepSummary
	for _, st := range in.steps {
		recordPostSuiteStep(in, st, &out)
	}
	return out
}

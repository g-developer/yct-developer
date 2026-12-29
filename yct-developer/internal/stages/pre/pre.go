package pre

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/review"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

// RunPreFlight executes Pre-Flight design, prior-art, CodeGraph impact, LSP, and Top-K rule checks.
func RunPreFlight(
	ctx context.Context,
	root string,
	plan contracts.PlanInput,
	sessionID string,
	ca contracts.CodeIntelClient,
	ret contracts.RuleRetriever,
) (contracts.GateReport, error) {
	return RunPreFlightWithOptions(ctx, root, plan, contracts.PreOptions{SessionID: sessionID}, ca, ret)
}

func isMissingSubstantiveText(s string, minRunes int) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed == "" || len([]rune(trimmed)) < minRunes || isPlaceholderText(trimmed)
}

func checkPlanCompleteness(rep *contracts.GateReport, pol policy.Policy, plan contracts.PlanInput) {
	var missing []string
	if strings.TrimSpace(plan.Title) == "" && strings.TrimSpace(plan.Summary) == "" {
		missing = append(missing, "title/summary")
	}
	if len(plan.TargetFiles) == 0 && len(plan.TargetSymbols) == 0 {
		missing = append(missing, "target_files/target_symbols")
	}
	if isMissingSubstantiveText(plan.FlowOutline, 12) {
		missing = append(missing, "flow_outline(need substantive call flow)")
	}
	if isMissingSubstantiveText(plan.ErrorContract, 8) {
		missing = append(missing, "error_contract(need explicit error/ctx semantics)")
	}
	if len(missing) > 0 {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:  policy.RulePlanCompleteness,
			Stage:   policy.StagePreFlight,
			Message: "pre-code draft is missing or trivial in required architectural sections: " + strings.Join(missing, ", "),
		})
	}
}

type preTargetInspectState struct {
	tagSet            map[string]struct{}
	declaredSymbols   map[string]bool
	hasParsedGoTarget bool
	autoInterface     bool
	ifaceNames        []string
	ev                PreTargetEvidence
}

func inspectPreTargetFiles(rep *contracts.GateReport, pol policy.Policy, absRoot string, targetFiles []string) preTargetInspectState {
	st := preTargetInspectState{
		tagSet:          make(map[string]struct{}),
		declaredSymbols: make(map[string]bool),
		ev:              newPreTargetEvidence(),
	}
	for _, tf := range targetFiles {
		inspectSinglePreTargetFile(rep, pol, absRoot, strings.TrimSpace(tf), &st)
	}
	return st
}

func inspectSinglePreTargetFile(rep *contracts.GateReport, pol policy.Policy, absRoot, cleanTF string, st *preTargetInspectState) {
	ext := strings.ToLower(filepath.Ext(cleanTF))
	if lang, ok := preTargetExtLangs[ext]; ok {
		st.ev.setLang(lang)
	}
	absTF := contracts.ResolveAbsPath(absRoot, cleanTF)
	if ext != ".go" {
		if raw, rErr := os.ReadFile(absTF); rErr == nil {
			for _, sym := range contracts.ExtractNonGoDeclaredSymbols(ext, string(raw)) {
				st.declaredSymbols[sym] = true
			}
		}
		return
	}
	fa, parseErr := analyzer.AnalyzeGoFileInRepo(absRoot, absTF, nil, pol.Runtime)
	if parseErr != nil {
		if !os.IsNotExist(parseErr) {
			contracts.SetCheck(rep, "target_parse", "block", cleanTF+": "+parseErr.Error())
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePreFlight, File: cleanTF,
				Message: "failed to inspect existing target Go file " + cleanTF + ": " + parseErr.Error(),
			})
		}
		return
	}
	st.hasParsedGoTarget = true
	st.ev.recordGoSignals(fa)
	recordGoTargetMetadata(fa, st)
	if debtCount := countGoTargetStructuralDebt(fa.Findings); debtCount > 0 {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RuleTargetStructuralDebt, Stage: policy.StagePreFlight, File: cleanTF,
			Message: fmt.Sprintf("target file %s already carries %d structural/design debt item(s); extract or refactor rather than adding branches", cleanTF, debtCount),
		})
	}
}

func recordGoTargetMetadata(fa analyzer.FileAnalysis, st *preTargetInspectState) {
	for _, ifn := range fa.DeclaredIfaces {
		st.ev.setSignal("declared_iface")
		st.ev.DeclaredIfaces[ifn] = true
		st.ifaceNames = contracts.AppendUniqueStr(st.ifaceNames, ifn)
	}
	for _, ds := range fa.DeclaredSymbols {
		st.declaredSymbols[ds] = true
		if idx := strings.LastIndex(ds, "."); idx >= 0 {
			st.declaredSymbols[ds[idx+1:]] = true
		}
	}
	for _, t := range fa.Tags {
		st.tagSet[t] = struct{}{}
		if t == "interface" {
			st.autoInterface = true
		}
	}
}

var preDebtRuleSet = map[string]bool{
	policy.RuleFunctionComplexityWarn: true,
	policy.RuleLargeInterfaceISP:      true,
	policy.RuleMutableGlobalState:     true,
	policy.RuleStrategyBranchSmell:    true,
	policy.RuleIOInsideLock:           true,
	policy.RuleSingletonAntiPattern:   true,
}

func countGoTargetStructuralDebt(findings []analyzer.Finding) int {
	debtCount := 0
	for _, f := range findings {
		if preDebtRuleSet[f.RuleID] {
			debtCount++
		}
	}
	return debtCount
}

func runPrePriorAndCoverage(ctx context.Context, rep *contracts.GateReport, pol policy.Policy, absRoot string, plan contracts.PlanInput, ca contracts.CodeIntelClient) yctca.CoverageSummary {
	cov := ca.Coverage(ctx, absRoot)
	rep.Coverage = &cov
	if strings.HasPrefix(cov.StructuralRoute, "degraded(") {
		contracts.SetCheck(rep, "yct_ca_coverage", "degraded", cov.StructuralRoute)
		if pol.Runtime.FailOnDegradedCA {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePreFlight,
				Message: fmt.Sprintf("yct-ca structural index is %s (%s) while fail_on_degraded_yct_ca=true", cov.StructuralRoute, cov.Warning),
			})
		}
	} else {
		contracts.SetCheck(rep, "yct_ca_coverage", "pass", cov.StructuralRoute)
	}
	primarySymbol := ""
	if len(plan.TargetSymbols) > 0 {
		primarySymbol = plan.TargetSymbols[0]
	}
	prior := ca.Prior(ctx, absRoot, plan.Keywords, primarySymbol, 15)
	rep.Prior = &prior
	evaluatePrePriorStatus(rep, pol, plan, prior, primarySymbol)
	return cov
}

func evaluatePrePriorStatus(rep *contracts.GateReport, pol policy.Policy, plan contracts.PlanInput, prior yctca.PriorResult, primarySymbol string) {
	if prior.UnavailableNote != "" {
		contracts.SetCheck(rep, "prior_art", "degraded", prior.UnavailableNote)
		if pol.Runtime.FailOnDegradedCA {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RulePriorArtCheck, Stage: policy.StagePreFlight,
				Message: fmt.Sprintf("yct-ca prior degraded (%s) while fail_on_degraded_yct_ca=true", prior.UnavailableNote),
			})
		} else if len(plan.Keywords) == 0 && primarySymbol == "" {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RulePriorArtCheck, Stage: policy.StagePreFlight,
				Message: "cannot run yct-ca prior: supply keywords or target_symbols in the plan",
			})
		}
		return
	}
	if prior.CandidateCount > 0 && len(plan.ReuseSymbols) == 0 && isMissingSubstantiveText(plan.SkipPriorJustification, 1) {
		contracts.SetCheck(rep, "prior_art", "block", fmt.Sprintf("%d existing candidates unresolved", prior.CandidateCount))
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePriorArtCheck, Stage: policy.StagePreFlight,
			Message: fmt.Sprintf("yct-ca prior found %d existing code candidate(s); declare reuse_symbols or substantive skip_prior_justification before coding", prior.CandidateCount),
		})
		return
	}
	contracts.SetCheck(rep, "prior_art", "pass", fmt.Sprintf("candidates=%d reuse=%d", prior.CandidateCount, len(plan.ReuseSymbols)))
}

func inspectSymbolImpact(ctx context.Context, rep *contracts.GateReport, pol policy.Policy, absRoot, sym string, ca contracts.CodeIntelClient, st *preTargetInspectState) {
	imp := ca.SymbolImpact(ctx, absRoot, sym, 25)
	rep.Impacts = append(rep.Impacts, imp)
	recordNodeInterface := func(kind, filePath, name string) {
		if kind == "interface" || strings.Contains(filepath.ToSlash(filePath), "/ports/") {
			st.autoInterface = true
			st.ev.setSignal("codegraph_iface")
			if name != "" {
				st.ifaceNames = contracts.AppendUniqueStr(st.ifaceNames, name)
			}
		}
	}
	for _, aff := range imp.Affected {
		recordNodeInterface(aff.Kind, aff.FilePath, aff.Name)
	}
	for _, c := range imp.Callers {
		recordNodeInterface(c.Kind, c.FilePath, c.Name)
	}
	if imp.Initialized && len(imp.Callers) >= pol.Runtime.FanInWarnThreshold {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RuleScopeImpactCodeGraph, Stage: policy.StagePreFlight, Symbol: sym,
			Message: "symbol " + sym + " has " + strconv.Itoa(len(imp.Callers)) + " callers (>= threshold " + strconv.Itoa(pol.Runtime.FanInWarnThreshold) + "); inspect downstream callers with Serena before modifying",
		})
	}
}

type preTagInferenceRule struct {
	tokens  []string
	phrases []string
	text    string
	addTags []string
}

func buildPreRetrievalTags(plan contracts.PlanInput, st preTargetInspectState, hasMigSnippets bool) []string {
	if plan.LSPInterfaceChange || st.autoInterface {
		st.tagSet["interface"] = struct{}{}
		st.tagSet["exported_api"] = struct{}{}
	}
	combinedTokens := contracts.SplitTokenSet(plan.DesignPattern + " " + plan.ConcurrencyNotes + " " + plan.FlowOutline + " " + plan.Title + " " + plan.Summary)
	dpLow := strings.ToLower(plan.DesignPattern)
	dpSummaryLow := strings.ToLower(plan.DesignPattern + " " + plan.Summary)
	dpNotesLow := strings.ToLower(plan.DesignPattern + " " + plan.ConcurrencyNotes)

	rules := []preTagInferenceRule{
		{tokens: []string{"mutex", "goroutine", "singleton", "sync"}, addTags: []string{"mutex", "goroutine", "context"}},
		{tokens: []string{"strategy", "factory"}, phrases: []string{"策略", "工厂"}, text: dpLow, addTags: []string{"strategy", "factory", "design"}},
		{tokens: []string{"fsm", "transition", "lifecycle"}, phrases: []string{"state machine", "状态机", "状态迁移"}, text: dpSummaryLow, addTags: []string{"fsm", "state_machine"}},
		{tokens: []string{"outbox", "dlq", "consumer", "webhook", "kafka", "rocketmq", "pubsub"}, phrases: []string{"event-driven", "event driven", "事件", "消息队列"}, text: dpSummaryLow, addTags: []string{"event", "outbox"}},
		{tokens: []string{"rcu", "snapshot", "cache", "pool", "interrupt", "lock"}, phrases: []string{"top-half", "bottom-half", "快照", "上下半部"}, text: dpNotesLow, addTags: []string{"kernel_pattern"}},
	}
	for _, r := range rules {
		if contracts.ContainsWholeToken(combinedTokens, r.tokens...) || (len(r.phrases) > 0 && contracts.ContainsAny(r.text, r.phrases...)) {
			for _, tag := range r.addTags {
				st.tagSet[tag] = struct{}{}
			}
		}
	}
	if len(plan.ReuseSymbols) > 0 {
		st.tagSet["reuse"] = struct{}{}
		st.tagSet["prior_art"] = struct{}{}
	}
	if hasMigSnippets {
		st.tagSet["sql"] = struct{}{}
	}
	tags := make([]string, 0, len(st.tagSet))
	for t := range st.tagSet {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	return tags
}

func checkPreLSPContracts(rep *contracts.GateReport, pol policy.Policy, plan contracts.PlanInput, targetState preTargetInspectState) {
	if (!plan.LSPInterfaceChange && !targetState.autoInterface) || !isMissingSubstantiveText(plan.LSPContracts, 12) {
		return
	}
	ifaceHint := ""
	if len(targetState.ifaceNames) > 0 {
		ifaceHint = " [" + strings.Join(targetState.ifaceNames, ", ") + "]"
	}
	contracts.AppendIssue(rep, pol, contracts.Issue{
		RuleID: policy.RuleLSPContractRisk, Stage: policy.StagePreFlight,
		Message: fmt.Sprintf("plan touches interfaces or /ports/ polymorphic types%s without explicit lsp_contracts invariants (nil/zero-value, errors.Is identity, ctx cancellation semantics)", ifaceHint),
	})
}

type preQueryReviewInput struct {
	absRoot          string
	pol              policy.Policy
	plan             contracts.PlanInput
	opts             contracts.PreOptions
	ret              contracts.RuleRetriever
	targetState      preTargetInspectState
	migSnippets      []string
	archDocs         []contracts.LoadedDesignArtifact
	archFlowcharts   []contracts.PlanFlowchart
	archDocQueryText string
	rep              *contracts.GateReport
}

func runPreQueryAndReview(ctx context.Context, in preQueryReviewInput) {
	queryText := strings.Join([]string{
		in.plan.Title, in.plan.Summary, in.plan.DesignPattern, in.plan.FlowOutline,
		in.plan.ConcurrencyNotes, in.plan.LSPContracts, strings.Join(in.plan.Keywords, " "), in.archDocQueryText,
	}, " ")
	tags := buildPreRetrievalTags(in.plan, in.targetState, len(in.migSnippets) > 0)
	langs := contracts.DetectQueryLanguages(in.absRoot, in.plan.TargetFiles)
	primaryLang := ""
	if len(langs) > 0 {
		primaryLang = langs[0]
	}
	in.rep.Retrieval = in.ret.Query(ctx, retrieval.QueryRequest{
		Stage: policy.StagePreFlight, Language: primaryLang, Languages: langs,
		QueryText: queryText + " " + strings.Join(in.migSnippets, " "), Tags: tags, SessionID: in.opts.SessionID, ReadOnly: true,
	}, in.pol, in.absRoot)
	contracts.SetCheck(in.rep, "qdrant_retrieval", in.rep.Retrieval.QdrantStatus, fmt.Sprintf("mode=%s count=%d", in.rep.Retrieval.SearchMode, len(in.rep.Retrieval.Rules)))
	in.rep.MatchedCards = matchPreCardsForPlan(in.absRoot, in.plan, langs, in.targetState.tagSet, in.opts)
	in.rep.ApplicableConstraints = buildPreApplicableConstraints(in.rep.Retrieval, in.rep.MatchedCards)

	reviewPreArchitectureAndFlowcharts(in.pol, contracts.PreArchReviewInput{
		Plan: in.plan, Opts: in.opts, MigSnippets: in.migSnippets, Docs: in.archDocs, Flowcharts: in.archFlowcharts,
	}, in.rep)
	enforcePreRuleResolutions(preRuleResolutionInput{
		rep: in.rep, pol: in.pol, plan: in.plan, opts: in.opts, tagSet: in.targetState.tagSet, migSnippets: in.migSnippets,
		targetDeclaredSymbols: in.targetState.declaredSymbols, hasParsedGoTarget: in.targetState.hasParsedGoTarget, ev: in.targetState.ev,
	})
	if in.opts.Review {
		rev := review.RunPreFlightReview(ctx, in.absRoot, in.pol, in.plan, in.rep, in.migSnippets)
		in.rep.Review = &rev
		contracts.SetCheck(in.rep, "pre_review", rev.Verdict, rev.Summary)
	} else {
		contracts.SetCheck(in.rep, "pre_review", "skipped", "pass --review to run adversarial Pre-Flight review bundle")
	}
}

// RunPreFlightWithOptions executes Pre-Flight checks plus optional red-team review and strict resolution enforcement.
func RunPreFlightWithOptions(
	ctx context.Context,
	root string,
	plan contracts.PlanInput,
	opts contracts.PreOptions,
	ca contracts.CodeIntelClient,
	ret contracts.RuleRetriever,
) (contracts.GateReport, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	pol, sources, err := policy.LoadEffective(absRoot)
	if err != nil {
		return contracts.GateReport{}, err
	}
	ca = contracts.ResolveCodeIntelClient(ca)
	if contracts.IsNilInterface(ret) {
		ret = retrieval.NewEngine()
	}

	rep := contracts.NewBaseReport(policy.StagePreFlight, absRoot, opts.SessionID, pol, sources)
	if strings.TrimSpace(plan.ID) == "" {
		plan.ID = generatePlanID(plan.Title, plan.Summary)
	}
	if err := contracts.ValidatePlanID(plan.ID); err != nil {
		return rep, err
	}
	rep.PlanID = plan.ID
	if isGit, br, headSHA := analyzer.RepoIdentity(ctx, absRoot); isGit {
		plan.GitBranch, plan.HeadCommit = br, headSHA
	}
	plan.SessionID = opts.SessionID

	checkPlanCompleteness(&rep, pol, plan)
	targetState := inspectPreTargetFiles(&rep, pol, absRoot, plan.TargetFiles)
	cov := runPrePriorAndCoverage(ctx, &rep, pol, absRoot, plan, ca)
	if cov.CodeGraphReady {
		for _, sym := range plan.TargetSymbols {
			inspectSymbolImpact(ctx, &rep, pol, absRoot, sym, ca, &targetState)
		}
	}
	rep.SerenaDirectives = yctca.BuildSerenaDirectives(contracts.AppendUniqueSlice(plan.TargetSymbols, targetState.ifaceNames), cov)

	checkPreLSPContracts(&rep, pol, plan, targetState)
	checkDesignPatternPreFlight(&rep, pol, plan)
	migSnippets := review.CollectMigrationSnippetsWithRuntime(absRoot, plan, pol.Runtime)
	archDocs, archFlowcharts, archDocQueryText := collectArchitectureArtifacts(absRoot, plan, &rep, pol)

	runPreQueryAndReview(ctx, preQueryReviewInput{
		absRoot: absRoot, pol: pol, plan: plan, opts: opts, ret: ret, targetState: targetState,
		migSnippets: migSnippets, archDocs: archDocs, archFlowcharts: archFlowcharts, archDocQueryText: archDocQueryText, rep: &rep,
	})
	contracts.FinalizeGateReport(&rep)
	if err := persistPrePlanSnapshot(absRoot, opts, pol, ret, plan, &rep); err != nil {
		return rep, err
	}
	return rep, nil
}


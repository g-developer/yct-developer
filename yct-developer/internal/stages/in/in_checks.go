package in

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/audit"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

// RunInFlight executes fast AST checks, Serena/CodeGraph contract tips, and Top-K retrieval.
func RunInFlight(
	ctx context.Context,
	root string,
	targetFile string,
	inlineContent []byte,
	sessionID string,
	ca contracts.CodeIntelClient,
	ret contracts.RuleRetriever,
) (contracts.GateReport, error) {
	return RunInFlightWithOptions(ctx, root, contracts.HookOptions{
		TargetFile:    targetFile,
		InlineContent: inlineContent,
		HasInline:     len(inlineContent) > 0,
		SessionID:     sessionID,
	}, ca, ret)
}


func emitHookAntiBypassAudits(s *contracts.InFlightRunState, activeRel string, cls analyzer.FileClassification) {
	if cls.ThirdPartyPatched {
		s.Env.Rep.FileAudit.ThirdPartyPatchedCount++
		s.Env.Rep.FileAudit.PatchedThirdPartyFiles = contracts.AppendUniqueStr(s.Env.Rep.FileAudit.PatchedThirdPartyFiles, activeRel)
		s.EmitUnique(contracts.Issue{
			RuleID: "third_party_patched", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "third_party_patched", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: activeRel,
			Message: "modified existing vendored/third-party file " + activeRel + " (provenance=" + string(cls.Provenance) + "); explicit audit review required",
		})
	}
	if cls.GeneratedHeaderIntroduced {
		s.Env.Rep.FileAudit.GeneratedHeaderCount++
		s.EmitUnique(contracts.Issue{
			RuleID: "generated_header_introduced", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "generated_header_introduced", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: activeRel, Line: 1,
			Message: "edit newly introduced generated-code header in " + activeRel + "; verify genuine codegen origin",
		})
	}
	if cls.WaiverIntroduced {
		s.Env.Rep.FileAudit.WaiverIntroducedCount += len(cls.WaiverLines)
		firstLine := 0
		if len(cls.WaiverLines) > 0 {
			firstLine = cls.WaiverLines[0]
		}
		s.EmitUnique(contracts.Issue{
			RuleID: "waiver_introduced", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "waiver_introduced", SeverityMode: contracts.SeverityPreserveExact, Scope: "diff", File: activeRel, Line: firstLine,
			Message: fmt.Sprintf("edit newly introduced %d inline waiver(s) in %s (%s); explicit audit review required", len(cls.WaiverLines), activeRel, strings.Join(cls.WaiverRules, ", ")),
		})
	}
}


func readGitHeadMutationBase(s *contracts.InFlightRunState, op contracts.MutationOp, activeRel string) ([]byte, contracts.MutationBaseState) {
	if hb, ok := diff.GitShowFileBytes(s.Env.Ctx, s.Env.AbsRoot, "HEAD", activeRel); ok {
		return hb, contracts.MutationBasePresent
	}
	if op == contracts.MutationAdd || diff.GitHeadPathAbsent(s.Env.Ctx, s.Env.AbsRoot, activeRel) {
		return nil, contracts.MutationBaseAbsent
	}
	return nil, contracts.MutationBaseUnavailable
}

func readWorkspaceMutationBase(op contracts.MutationOp, resolvedFile string) ([]byte, contracts.MutationBaseState) {
	if op != contracts.MutationUpdate && op != contracts.MutationRename {
		return nil, contracts.MutationBaseUnavailable
	}
	db, err := os.ReadFile(resolvedFile)
	if err == nil {
		return db, contracts.MutationBasePresent
	}
	if op == contracts.MutationUpdate && os.IsNotExist(err) {
		return nil, contracts.MutationBaseAbsent
	}
	return nil, contracts.MutationBaseUnavailable
}

func readMutationBaseBytes(s *contracts.InFlightRunState, mut contracts.FileMutation, activeRel, resolvedFile string) ([]byte, contracts.MutationBaseState) {
	if mut.Op == contracts.MutationRename {
		activeRel = contracts.NormalizeRelPath(s.Env.AbsRoot, mut.TargetFile)
		resolvedFile = contracts.ResolveAbsPath(s.Env.AbsRoot, activeRel)
	}
	if s.Muts.IsPostTool || !mut.HasContent {
		return readGitHeadMutationBase(s, mut.Op, activeRel)
	}
	if mut.Op == contracts.MutationAdd {
		return nil, contracts.MutationBaseAbsent
	}
	return readWorkspaceMutationBase(mut.Op, resolvedFile)
}

type goHookFindingsInput struct {
	fa           analyzer.FileAnalysis
	activeRel    string
	resolvedFile string
	mut          contracts.FileMutation
	src          []byte
	baseBytes    []byte
}

func emitGoHookFindings(s *contracts.InFlightRunState, in goHookFindingsInput) {
	var matcher *diff.BaselineMatcher
	var proposalBefore, deltaBefore *analyzer.FileAnalysis
	if len(in.baseBytes) > 0 {
		if baseFA, bErr := analyzer.AnalyzeGoFileInRepo(s.Env.AbsRoot, in.resolvedFile, in.baseBytes, s.Env.Pol.Runtime); bErr == nil {
			matcher = diff.NewBaselineMatcher(in.baseBytes, in.src, baseFA.Findings)
			deltaBefore = &baseFA
			if s.Env.Opts.CompareWriteProposal && !s.Muts.IsPostTool && in.mut.HasContent && in.mut.Op == contracts.MutationUpdate {
				proposalBefore = &baseFA
			}
		}
	}
	for _, f := range in.fa.Findings {
		emitSingleGoHookFinding(s, singleGoHookFindingInput{
			fa: in.fa, activeRel: in.activeRel, f: f,
			matcher: matcher, proposalBefore: proposalBefore, deltaBefore: deltaBefore,
		})
	}
	if !in.fa.IsTest && len(in.fa.ExportedDecls) > 0 {
		s.Muts.CandidateCallerFiles = append(s.Muts.CandidateCallerFiles, contracts.HookCandidateCallerFile{
			Rel: in.activeRel, DiskBytes: in.baseBytes, Src: in.src, ExportedDecls: in.fa.ExportedDecls,
		})
	}
}

type singleGoHookFindingInput struct {
	fa             analyzer.FileAnalysis
	activeRel      string
	f              analyzer.Finding
	matcher        *diff.BaselineMatcher
	proposalBefore *analyzer.FileAnalysis
	deltaBefore    *analyzer.FileAnalysis
}

func emitSingleGoHookFinding(s *contracts.InFlightRunState, in singleGoHookFindingInput) {
	f := in.f
	comparison := in.fa.CompareFunctionComplexity(in.proposalBefore, f)
	deltaComp := comparison
	if deltaComp == nil && in.deltaBefore != nil {
		deltaComp = in.fa.CompareFunctionComplexity(in.deltaBefore, f)
	}
	if deltaComp.CyclomaticIncreased() {
		s.EmitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			SeverityMode: contracts.SeverityPreserveExact, ReasonCode: "cyclomatic_complexity_increased",
			Confidence: f.Confidence, Scope: "diff", File: in.activeRel, Line: f.Line, Symbol: f.Symbol,
			Message:     fmt.Sprintf("%s (cyclomatic complexity increased %d -> %d, threshold %d)", f.Message, deltaComp.Before.Cyclomatic, deltaComp.After.Cyclomatic, deltaComp.After.CyclomaticThreshold),
			RawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	outLine, matchedRelated := f.Line, false
	if in.matcher != nil && len(f.RelatedLocations) > 0 {
		outLine, matchedRelated = diff.ReanchorFindingInChangedLines(s.Env.AbsRoot, f, in.activeRel, in.matcher.ChangedAfterLines())
	}
	if !matchedRelated && in.matcher != nil && in.matcher.MatchAndConsume(f) {
		s.EmitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAdvisory,
			Confidence: f.Confidence, Scope: "baseline", File: in.activeRel, Line: f.Line, Symbol: f.Symbol,
			Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing baseline finding in untouched lines",
			RawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	s.EmitUnique(contracts.Issue{
		RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
		File: in.activeRel, Line: outLine, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		RawMessages: f.RawMessages, ComplexityComparison: comparison,
	})
}

func auditNonGoHookFile(s *contracts.InFlightRunState, activeRel, resolvedFile string, src, baseBytes []byte, cls analyzer.FileClassification) {
	fa, parseErr := analyzer.AnalyzeNonGoFileWithClassification(resolvedFile, src, cls)
	if parseErr != nil {
		s.Ast.ASTFailed = true
		contracts.SetCheck(s.Env.Rep, "ast_parse", "block", parseErr.Error())
		s.EmitUnique(contracts.Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: contracts.SeverityForceBlock,
			File: activeRel, Message: "syntax/parse error in " + activeRel + ": " + parseErr.Error(),
		})
		return
	}
	s.Ast.ASTHeuristicCount++
	s.Ast.Tags = append(s.Ast.Tags, fa.Tags...)
	var matcher *diff.BaselineMatcher
	if len(baseBytes) > 0 {
		baseCls := s.Env.Clf.ClassifyFile(activeRel, baseBytes)
		if baseFA, bErr := analyzer.AnalyzeNonGoFileWithClassification(resolvedFile, baseBytes, baseCls); bErr == nil {
			matcher = diff.NewBaselineMatcher(baseBytes, src, baseFA.Findings)
		}
	}
	for _, f := range fa.Findings {
		if matcher != nil && matcher.MatchAndConsume(f) {
			s.EmitUnique(contracts.Issue{
				RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAdvisory,
				Confidence: f.Confidence, Scope: "baseline", File: activeRel, Line: f.Line, Symbol: f.Symbol,
				Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing baseline finding in untouched lines",
			})
			continue
		}
		s.EmitUnique(contracts.Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
			File: activeRel, Line: f.Line, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		})
	}
}

func markOverlayGoDeleted(s *contracts.InFlightRunState, rel string) {
	if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") {
		ov := s.GetOverlay(rel)
		delete(ov.Files, rel)
		ov.Deletes[rel] = true
	}
}

func readMutationContent(s *contracts.InFlightRunState, mut contracts.FileMutation, activeRel, resolvedFile string) ([]byte, bool) {
	if mut.HasContent {
		return mut.Content, true
	}
	data, readErr := os.ReadFile(resolvedFile)
	if readErr != nil {
		s.Ast.ASTFailed = true
		contracts.SetCheck(s.Env.Rep, "ast_parse", "block", readErr.Error())
		s.EmitUnique(contracts.Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: contracts.SeverityForceBlock,
			File: activeRel, Message: "cannot read file " + activeRel + ": " + readErr.Error(),
		})
		return nil, false
	}
	return data, true
}

type goMutationAuditInput struct {
	mut          contracts.FileMutation
	activeRel    string
	resolvedFile string
	src          []byte
	baseBytes    []byte
	cls          analyzer.FileClassification
	classPolicy  contracts.StageFileClassPolicy
}

func analyzeGoMutationFile(s *contracts.InFlightRunState, in goMutationAuditInput) {
	fa, parseErr := analyzer.AnalyzeGoFileWithResolver(s.Env.AbsRoot, in.resolvedFile, in.src, s.Env.Pol.Runtime, in.cls, s.Muts.TxResolver)
	if parseErr != nil {
		s.Ast.ASTFailed = true
		contracts.SetCheck(s.Env.Rep, "ast_parse", "block", parseErr.Error())
		s.EmitUnique(contracts.Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: contracts.SeverityForceBlock,
			File: in.activeRel, Message: "Go syntax/parse error in " + in.activeRel + ": " + parseErr.Error(),
		})
		return
	}
	s.Ast.ASTParsedCount++
	s.Ast.Tags = append(s.Ast.Tags, fa.Tags...)
	s.Ast.QueryTokens = append(s.Ast.QueryTokens, fa.Functions...)
	if !fa.IsTest {
		ov := s.GetOverlay(in.activeRel)
		delete(ov.Deletes, in.activeRel)
		ov.Files[in.activeRel] = in.src
	}
	if !in.classPolicy.Has(contracts.ClassFlagSkipHeuristics) {
		if !fa.IsTest {
			s.Muts.MutatedGoFiles = contracts.AppendUniqueStr(s.Muts.MutatedGoFiles, in.activeRel)
		}
		emitGoHookFindings(s, goHookFindingsInput{
			fa: fa, activeRel: in.activeRel, resolvedFile: in.resolvedFile,
			mut: in.mut, src: in.src, baseBytes: in.baseBytes,
		})
	}
}

func resolveMutationTargetPath(s *contracts.InFlightRunState, mut contracts.FileMutation) (string, bool) {
	activeRel := contracts.NormalizeRelPath(s.Env.AbsRoot, mut.TargetFile)
	if mut.Op == contracts.MutationRename && mut.MoveTo != "" {
		markOverlayGoDeleted(s, activeRel)
		activeRel = contracts.NormalizeRelPath(s.Env.AbsRoot, mut.MoveTo)
	}
	if activeRel == "" {
		return "", false
	}
	if mut.Op == contracts.MutationDelete {
		markOverlayGoDeleted(s, activeRel)
		return "", false
	}
	return activeRel, !s.Muts.FinalDeleted[activeRel]
}

func classifyMutationLang(s *contracts.InFlightRunState, resolvedFile string, content []byte) (isGoFile, isSupported bool) {
	isGoFile = strings.HasSuffix(resolvedFile, ".go")
	if isGoFile {
		return true, true
	}
	if analyzer.IsSupportedMultiLang(resolvedFile) || crosslang.AdapterLanguageForFile(resolvedFile, content) == "typescript" {
		return false, true
	}
	ext := strings.ToLower(filepath.Ext(resolvedFile))
	if ext == "" {
		ext = "<none>"
	}
	s.Ast.UnsupportedExt = ext
	return false, false
}

func processSingleMutation(s *contracts.InFlightRunState, mut contracts.FileMutation) {
	activeRel, keep := resolveMutationTargetPath(s, mut)
	if !keep {
		return
	}
	resolvedFile := contracts.ResolveAbsPath(s.Env.AbsRoot, activeRel)
	isGoFile, isSupported := classifyMutationLang(s, resolvedFile, mut.Content)
	if !isSupported {
		return
	}
	src, ok := readMutationContent(s, mut, activeRel, resolvedFile)
	if !ok {
		return
	}
	baseBytes, baseState := readMutationBaseBytes(s, mut, activeRel, resolvedFile)
	cls := s.Env.Clf.ClassifyDiffFile(activeRel, src, baseBytes, baseState == contracts.MutationBasePresent)
	if cls.Classification != analyzer.FileClassFirstParty {
		contracts.RecordSkippedFile(s.Env.Rep, cls)
	}
	emitHookAntiBypassAudits(s, activeRel, cls)
	classPolicy := contracts.LookupStageFileClassPolicy(cls.Classification)
	if classPolicy.Has(contracts.ClassFlagSkipAll) {
		return
	}
	if classPolicy.Has(contracts.ClassFlagRunHighOrder) {
		moved := mut.Op == contracts.MutationRename && audit.MovedAcrossPackageDirs(contracts.NormalizeRelPath(s.Env.AbsRoot, mut.TargetFile), activeRel)
		audit.RunInHighOrder(s, activeRel, src, baseBytes, baseState, moved)
	}
	if !isGoFile {
		auditNonGoHookFile(s, activeRel, resolvedFile, src, baseBytes, cls)
		return
	}
	analyzeGoMutationFile(s, goMutationAuditInput{
		mut: mut, activeRel: activeRel, resolvedFile: resolvedFile,
		src: src, baseBytes: baseBytes, cls: cls, classPolicy: classPolicy,
	})
}

func collectTouchedCallerSymbols(s *contracts.InFlightRunState) ([]string, map[string]string) {
	var syms []string
	symFile := make(map[string]string)
	for _, cf := range s.Muts.CandidateCallerFiles {
		for _, sym := range diff.TouchedExportedDecls(cf.DiskBytes, cf.Src, cf.ExportedDecls) {
			syms = contracts.AppendUniqueStr(syms, sym)
			if _, ok := symFile[sym]; !ok {
				symFile[sym] = cf.Rel
			}
		}
	}
	if len(syms) > 5 {
		syms = syms[:5]
	}
	return syms, symFile
}

func checkCandidateCallers(s *contracts.InFlightRunState, sigBreaks map[string]bool) {
	if len(s.Muts.CandidateCallerFiles) == 0 {
		return
	}
	syms, symFile := collectTouchedCallerSymbols(s)
	if len(syms) == 0 {
		return
	}
	cov := yctca.CoverageSummary{Root: s.Env.AbsRoot, StructuralRoute: "degraded(no-index)"}
	if _, statErr := os.Stat(filepath.Join(s.Env.AbsRoot, ".codegraph")); statErr == nil {
		cov.CodeGraphReady = true
		cov.StructuralRoute = "codegraph+serena"
		checkHighFanInCallers(s, syms, symFile, sigBreaks)
	}
	s.Env.Rep.SerenaDirectives = yctca.BuildSerenaDirectives(syms, cov)
}

func checkHighFanInCallers(s *contracts.InFlightRunState, syms []string, symFile map[string]string, sigBreaks map[string]bool) {
	fanInThresh := s.Env.Pol.Runtime.FanInWarnThreshold
	if fanInThresh <= 0 {
		fanInThresh = 10
	}
	for _, sym := range syms {
		imp := s.Env.CA.SymbolCallersFast(s.Env.Ctx, s.Env.AbsRoot, sym, 15)
		if !imp.Initialized || len(imp.Callers) == 0 {
			continue
		}
		s.Env.Rep.Impacts = append(s.Env.Rep.Impacts, imp)
		if len(imp.Callers) >= fanInThresh && !sigBreaks[sym] {
			s.EmitUnique(contracts.Issue{
				RuleID: policy.RuleHighFanInSymbol, Stage: policy.StageInFlight, File: symFile[sym], Symbol: sym,
				Message: "high-fan-in exported symbol " + sym + " has " + strconv.Itoa(len(imp.Callers)) + " recorded caller(s) (>= threshold " + strconv.Itoa(fanInThresh) + "); verify signature & contract compatibility with Serena",
			})
		}
	}
}

func finalizeAstParseCheck(s *contracts.InFlightRunState, touchedRelPaths []string) {
	if s.Ast.ASTFailed {
		return
	}
	detail := contracts.NormalizeRelPath(s.Env.AbsRoot, s.Env.Opts.TargetFile)
	if len(touchedRelPaths) > 0 {
		detail = strings.Join(touchedRelPaths, ",")
	}
	if s.Ast.ASTParsedCount > 0 {
		contracts.SetCheck(s.Env.Rep, "ast_parse", "pass", detail)
		return
	}
	if s.Ast.ASTHeuristicCount > 0 {
		for _, t := range s.Ast.Tags {
			if t == "tier:syntax" {
				contracts.SetCheck(s.Env.Rep, "ast_parse", "pass(syntax+heuristic)", detail)
				return
			}
		}
		contracts.SetCheck(s.Env.Rep, "ast_parse", "pass(heuristic)", detail)
		return
	}
	if s.Ast.UnsupportedExt != "" {
		contracts.SetCheck(s.Env.Rep, "ast_parse", "skipped", "unsupported:"+s.Ast.UnsupportedExt)
	}
}

func runInFlightPkgBreaksAndCallers(s *contracts.InFlightRunState) {
	sigBreaks := make(map[string]bool)
	if len(s.Muts.PkgOverlays) > 0 {
		pkgDirs := make([]string, 0, len(s.Muts.PkgOverlays))
		for k := range s.Muts.PkgOverlays {
			pkgDirs = append(pkgDirs, k)
		}
		sort.Strings(pkgDirs)
		for _, pkgRel := range pkgDirs {
			collectInHookPkgSigBreaks(s.Env.Ctx, s.Env.AbsRoot, pkgRel, s.Muts.PkgOverlays[pkgRel], sigBreaks, s.EmitUnique)
		}
	}
	checkCandidateCallers(s, sigBreaks)
}

func recordScopeDriftIfNeeded(s *contracts.InFlightRunState, pendingDriftPlan contracts.PlanInput, pendingCurrentExtra, touchedRelPaths []string) {
	if pendingDriftPlan.ID == "" {
		return
	}
	allExtra := diff.UpdateSessionScopeExtra(s.Env.AbsRoot, s.Env.Opts.SessionID, pendingDriftPlan.ID, pendingCurrentExtra, s.Env.Opts.ReadOnly || s.Ast.ASTFailed)
	if len(allExtra) > s.Env.Pol.Runtime.ScopeDriftExtraMax {
		contracts.AppendIssue(s.Env.Rep, s.Env.Pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StageInFlight, File: touchedRelPaths[0],
			Message: fmt.Sprintf("editing %d file(s) outside Pre-Flight plan %s (%s; threshold scope_drift_extra_files=%d)", len(allExtra), pendingDriftPlan.ID, strings.Join(allExtra, ", "), s.Env.Pol.Runtime.ScopeDriftExtraMax),
		})
	}
}

// RunInFlightWithOptions runs fail-closed hook payload checks, diff-scoped multi-file AST/API audits, and Top-K retrieval.
func RunInFlightWithOptions(
	ctx context.Context,
	root string,
	opts contracts.HookOptions,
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

	rep := contracts.NewBaseReport(policy.StageInFlight, absRoot, opts.SessionID, pol, sources)
	if opts.CaptureFindings {
		rep.RawIssues = new([]contracts.Issue)
	}
	mutations, ok := validateHookInputs(absRoot, opts, pol, &rep)
	if !ok {
		contracts.FinalizeGateReport(&rep)
		return rep, nil
	}

	touchedRelPaths := collectHookTouchedPaths(absRoot, mutations)
	pendingDriftPlan, pendingCurrentExtra := computeHookPendingDrift(ctx, absRoot, opts.SessionID, touchedRelPaths, &rep)
	st := audit.NewInFlightRunState(audit.InFlightStateInitInput{
		Ctx: ctx, AbsRoot: absRoot, Pol: pol, Opts: opts, CA: ca, Rep: &rep,
		Mutations: mutations, TouchedRelPaths: touchedRelPaths,
	})
	for _, mut := range mutations {
		processSingleMutation(st, mut)
	}
	runInFlightPkgBreaksAndCallers(st)
	audit.RunInFlightDependentTxAudit(ctx, st)
	recordScopeDriftIfNeeded(st, pendingDriftPlan, pendingCurrentExtra, touchedRelPaths)
	finalizeAstParseCheck(st, touchedRelPaths)

	qLangs := contracts.DetectQueryLanguages(absRoot, touchedRelPaths)
	primaryQL := ""
	if len(qLangs) > 0 {
		primaryQL = qLangs[0]
	}
	rep.Retrieval = ret.Query(ctx, retrieval.QueryRequest{
		Stage: policy.StageInFlight, Language: primaryQL, Languages: qLangs,
		QueryText: strings.Join(st.Ast.QueryTokens, " "), Tags: st.Ast.Tags, SessionID: opts.SessionID, ReadOnly: opts.ReadOnly,
	}, pol, absRoot)
	contracts.SetCheck(&rep, "qdrant_retrieval", rep.Retrieval.QdrantStatus, fmt.Sprintf("mode=%s count=%d", rep.Retrieval.SearchMode, len(rep.Retrieval.Rules)))
	contracts.FinalizeGateReport(&rep)
	return rep, nil
}

package stages

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

// RunInFlight executes fast AST checks, Serena/CodeGraph contract tips, and Top-K retrieval.
func RunInFlight(
	ctx context.Context,
	root string,
	targetFile string,
	inlineContent []byte,
	sessionID string,
	ca CodeIntelClient,
	ret RuleRetriever,
) (GateReport, error) {
	return RunInFlightWithOptions(ctx, root, HookOptions{
		TargetFile:    targetFile,
		InlineContent: inlineContent,
		HasInline:     len(inlineContent) > 0,
		SessionID:     sessionID,
	}, ca, ret)
}

type hookCandidateCallerFile struct {
	rel           string
	diskBytes     []byte
	src           []byte
	exportedDecls []string
}

type inFlightEnv struct {
	ctx     context.Context
	absRoot string
	pol     policy.Policy
	opts    HookOptions
	ca      CodeIntelClient
	rep     *GateReport
	clf     *analyzer.RepoFileClassifier
}

type inFlightMutations struct {
	pkgOverlays          map[string]*pkgOverlay
	finalDeleted         map[string]bool
	isPostTool           bool
	emittedKeys          map[string]bool
	candidateCallerFiles []hookCandidateCallerFile
	overlayFiles         map[string][]byte
	txResolver           *analyzer.TxPackageResolver
	tableOwnership       *crosslang.TableOwnershipIndex
	mutatedGoFiles       []string
}

type inFlightASTMetrics struct {
	tags              []string
	queryTokens       []string
	astParsedCount    int
	astHeuristicCount int
	astFailed         bool
	unsupportedExt    string
}

type inFlightRunState struct {
	env  inFlightEnv
	muts inFlightMutations
	ast  inFlightASTMetrics
}

func (s *inFlightRunState) emitUnique(iss Issue) {
	if iss.File != "" {
		iss.File = normalizeRelPath(s.env.absRoot, iss.File)
	}
	if s.muts.emittedKeys == nil {
		s.muts.emittedKeys = make(map[string]bool)
	}
	k := iss.RuleID + "|" + iss.File + "|" + strconv.Itoa(iss.Line) + "|" + iss.Symbol + "|" + iss.Scope
	unique := !s.muts.emittedKeys[k]
	s.muts.emittedKeys[k] = true
	appendObservedIssue(s.env.rep, s.env.pol, iss, unique)
}

func (s *inFlightRunState) getOverlay(relFile string) *pkgOverlay {
	dirRel := filepath.ToSlash(filepath.Dir(relFile))
	ov, ok := s.muts.pkgOverlays[dirRel]
	if !ok {
		absDir := s.env.absRoot
		if dirRel != "." && dirRel != "" {
			absDir = filepath.Join(s.env.absRoot, dirRel)
		}
		ov = &pkgOverlay{absDir: absDir, files: make(map[string][]byte), deletes: make(map[string]bool)}
		s.muts.pkgOverlays[dirRel] = ov
	}
	return ov
}

func emitHookAntiBypassAudits(s *inFlightRunState, activeRel string, cls analyzer.FileClassification) {
	if cls.ThirdPartyPatched {
		s.env.rep.FileAudit.ThirdPartyPatchedCount++
		s.env.rep.FileAudit.PatchedThirdPartyFiles = appendUniqueStr(s.env.rep.FileAudit.PatchedThirdPartyFiles, activeRel)
		s.emitUnique(Issue{
			RuleID: "third_party_patched", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "third_party_patched", SeverityMode: SeverityPreserveExact, Scope: "diff", File: activeRel,
			Message: "modified existing vendored/third-party file " + activeRel + " (provenance=" + string(cls.Provenance) + "); explicit audit review required",
		})
	}
	if cls.GeneratedHeaderIntroduced {
		s.env.rep.FileAudit.GeneratedHeaderCount++
		s.emitUnique(Issue{
			RuleID: "generated_header_introduced", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "generated_header_introduced", SeverityMode: SeverityPreserveExact, Scope: "diff", File: activeRel, Line: 1,
			Message: "edit newly introduced generated-code header in " + activeRel + "; verify genuine codegen origin",
		})
	}
	if cls.WaiverIntroduced {
		s.env.rep.FileAudit.WaiverIntroducedCount += len(cls.WaiverLines)
		firstLine := 0
		if len(cls.WaiverLines) > 0 {
			firstLine = cls.WaiverLines[0]
		}
		s.emitUnique(Issue{
			RuleID: "waiver_introduced", Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "waiver_introduced", SeverityMode: SeverityPreserveExact, Scope: "diff", File: activeRel, Line: firstLine,
			Message: fmt.Sprintf("edit newly introduced %d inline waiver(s) in %s (%s); explicit audit review required", len(cls.WaiverLines), activeRel, strings.Join(cls.WaiverRules, ", ")),
		})
	}
}

type mutationBaseState uint8

const (
	mutationBaseUnavailable mutationBaseState = iota
	mutationBasePresent
	mutationBaseAbsent
)

func readGitHeadMutationBase(s *inFlightRunState, op MutationOp, activeRel string) ([]byte, mutationBaseState) {
	if hb, ok := gitShowFileBytes(s.env.ctx, s.env.absRoot, "HEAD", activeRel); ok {
		return hb, mutationBasePresent
	}
	if op == MutationAdd || gitHeadPathAbsent(s.env.ctx, s.env.absRoot, activeRel) {
		return nil, mutationBaseAbsent
	}
	return nil, mutationBaseUnavailable
}

func readWorkspaceMutationBase(op MutationOp, resolvedFile string) ([]byte, mutationBaseState) {
	if op != MutationUpdate && op != MutationRename {
		return nil, mutationBaseUnavailable
	}
	db, err := os.ReadFile(resolvedFile)
	if err == nil {
		return db, mutationBasePresent
	}
	if op == MutationUpdate && os.IsNotExist(err) {
		return nil, mutationBaseAbsent
	}
	return nil, mutationBaseUnavailable
}

func readMutationBaseBytes(s *inFlightRunState, mut FileMutation, activeRel, resolvedFile string) ([]byte, mutationBaseState) {
	if mut.Op == MutationRename {
		activeRel = normalizeRelPath(s.env.absRoot, mut.TargetFile)
		resolvedFile = resolveAbsPath(s.env.absRoot, activeRel)
	}
	if s.muts.isPostTool || !mut.HasContent {
		return readGitHeadMutationBase(s, mut.Op, activeRel)
	}
	if mut.Op == MutationAdd {
		return nil, mutationBaseAbsent
	}
	return readWorkspaceMutationBase(mut.Op, resolvedFile)
}

type goHookFindingsInput struct {
	fa           analyzer.FileAnalysis
	activeRel    string
	resolvedFile string
	mut          FileMutation
	src          []byte
	baseBytes    []byte
}

func emitGoHookFindings(s *inFlightRunState, in goHookFindingsInput) {
	var matcher *baselineMatcher
	var proposalBefore, deltaBefore *analyzer.FileAnalysis
	if len(in.baseBytes) > 0 {
		if baseFA, bErr := analyzer.AnalyzeGoFileInRepo(s.env.absRoot, in.resolvedFile, in.baseBytes, s.env.pol.Runtime); bErr == nil {
			matcher = newBaselineMatcher(in.baseBytes, in.src, baseFA.Findings)
			deltaBefore = &baseFA
			if s.env.opts.CompareWriteProposal && !s.muts.isPostTool && in.mut.HasContent && in.mut.Op == MutationUpdate {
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
		s.muts.candidateCallerFiles = append(s.muts.candidateCallerFiles, hookCandidateCallerFile{
			rel: in.activeRel, diskBytes: in.baseBytes, src: in.src, exportedDecls: in.fa.ExportedDecls,
		})
	}
}

type singleGoHookFindingInput struct {
	fa             analyzer.FileAnalysis
	activeRel      string
	f              analyzer.Finding
	matcher        *baselineMatcher
	proposalBefore *analyzer.FileAnalysis
	deltaBefore    *analyzer.FileAnalysis
}

func emitSingleGoHookFinding(s *inFlightRunState, in singleGoHookFindingInput) {
	f := in.f
	comparison := in.fa.CompareFunctionComplexity(in.proposalBefore, f)
	deltaComp := comparison
	if deltaComp == nil && in.deltaBefore != nil {
		deltaComp = in.fa.CompareFunctionComplexity(in.deltaBefore, f)
	}
	if deltaComp.CyclomaticIncreased() {
		s.emitUnique(Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAuditRequired,
			SeverityMode: SeverityPreserveExact, ReasonCode: "cyclomatic_complexity_increased",
			Confidence: f.Confidence, Scope: "diff", File: in.activeRel, Line: f.Line, Symbol: f.Symbol,
			Message:     fmt.Sprintf("%s (cyclomatic complexity increased %d -> %d, threshold %d)", f.Message, deltaComp.Before.Cyclomatic, deltaComp.After.Cyclomatic, deltaComp.After.CyclomaticThreshold),
			rawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	outLine, matchedRelated := f.Line, false
	if in.matcher != nil && len(f.RelatedLocations) > 0 {
		outLine, matchedRelated = reanchorFindingInChangedLines(s.env.absRoot, f, in.activeRel, in.matcher.changedAfter)
	}
	if !matchedRelated && in.matcher != nil && in.matcher.matchAndConsume(f) {
		s.emitUnique(Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAdvisory,
			Confidence: f.Confidence, Scope: "baseline", File: in.activeRel, Line: f.Line, Symbol: f.Symbol,
			Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing baseline finding in untouched lines",
			rawMessages: f.RawMessages, ComplexityComparison: comparison,
		})
		return
	}
	s.emitUnique(Issue{
		RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
		File: in.activeRel, Line: outLine, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		rawMessages: f.RawMessages, ComplexityComparison: comparison,
	})
}

func auditNonGoHookFile(s *inFlightRunState, activeRel, resolvedFile string, src, baseBytes []byte, cls analyzer.FileClassification) {
	fa, parseErr := analyzer.AnalyzeNonGoFileWithClassification(resolvedFile, src, cls)
	if parseErr != nil {
		s.ast.astFailed = true
		setCheck(s.env.rep, "ast_parse", "block", parseErr.Error())
		s.emitUnique(Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: SeverityForceBlock,
			File: activeRel, Message: "syntax/parse error in " + activeRel + ": " + parseErr.Error(),
		})
		return
	}
	s.ast.astHeuristicCount++
	s.ast.tags = append(s.ast.tags, fa.Tags...)
	var matcher *baselineMatcher
	if len(baseBytes) > 0 {
		baseCls := s.env.clf.ClassifyFile(activeRel, baseBytes)
		if baseFA, bErr := analyzer.AnalyzeNonGoFileWithClassification(resolvedFile, baseBytes, baseCls); bErr == nil {
			matcher = newBaselineMatcher(baseBytes, src, baseFA.Findings)
		}
	}
	for _, f := range fa.Findings {
		if matcher != nil && matcher.matchAndConsume(f) {
			s.emitUnique(Issue{
				RuleID: f.RuleID, Stage: policy.StageInFlight, Severity: policy.SeverityAdvisory,
				Confidence: f.Confidence, Scope: "baseline", File: activeRel, Line: f.Line, Symbol: f.Symbol,
				Message: "[baseline] " + f.Message, Waived: true, WaiveNote: "pre-existing baseline finding in untouched lines",
			})
			continue
		}
		s.emitUnique(Issue{
			RuleID: f.RuleID, Stage: policy.StageInFlight, Confidence: f.Confidence, Scope: "diff",
			File: activeRel, Line: f.Line, Symbol: f.Symbol, Message: f.Message, Waived: f.Waived, WaiveNote: f.WaiveNote,
		})
	}
}

func markOverlayGoDeleted(s *inFlightRunState, rel string) {
	if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") {
		ov := s.getOverlay(rel)
		delete(ov.files, rel)
		ov.deletes[rel] = true
	}
}

func readMutationContent(s *inFlightRunState, mut FileMutation, activeRel, resolvedFile string) ([]byte, bool) {
	if mut.HasContent {
		return mut.Content, true
	}
	data, readErr := os.ReadFile(resolvedFile)
	if readErr != nil {
		s.ast.astFailed = true
		setCheck(s.env.rep, "ast_parse", "block", readErr.Error())
		s.emitUnique(Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: SeverityForceBlock,
			File: activeRel, Message: "cannot read file " + activeRel + ": " + readErr.Error(),
		})
		return nil, false
	}
	return data, true
}

type goMutationAuditInput struct {
	mut          FileMutation
	activeRel    string
	resolvedFile string
	src          []byte
	baseBytes    []byte
	cls          analyzer.FileClassification
	classPolicy  stageFileClassPolicy
}

func analyzeGoMutationFile(s *inFlightRunState, in goMutationAuditInput) {
	fa, parseErr := analyzer.AnalyzeGoFileWithResolver(s.env.absRoot, in.resolvedFile, in.src, s.env.pol.Runtime, in.cls, s.muts.txResolver)
	if parseErr != nil {
		s.ast.astFailed = true
		setCheck(s.env.rep, "ast_parse", "block", parseErr.Error())
		s.emitUnique(Issue{
			RuleID: policy.RuleParseOrIOError, Stage: policy.StageInFlight, SeverityMode: SeverityForceBlock,
			File: in.activeRel, Message: "Go syntax/parse error in " + in.activeRel + ": " + parseErr.Error(),
		})
		return
	}
	s.ast.astParsedCount++
	s.ast.tags = append(s.ast.tags, fa.Tags...)
	s.ast.queryTokens = append(s.ast.queryTokens, fa.Functions...)
	if !fa.IsTest {
		ov := s.getOverlay(in.activeRel)
		delete(ov.deletes, in.activeRel)
		ov.files[in.activeRel] = in.src
	}
	if !in.classPolicy.has(classFlagSkipHeuristics) {
		if !fa.IsTest {
			s.muts.mutatedGoFiles = appendUniqueStr(s.muts.mutatedGoFiles, in.activeRel)
		}
		emitGoHookFindings(s, goHookFindingsInput{
			fa: fa, activeRel: in.activeRel, resolvedFile: in.resolvedFile,
			mut: in.mut, src: in.src, baseBytes: in.baseBytes,
		})
	}
}

func resolveMutationTargetPath(s *inFlightRunState, mut FileMutation) (string, bool) {
	activeRel := normalizeRelPath(s.env.absRoot, mut.TargetFile)
	if mut.Op == MutationRename && mut.MoveTo != "" {
		markOverlayGoDeleted(s, activeRel)
		activeRel = normalizeRelPath(s.env.absRoot, mut.MoveTo)
	}
	if activeRel == "" {
		return "", false
	}
	if mut.Op == MutationDelete {
		markOverlayGoDeleted(s, activeRel)
		return "", false
	}
	return activeRel, !s.muts.finalDeleted[activeRel]
}

func classifyMutationLang(s *inFlightRunState, resolvedFile string, content []byte) (isGoFile, isSupported bool) {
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
	s.ast.unsupportedExt = ext
	return false, false
}

func (s *inFlightRunState) processSingleMutation(mut FileMutation) {
	activeRel, keep := resolveMutationTargetPath(s, mut)
	if !keep {
		return
	}
	resolvedFile := resolveAbsPath(s.env.absRoot, activeRel)
	isGoFile, isSupported := classifyMutationLang(s, resolvedFile, mut.Content)
	if !isSupported {
		return
	}
	src, ok := readMutationContent(s, mut, activeRel, resolvedFile)
	if !ok {
		return
	}
	baseBytes, baseState := readMutationBaseBytes(s, mut, activeRel, resolvedFile)
	cls := s.env.clf.ClassifyDiffFile(activeRel, src, baseBytes, baseState == mutationBasePresent)
	if cls.Classification != analyzer.FileClassFirstParty {
		recordSkippedFile(s.env.rep, cls)
	}
	emitHookAntiBypassAudits(s, activeRel, cls)
	classPolicy := lookupStageFileClassPolicy(cls.Classification)
	if classPolicy.has(classFlagSkipAll) {
		return
	}
	if classPolicy.has(classFlagRunHighOrder) {
		moved := mut.Op == MutationRename && movedAcrossPackageDirs(normalizeRelPath(s.env.absRoot, mut.TargetFile), activeRel)
		s.runInHighOrder(activeRel, src, baseBytes, baseState, moved)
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

func collectTouchedCallerSymbols(s *inFlightRunState) ([]string, map[string]string) {
	var syms []string
	symFile := make(map[string]string)
	for _, cf := range s.muts.candidateCallerFiles {
		for _, sym := range touchedExportedDecls(cf.diskBytes, cf.src, cf.exportedDecls) {
			syms = appendUniqueStr(syms, sym)
			if _, ok := symFile[sym]; !ok {
				symFile[sym] = cf.rel
			}
		}
	}
	if len(syms) > 5 {
		syms = syms[:5]
	}
	return syms, symFile
}

func checkCandidateCallers(s *inFlightRunState, sigBreaks map[string]bool) {
	if len(s.muts.candidateCallerFiles) == 0 {
		return
	}
	syms, symFile := collectTouchedCallerSymbols(s)
	if len(syms) == 0 {
		return
	}
	cov := yctca.CoverageSummary{Root: s.env.absRoot, StructuralRoute: "degraded(no-index)"}
	if _, statErr := os.Stat(filepath.Join(s.env.absRoot, ".codegraph")); statErr == nil {
		cov.CodeGraphReady = true
		cov.StructuralRoute = "codegraph+serena"
		checkHighFanInCallers(s, syms, symFile, sigBreaks)
	}
	s.env.rep.SerenaDirectives = yctca.BuildSerenaDirectives(syms, cov)
}

func checkHighFanInCallers(s *inFlightRunState, syms []string, symFile map[string]string, sigBreaks map[string]bool) {
	fanInThresh := s.env.pol.Runtime.FanInWarnThreshold
	if fanInThresh <= 0 {
		fanInThresh = 10
	}
	for _, sym := range syms {
		imp := s.env.ca.SymbolCallersFast(s.env.ctx, s.env.absRoot, sym, 15)
		if !imp.Initialized || len(imp.Callers) == 0 {
			continue
		}
		s.env.rep.Impacts = append(s.env.rep.Impacts, imp)
		if len(imp.Callers) >= fanInThresh && !sigBreaks[sym] {
			s.emitUnique(Issue{
				RuleID: policy.RuleHighFanInSymbol, Stage: policy.StageInFlight, File: symFile[sym], Symbol: sym,
				Message: "high-fan-in exported symbol " + sym + " has " + strconv.Itoa(len(imp.Callers)) + " recorded caller(s) (>= threshold " + strconv.Itoa(fanInThresh) + "); verify signature & contract compatibility with Serena",
			})
		}
	}
}

func (s *inFlightRunState) finalizeAstParseCheck(touchedRelPaths []string) {
	if s.ast.astFailed {
		return
	}
	detail := normalizeRelPath(s.env.absRoot, s.env.opts.TargetFile)
	if len(touchedRelPaths) > 0 {
		detail = strings.Join(touchedRelPaths, ",")
	}
	if s.ast.astParsedCount > 0 {
		setCheck(s.env.rep, "ast_parse", "pass", detail)
		return
	}
	if s.ast.astHeuristicCount > 0 {
		for _, t := range s.ast.tags {
			if t == "tier:syntax" {
				setCheck(s.env.rep, "ast_parse", "pass(syntax+heuristic)", detail)
				return
			}
		}
		setCheck(s.env.rep, "ast_parse", "pass(heuristic)", detail)
		return
	}
	if s.ast.unsupportedExt != "" {
		setCheck(s.env.rep, "ast_parse", "skipped", "unsupported:"+s.ast.unsupportedExt)
	}
}

func (s *inFlightRunState) runInFlightPkgBreaksAndCallers() {
	sigBreaks := make(map[string]bool)
	if len(s.muts.pkgOverlays) > 0 {
		pkgDirs := make([]string, 0, len(s.muts.pkgOverlays))
		for k := range s.muts.pkgOverlays {
			pkgDirs = append(pkgDirs, k)
		}
		sort.Strings(pkgDirs)
		for _, pkgRel := range pkgDirs {
			collectInHookPkgSigBreaks(s.env.ctx, s.env.absRoot, pkgRel, s.muts.pkgOverlays[pkgRel], sigBreaks, s.emitUnique)
		}
	}
	checkCandidateCallers(s, sigBreaks)
}

func (s *inFlightRunState) recordScopeDriftIfNeeded(pendingDriftPlan PlanInput, pendingCurrentExtra, touchedRelPaths []string) {
	if pendingDriftPlan.ID == "" {
		return
	}
	allExtra := updateSessionScopeExtra(s.env.absRoot, s.env.opts.SessionID, pendingDriftPlan.ID, pendingCurrentExtra, s.env.opts.ReadOnly || s.ast.astFailed)
	if len(allExtra) > s.env.pol.Runtime.ScopeDriftExtraMax {
		appendIssue(s.env.rep, s.env.pol, Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StageInFlight, File: touchedRelPaths[0],
			Message: fmt.Sprintf("editing %d file(s) outside Pre-Flight plan %s (%s; threshold scope_drift_extra_files=%d)", len(allExtra), pendingDriftPlan.ID, strings.Join(allExtra, ", "), s.env.pol.Runtime.ScopeDriftExtraMax),
		})
	}
}

// RunInFlightWithOptions runs fail-closed hook payload checks, diff-scoped multi-file AST/API audits, and Top-K retrieval.
func RunInFlightWithOptions(
	ctx context.Context,
	root string,
	opts HookOptions,
	ca CodeIntelClient,
	ret RuleRetriever,
) (GateReport, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	pol, sources, err := policy.LoadEffective(absRoot)
	if err != nil {
		return GateReport{}, err
	}
	ca = resolveCodeIntelClient(ca)
	if isNilInterface(ret) {
		ret = retrieval.NewEngine()
	}

	rep := newBaseReport(policy.StageInFlight, absRoot, opts.SessionID, pol, sources)
	if opts.CaptureFindings {
		rep.RawIssues = new([]Issue)
	}
	mutations, ok := validateHookInputs(absRoot, opts, pol, &rep)
	if !ok {
		FinalizeGateReport(&rep)
		return rep, nil
	}

	touchedRelPaths := collectHookTouchedPaths(absRoot, mutations)
	pendingDriftPlan, pendingCurrentExtra := computeHookPendingDrift(ctx, absRoot, opts.SessionID, touchedRelPaths, &rep)
	st := newInFlightRunState(inFlightStateInitInput{
		ctx: ctx, absRoot: absRoot, pol: pol, opts: opts, ca: ca, rep: &rep,
		mutations: mutations, touchedRelPaths: touchedRelPaths,
	})
	for _, mut := range mutations {
		st.processSingleMutation(mut)
	}
	st.runInFlightPkgBreaksAndCallers()
	runInFlightDependentTxAudit(ctx, st)
	st.recordScopeDriftIfNeeded(pendingDriftPlan, pendingCurrentExtra, touchedRelPaths)
	st.finalizeAstParseCheck(touchedRelPaths)

	qLangs := detectQueryLanguages(absRoot, touchedRelPaths)
	primaryQL := ""
	if len(qLangs) > 0 {
		primaryQL = qLangs[0]
	}
	rep.Retrieval = ret.Query(ctx, retrieval.QueryRequest{
		Stage: policy.StageInFlight, Language: primaryQL, Languages: qLangs,
		QueryText: strings.Join(st.ast.queryTokens, " "), Tags: st.ast.tags, SessionID: opts.SessionID, ReadOnly: opts.ReadOnly,
	}, pol, absRoot)
	setCheck(&rep, "qdrant_retrieval", rep.Retrieval.QdrantStatus, fmt.Sprintf("mode=%s count=%d", rep.Retrieval.SearchMode, len(rep.Retrieval.Rules)))
	FinalizeGateReport(&rep)
	return rep, nil
}

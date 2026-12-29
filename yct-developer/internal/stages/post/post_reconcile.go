package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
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
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/runner"
)

type postFlightEnv struct {
	ctx     context.Context
	absRoot string
	pol     policy.Policy
	opts    contracts.PostOptions
	ca      contracts.CodeIntelClient
	ret     contracts.RuleRetriever
	rep     *contracts.GateReport
	clf     *analyzer.RepoFileClassifier
}

type postFlightScope struct {
	cw               analyzer.ChangedWorkspace
	auditFiles       []string
	targetGoPkgs     []string
	plan             contracts.PlanInput
	hasPlan          bool
	changedSet       map[string]bool
	diffLines        map[string]map[int]bool
	changedSQLFiles  []string
	changedPkgRelSet map[string]bool
	concurrentPkgSet map[string]bool
}

type postFlightAuditState struct {
	auditedPkgDirs       map[string]bool
	emittedKeys          map[string]bool
	pendingFileMethodSRP map[string][]pendingMethodSRP
	skipHeuristicsFiles  map[string]bool
	fileClassMap         map[string]analyzer.FileClassification
	parseFailures        int
	auditedCodeFiles     int
	touchesWebOrHTTP     bool
}

type postFlightQueryHints struct {
	tagSet       map[string]struct{}
	queryFuncs   []string
	queryImports []string
}

type postFlightRunner struct {
	env   postFlightEnv
	scope postFlightScope
	audit postFlightAuditState
	query postFlightQueryHints
}

func (r *postFlightRunner) emit(iss contracts.Issue, heldLock string) {
	if iss.File != "" {
		iss.File = contracts.NormalizeRelPath(r.env.absRoot, iss.File)
	}
	if spec, ok := policy.CanonicalFamilyForRule(iss.RuleID); ok {
		iss.CanonicalFamily = string(spec.Family)
		iss.DedupKey = policy.BuildCanonicalDedupKey(spec.Family, iss.File, iss.Symbol, iss.Line, spec.SymbolScoped)
	}
	symNorm := contracts.NormalizeTargetSym(iss.Symbol)
	key := iss.RuleID + "|" + filepath.ToSlash(iss.File) + "|" + strconv.Itoa(iss.Line) + "|" + symNorm
	if (iss.RuleID == policy.RuleIgnoredErrorRisk || iss.RuleID == policy.RuleIOInsideLock) && iss.Line > 0 {
		key = iss.RuleID + "|" + filepath.ToSlash(iss.File) + "|" + strconv.Itoa(iss.Line)
	}
	if iss.DedupKey != "" && iss.CanonicalFamily == string(policy.FamilyFunctionComplexity) {
		key = iss.DedupKey
	}
	unique := !r.audit.emittedKeys[key]
	r.audit.emittedKeys[key] = true
	if heldLock != "" && !iss.Waived {
		lockKey := iss.RuleID + "|" + iss.File + "|" + iss.Symbol + "|" + heldLock
		unique = unique && !r.audit.emittedKeys[lockKey]
		r.audit.emittedKeys[lockKey] = true
	}
	contracts.AppendObservedIssue(r.env.rep, r.env.pol, iss, unique)
}

func (r *postFlightRunner) emitUnique(iss contracts.Issue) { r.emit(iss, "") }

func (r *postFlightRunner) initScope() {
	r.scope.cw = analyzer.CollectChangedWorkspace(r.env.ctx, r.env.absRoot, r.env.opts.BaseRef)
	switch {
	case r.scope.cw.GitError != "":
		contracts.SetCheck(r.env.rep, "git_scope", "error", r.scope.cw.GitError)
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{RuleID: policy.RuleGitScopeError, Stage: policy.StagePostFlight, Message: r.scope.cw.GitError})
	case !r.scope.cw.IsGitRepo && !r.env.opts.AuditAll && len(r.env.opts.Packages) == 0:
		msg := r.env.absRoot + " is not a git repository; pass --audit or --pkg to specify Post-Flight scope"
		contracts.SetCheck(r.env.rep, "git_scope", "block", msg)
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{RuleID: policy.RuleGitScopeError, Stage: policy.StagePostFlight, Message: msg})
	case !r.scope.cw.IsGitRepo:
		contracts.SetCheck(r.env.rep, "git_scope", "skipped(non-git)", fmt.Sprintf("audit=%v pkgs=%d", r.env.opts.AuditAll, len(r.env.opts.Packages)))
	default:
		contracts.SetCheck(r.env.rep, "git_scope", "pass", fmt.Sprintf("changed_files=%d deleted=%d go_pkgs=%d", len(r.scope.cw.ChangedFiles), len(r.scope.cw.DeletedFiles), len(r.scope.cw.AffectedGoPackages)))
	}
	r.scope.auditFiles = r.scope.cw.ChangedFiles
	if r.env.opts.AuditAll {
		r.scope.auditFiles = contracts.CollectAllRepoFiles(r.env.absRoot, r.env.clf)
	}
	r.scope.targetGoPkgs = filterExistingPkgDirs(r.env.absRoot, r.scope.cw.AffectedGoPackages)
	for _, p := range r.env.opts.Packages {
		if p = strings.TrimSpace(p); p != "" {
			r.scope.targetGoPkgs = contracts.AppendUniqueStr(r.scope.targetGoPkgs, p)
		}
	}
}

func (r *postFlightRunner) discoverCodeIntel() {
	if len(r.scope.cw.ChangedFiles) == 0 && len(r.scope.cw.DeletedFiles) == 0 {
		return
	}
	cov := r.env.ca.Coverage(r.env.ctx, r.env.absRoot)
	r.env.rep.Coverage = &cov
	if strings.HasPrefix(cov.StructuralRoute, "degraded(") {
		contracts.SetCheck(r.env.rep, "yct_ca_coverage", "degraded", cov.StructuralRoute)
		if r.env.pol.Runtime.FailOnDegradedCA {
			contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{
				RuleID: policy.RuleParseOrIOError, Stage: policy.StagePostFlight,
				Message: fmt.Sprintf("yct-ca structural index is %s (%s) while fail_on_degraded_yct_ca=true", cov.StructuralRoute, cov.Warning),
			})
		}
	} else {
		contracts.SetCheck(r.env.rep, "yct_ca_coverage", "pass", cov.StructuralRoute)
	}
	if !cov.CodeGraphReady {
		return
	}
	queryFiles := append(append([]string(nil), r.scope.cw.ChangedFiles...), r.scope.cw.DeletedFiles...)
	aff := r.env.ca.AffectedTests(r.env.ctx, r.env.absRoot, queryFiles)
	r.env.rep.AffectedTests = &aff
	for _, tf := range aff.AffectedTests {
		if strings.HasSuffix(tf, "_test.go") {
			if d := pkgDirFromRel(tf); contracts.DirExists(r.env.absRoot, d) {
				r.scope.targetGoPkgs = contracts.AppendUniqueStr(r.scope.targetGoPkgs, d)
			}
		}
	}
	affDetail := fmt.Sprintf("discovered=%d", len(aff.AffectedTests))
	if aff.Truncated {
		affDetail += " truncated=true"
	}
	contracts.SetCheck(r.env.rep, "affected_tests_discovery", "pass", affDetail)
}

func (r *postFlightRunner) checkPlanConformance() {
	if r.env.opts.SkipPlanCheck && !r.env.opts.PlanExplicit {
		contracts.SetCheck(r.env.rep, "plan_conformance", "skipped", "review mode (diff-only; no Pre-Flight plan check)")
		return
	}
	var planErr error
	if r.env.opts.PlanExplicit && strings.TrimSpace(r.env.opts.PlanID) == "" {
		planErr = fmt.Errorf("explicit --plan flag requires a non-empty plan ID or 'latest'")
	} else {
		r.scope.plan, r.scope.hasPlan, planErr = contracts.LoadPlanSnapshotForSession(r.env.absRoot, r.env.opts.PlanID, r.env.opts.SessionID)
	}
	if planErr != nil {
		contracts.SetCheck(r.env.rep, "plan_conformance", "block", planErr.Error())
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight, SeverityMode: contracts.SeverityForceBlock, Message: planErr.Error()})
		return
	}
	if r.scope.hasPlan {
		r.env.rep.PlanID = r.scope.plan.ID
		checkPlanDriftWithContext(r.env.ctx, r.env.rep, r.env.pol, r.env.absRoot, r.scope.plan, r.scope.cw)
		return
	}
	if r.env.pol.EffectiveStrict(r.env.opts.Strict) && !r.env.opts.AuditAll {
		contracts.SetCheck(r.env.rep, "plan_conformance", "audit_required", "missing Pre-Flight plan in strict/CI mode")
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight, Severity: policy.SeverityAuditRequired,
			ReasonCode: "missing_preflight_plan", SeverityMode: contracts.SeverityPreserveExact,
			Message: "strict/CI mode requires an approved Pre-Flight plan (run `yct-developer pre` or pass `--plan <id>`)",
		})
		return
	}
	contracts.SetCheck(r.env.rep, "plan_conformance", "skipped", "no Pre-Flight plan provided")
}

func (r *postFlightRunner) runWireCompatCheck() {
	wireCompatStatus := "skipped"
	if r.scope.cw.IsGitRepo && len(r.scope.changedPkgRelSet) > 0 {
		wireCompatStatus = "pass"
		baseRef := r.env.opts.BaseRef
		if baseRef == "" {
			baseRef = "HEAD"
		}
		pkgList := make([]string, 0, len(r.scope.changedPkgRelSet))
		for p := range r.scope.changedPkgRelSet {
			pkgList = append(pkgList, p)
		}
		sort.Strings(pkgList)
		wireMutations, publicBreaks := 0, 0
		for _, pkgRel := range pkgList {
			absPkgDir := r.env.absRoot
			if pkgRel != "." {
				absPkgDir = filepath.Join(r.env.absRoot, pkgRel)
			}
			wMut, pBrk := collectPkgSigBreaks(r.env.ctx, r.emitUnique, r.env.absRoot, baseRef, pkgRel, readPackageProdGoFiles(absPkgDir))
			wireMutations += wMut
			publicBreaks += pBrk
			if pBrk > 0 {
				wireCompatStatus = "block"
			} else if wMut > 0 && wireCompatStatus != "block" {
				wireCompatStatus = "audit_required"
			}
		}
		contracts.SetCheck(r.env.rep, "wire_compat", wireCompatStatus, fmt.Sprintf("packages=%d wire_mutations=%d public_breaks=%d", len(pkgList), wireMutations, publicBreaks))
	} else {
		contracts.SetCheck(r.env.rep, "wire_compat", "skipped", "no changed Go packages")
	}
	r.env.rep.WireCompatStatus = wireCompatStatus
	if r.audit.parseFailures > 0 {
		contracts.SetCheck(r.env.rep, "ast_parse", "block", fmt.Sprintf("%d file(s) failed read or parse", r.audit.parseFailures))
	} else {
		contracts.SetCheck(r.env.rep, "ast_parse", "pass", fmt.Sprintf("audited=%d skipped=%d", r.audit.auditedCodeFiles, r.env.rep.FileAudit.SkippedTotal))
	}
}

func (r *postFlightRunner) runPackageSemanticsCheck() {
	sortedPkgDirs := make([]string, 0, len(r.audit.auditedPkgDirs))
	for d := range r.audit.auditedPkgDirs {
		sortedPkgDirs = append(sortedPkgDirs, d)
	}
	sort.Strings(sortedPkgDirs)
	pkgErrCount, typeErrCount := 0, 0
	pkgSemanticsOK := make(map[string]bool, len(sortedPkgDirs))
	goLoads := r.env.opts.GoLoads
	if goLoads == nil {
		goLoads = contracts.NewGoLoads(r.env.ctx)
	}
	goLoads.PreloadPackages(sortedPkgDirs)
	for _, pkgDir := range sortedPkgDirs {
		pkgFindings, typeErrs, pkgErr := goLoads.AnalyzePackage(pkgDir, r.env.pol.Runtime)
		if pkgErr != nil {
			pkgErrCount++
			continue
		}
		pkgSemanticsOK[pkgDir] = true
		typeErrCount += len(typeErrs)
		scopeMode := diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo)
		emitPostPkgSemanticFindings(postPkgFindingsInput{
			pkgFindings: pkgFindings, absRoot: r.env.absRoot, scopeMode: scopeMode,
			auditFailOnNewOnly: r.isAuditBaselineRepoMode(),
			changedSet:         r.scope.changedSet, diffLines: r.scope.diffLines,
			skipHeuristicsFiles: r.audit.skipHeuristicsFiles, emitUnique: r.emitUnique, emit: r.emit,
		})
	}
	flushPendingMethodSRP(flushMethodSRPInput{
		pending: r.audit.pendingFileMethodSRP, pkgSemanticsOK: pkgSemanticsOK, absRoot: r.env.absRoot,
		scopeMode: diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo), auditFailOnNewOnly: r.isAuditBaselineRepoMode(),
		changedSet: r.scope.changedSet, diffLines: r.scope.diffLines, emitUnique: r.emitUnique,
	})
	if pkgErrCount > 0 || typeErrCount > 0 {
		contracts.SetCheck(r.env.rep, "go_types_semantics", "degraded", fmt.Sprintf("packages=%d pkg_errors=%d type_errors=%d", len(sortedPkgDirs), pkgErrCount, typeErrCount))
	} else {
		contracts.SetCheck(r.env.rep, "go_types_semantics", "pass", fmt.Sprintf("packages=%d", len(sortedPkgDirs)))
	}
}

func collectSQLAndGoAuditFiles(r *postFlightRunner) ([]string, []string) {
	if !r.env.opts.AuditAll {
		return r.scope.changedSQLFiles, r.scope.cw.ChangedGoFiles
	}
	var sqlFiles, goFiles []string
	for _, rel := range r.scope.auditFiles {
		low := strings.ToLower(rel)
		if strings.HasSuffix(low, ".sql") {
			sqlFiles = append(sqlFiles, rel)
		} else if strings.HasSuffix(low, ".go") {
			goFiles = append(goFiles, rel)
		}
	}
	return sqlFiles, goFiles
}

func (r *postFlightRunner) isAuditBaselineRepoMode() bool {
	return r.env.opts.AuditAll && r.env.opts.FailOnNewOnly && r.scope.cw.IsGitRepo
}

func (r *postFlightRunner) baseRefForDiff() string {
	if r.env.opts.BaseRef != "" {
		return r.env.opts.BaseRef
	}
	return "HEAD"
}

func (r *postFlightRunner) newBaselineFilterForRel(rel string, scopeMode diff.DiffScopeMode) *diff.FileDiffBaselineFilter {
	fullPath := filepath.Join(r.env.absRoot, rel)
	src, err := os.ReadFile(fullPath)
	if err != nil {
		return nil
	}
	baseSrc, _ := loadBaseSrcForDiff(r, rel, r.baseRefForDiff(), false)
	isGo := strings.HasSuffix(strings.ToLower(rel), ".go")
	return diff.NewFileDiffBaselineFilter(diff.FileDiffBaselineFilterInput{
		ScopeMode: scopeMode, IsGo: isGo,
		AbsRoot: r.env.absRoot, FullPath: fullPath, RelPath: rel,
		Src: src, BaseSrc: baseSrc, Rt: r.env.pol.Runtime, Clf: r.env.clf, FileHunkLines: r.scope.diffLines[rel],
	})
}

func runSQLAuditChecks(r *postFlightRunner) {
	sqlFilesForAudit, goFilesForAudit := collectSQLAndGoAuditFiles(r)
	if !r.env.opts.AuditAll && len(sqlFilesForAudit) == 0 && len(goFilesForAudit) == 0 {
		return
	}
	auditBaselineMode := r.isAuditBaselineRepoMode()
	scopeMode := diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo)
	filters := make(map[string]*diff.FileDiffBaselineFilter)
	for _, sf := range analyzer.AnalyzeSQLMigrationsAndGo(r.env.absRoot, sqlFilesForAudit, goFilesForAudit) {
		sfRel := contracts.NormalizeRelPath(r.env.absRoot, sf.File)
		if !r.env.opts.AuditAll && len(r.scope.changedSet) > 0 && strings.HasSuffix(strings.ToLower(sfRel), ".sql") && !r.scope.changedSet[sfRel] {
			continue
		}
		isBaseline := false
		if scopeMode != diff.DiffScopeAuditAll && scopeMode != diff.DiffScopeNoGit {
			if auditBaselineMode && !r.scope.changedSet[sfRel] {
				isBaseline = true
			} else {
				bf, ok := filters[sfRel]
				if !ok {
					bf = r.newBaselineFilterForRel(sfRel, scopeMode)
					filters[sfRel] = bf
				}
				if bf != nil && bf.IsBaseline(sf) {
					isBaseline = true
				}
			}
		}
		if isBaseline {
			r.emitUnique(contracts.Issue{
				RuleID: sf.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
				Confidence: sf.Confidence, Scope: "baseline", File: sf.File, Line: sf.Line, Symbol: sf.Symbol,
				Message: "[baseline] " + sf.Message, Waived: true, WaiveNote: "pre-existing finding outside changed git hunks",
			})
			continue
		}
		scope := "diff"
		if scopeMode == diff.DiffScopeAuditAll {
			scope = ""
		}
		r.emitUnique(contracts.Issue{
			RuleID: sf.RuleID, Stage: policy.StagePostFlight, Confidence: sf.Confidence, Scope: scope,
			File: sf.File, Line: sf.Line, Symbol: sf.Symbol, Message: sf.Message,
		})
	}
}

func (r *postFlightRunner) runSQLAndCrossEndChecks() {
	runSQLAuditChecks(r)
	if r.env.opts.AuditAll || r.audit.touchesWebOrHTTP {
		var scopeFE []string
		if !r.env.opts.AuditAll {
			scopeFE = r.scope.cw.ChangedFiles
		}
		auditBaselineMode := r.isAuditBaselineRepoMode()
		scopeMode := diff.ResolveDiffScopeMode(r.env.opts, r.scope.cw.IsGitRepo)
		filters := make(map[string]*diff.FileDiffBaselineFilter)
		for _, cf := range analyzer.AnalyzeCrossEndHTTPContracts(r.env.absRoot, scopeFE) {
			cfRel := contracts.NormalizeRelPath(r.env.absRoot, cf.File)
			if auditBaselineMode {
				isBaseline := !r.scope.changedSet[cfRel]
				if !isBaseline && scopeMode != diff.DiffScopeAuditAll && scopeMode != diff.DiffScopeNoGit {
					bf, ok := filters[cfRel]
					if !ok {
						bf = r.newBaselineFilterForRel(cfRel, scopeMode)
						filters[cfRel] = bf
					}
					if bf != nil && bf.IsBaseline(cf) {
						isBaseline = true
					}
				}
				if isBaseline {
					r.emitUnique(contracts.Issue{
						RuleID: cf.RuleID, Stage: policy.StagePostFlight, Severity: policy.SeverityAdvisory,
						Confidence: cf.Confidence, Scope: "baseline", File: cf.File, Line: cf.Line, Symbol: cf.Symbol,
						Message: "[baseline] " + cf.Message, Waived: true, WaiveNote: "pre-existing repo baseline finding",
					})
					continue
				}
			}
			r.emitUnique(contracts.Issue{RuleID: cf.RuleID, Stage: policy.StagePostFlight, Confidence: cf.Confidence, Scope: "diff", File: cf.File, Line: cf.Line, Symbol: cf.Symbol, Message: cf.Message})
		}
	}
	checkChangedTestCoverage(r.env.rep, r.env.pol, r.env.absRoot, r.scope.cw, r.audit.fileClassMap)
}

func collectRequiredResolutionTests(r *postFlightRunner) []string {
	if !r.scope.hasPlan {
		return nil
	}
	var required []string
	for _, rr := range r.scope.plan.RuleResolutions {
		tn := strings.TrimSpace(rr.TestName)
		if tn == "" {
			continue
		}
		required = contracts.AppendUniqueStr(required, tn)
		if hash := strings.IndexByte(tn, '#'); hash >= 0 {
			wantPkg := normalizeResolutionTestPkg(tn[:hash])
			if wantPkg != "" && contracts.DirExists(r.env.absRoot, "./"+wantPkg) {
				r.scope.targetGoPkgs = contracts.AppendUniqueStr(r.scope.targetGoPkgs, "./"+wantPkg)
			}
		}
	}
	return required
}

func runGoModuleSuites(r *postFlightRunner, modPackages map[string]*modPkgGroup, observedTests, observedPkgTests map[string]string) postSuiteStepSummary {
	var total postSuiteStepSummary
	if len(r.scope.targetGoPkgs) > 0 && len(modPackages) == 0 {
		total.execFailed, total.buildVetRan, total.buildVetFailed = true, true, true
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{
			RuleID: policy.RuleBuildAndVet, Stage: policy.StagePostFlight,
			Message: fmt.Sprintf("target Go package(s) [%s] have no enclosing go.mod in %s; cannot verify build/tests", strings.Join(r.scope.targetGoPkgs, ", "), r.env.absRoot),
		})
	}
	modRoots := make([]string, 0, len(modPackages))
	for mr := range modPackages {
		modRoots = append(modRoots, mr)
	}
	sort.Strings(modRoots)
	for _, modRoot := range modRoots {
		pkgs := modPackages[modRoot]
		steps := runner.RunGoSuite(r.env.ctx, modRoot, pkgs.all, pkgs.concurrent, r.env.opts.RunBench, r.env.pol.ExecutionLimits)
		r.env.rep.Execution = append(r.env.rep.Execution, steps...)
		stRes := collectPostSuiteSteps(postSuiteStepsInput{
			steps: steps, modRoot: modRoot, absRoot: r.env.absRoot, diffLines: r.scope.diffLines,
			auditAll: r.env.opts.AuditAll && !r.isAuditBaselineRepoMode(), pol: r.env.pol, rep: r.env.rep,
			observedTests: observedTests, observedPkgTests: observedPkgTests,
		})
		total.buildVetRan = total.buildVetRan || stRes.buildVetRan
		total.buildVetFailed = total.buildVetFailed || stRes.buildVetFailed
		total.ranGoTest = total.ranGoTest || stRes.ranGoTest
		total.execFailed = total.execFailed || stRes.execFailed
	}
	return total
}

func executeModuleTestSuites(r *postFlightRunner, requiredTests []string, nonGoSteps []runner.StepResult) {
	modPackages := groupPackagesByModule(r.env.absRoot, r.scope.targetGoPkgs, r.scope.concurrentPkgSet)
	observedTests := make(map[string]string)
	observedPkgTests := make(map[string]string)
	summary := runGoModuleSuites(r, modPackages, observedTests, observedPkgTests)
	updateBuildVetCheck(r, summary.buildVetRan, summary.buildVetFailed, len(modPackages))
	if len(requiredTests) > 0 && VerifyRequiredResolutionTestsPassed(r.env.rep, r.env.pol, requiredTests, summary.ranGoTest, observedTests, observedPkgTests) {
		summary.execFailed = true
	}
	nonGoExecuted := recordNonGoExecutionSteps(r, nonGoSteps, &summary.execFailed)
	switch {
	case summary.execFailed:
		contracts.SetCheck(r.env.rep, "execution_suite", "block", "one or more build/vet/test/race steps failed")
	case len(modPackages) == 0 && nonGoExecuted == 0:
		contracts.SetCheck(r.env.rep, "execution_suite", "skipped", "no test suites executed")
	default:
		contracts.SetCheck(r.env.rep, "execution_suite", "pass", fmt.Sprintf("modules=%d go_pkgs=%d non_go=%d", len(modPackages), len(r.scope.targetGoPkgs), nonGoExecuted))
	}
}

func recordNonGoExecutionSteps(r *postFlightRunner, nonGoSteps []runner.StepResult, execFailed *bool) int {
	nonGoExecuted := 0
	for _, st := range nonGoSteps {
		r.env.rep.Execution = append(r.env.rep.Execution, st)
		if !st.Skipped {
			nonGoExecuted++
			if !st.Passed {
				*execFailed = true
				contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{RuleID: policy.RuleAffectedUnitTests, Stage: policy.StagePostFlight, Message: st.Name + " failed:\n" + st.Output})
			}
		}
	}
	return nonGoExecuted
}

func updateBuildVetCheck(r *postFlightRunner, buildVetRan, buildVetFailed bool, modCount int) {
	switch {
	case buildVetFailed:
		r.env.rep.BuildVetStatus = "fail"
		contracts.SetCheck(r.env.rep, "build_and_vet", "block", "go test -run '^$' or go vet failed")
	case buildVetRan:
		r.env.rep.BuildVetStatus = "pass"
		contracts.SetCheck(r.env.rep, "build_and_vet", "pass", fmt.Sprintf("modules=%d go_pkgs=%d (go vet + go test -run '^$')", modCount, len(r.scope.targetGoPkgs)))
	default:
		r.env.rep.BuildVetStatus = "skipped"
		contracts.SetCheck(r.env.rep, "build_and_vet", "skipped", "no Go modules compiled")
	}
}

func emitRequiredTestSkipOrMissingBlock(r *postFlightRunner, requiredTests []string, msgPrefix, msgSuffix string) {
	for _, reqTest := range requiredTests {
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
			Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock, Symbol: reqTest,
			Message: msgPrefix + reqTest + msgSuffix,
		})
	}
}

func (r *postFlightRunner) runExecutionSuites() {
	requiredTests := collectRequiredResolutionTests(r)
	r.env.rep.BuildVetStatus = "skipped"
	var nonGoSteps []runner.StepResult
	if !r.env.opts.SkipExec {
		nonGoSteps = runner.RunNonGoSuites(r.env.ctx, r.env.absRoot, r.scope.cw.ChangedFiles, r.env.pol.ExecutionLimits)
	}
	if r.env.opts.SkipExec {
		if !r.env.opts.AuditAll && len(requiredTests) > 0 && len(r.scope.cw.ChangedFiles) > 0 {
			emitRequiredTestSkipOrMissingBlock(r, requiredTests, "cannot use --skip-exec when Pre-Flight rule_resolutions bind regression test \"", "\" and code changed")
			contracts.SetCheck(r.env.rep, "execution_suite", "block", "--skip-exec prohibited with bound rule_resolution test_name")
		} else {
			contracts.SetCheck(r.env.rep, "execution_suite", "skipped", "--skip-exec supplied")
		}
		contracts.SetCheck(r.env.rep, "build_and_vet", "skipped", "--skip-exec supplied")
		return
	}
	if len(r.scope.targetGoPkgs) == 0 && len(nonGoSteps) == 0 {
		if len(requiredTests) > 0 {
			emitRequiredTestSkipOrMissingBlock(r, requiredTests, "required regression test \"", "\" did not run (no target Go packages discovered)")
			contracts.SetCheck(r.env.rep, "execution_suite", "block", "required regression tests did not execute")
		} else if len(r.scope.cw.ChangedGoFiles) > 0 {
			contracts.SetCheck(r.env.rep, "execution_suite", "skipped", "only deleted/empty Go packages")
		} else {
			contracts.SetCheck(r.env.rep, "execution_suite", "skipped", "no affected test packages")
		}
		contracts.SetCheck(r.env.rep, "build_and_vet", "skipped", "no affected Go packages")
		return
	}
	executeModuleTestSuites(r, requiredTests, nonGoSteps)
}

func runOutboxScopeCheck(r *postFlightRunner) {
	if !r.env.opts.AuditAll && !r.env.opts.DeepReview && !changedTouchesOutbox(r.env.absRoot, r.scope.cw.ChangedGoFiles) {
		return
	}
	allFiles := r.scope.auditFiles
	if !r.env.opts.AuditAll {
		allFiles = contracts.CollectAllRepoFiles(r.env.absRoot, r.env.clf)
	}
	var scopeFilter map[string]bool
	if !r.env.opts.AuditAll && len(r.scope.cw.ChangedGoFiles) > 0 {
		scopeFilter = make(map[string]bool, len(r.scope.cw.ChangedGoFiles))
		for _, f := range r.scope.cw.ChangedGoFiles {
			scopeFilter[f] = true
		}
	}
	if r.isAuditBaselineRepoMode() {
		checkOutboxTopicWiringWithBaseline(r.env.rep, r.env.pol, r.env.absRoot, allFiles, scopeFilter, true, r.scope.changedSet, r.scope.diffLines)
		return
	}
	checkOutboxTopicWiringFiltered(r.env.rep, r.env.pol, r.env.absRoot, allFiles, scopeFilter)
}

func (r *postFlightRunner) runOutboxAndRetrieval() {
	runOutboxScopeCheck(r)
	if r.audit.touchesWebOrHTTP {
		contracts.AppendIssue(r.env.rep, r.env.pol, contracts.Issue{
			RuleID: policy.RuleBrowserRealE2EReminder, Stage: policy.StagePostFlight,
			Message: "changed files touch UI/HTTP endpoints; ensure real browser/Hub E2E verification (not only jsdom/mock) before declaring E2E pass",
		})
	}
	tags := make([]string, 0, len(r.query.tagSet))
	for t := range r.query.tagSet {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	queryParts := make([]string, 0, len(r.scope.cw.ChangedFiles)+2)
	if q := strings.TrimSpace(r.env.opts.Query); q != "" {
		queryParts = append(queryParts, q)
	}
	queryParts = append(queryParts, r.scope.cw.ChangedFiles...)
	if len(queryParts) == 0 {
		queryParts = append(queryParts, r.query.queryFuncs...)
		queryParts = append(queryParts, r.query.queryImports...)
	}
	queryParts = append(queryParts, "plan drift audit verify race")
	qLangs := contracts.DetectQueryLanguages(r.env.absRoot, r.scope.auditFiles)
	primaryLang := ""
	if len(qLangs) > 0 {
		primaryLang = qLangs[0]
	}
	r.env.rep.Retrieval = r.env.ret.Query(r.env.ctx, retrieval.QueryRequest{
		Stage: policy.StagePostFlight, Language: primaryLang, Languages: qLangs,
		QueryText: strings.Join(queryParts, " "), Tags: tags, SessionID: r.env.opts.SessionID, ReadOnly: r.env.opts.ReadOnly || r.env.opts.SkipExec,
	}, r.env.pol, r.env.absRoot)
	contracts.SetCheck(r.env.rep, "qdrant_retrieval", r.env.rep.Retrieval.QdrantStatus, fmt.Sprintf("mode=%s count=%d", r.env.rep.Retrieval.SearchMode, len(r.env.rep.Retrieval.Rules)))
	contracts.FinalizeGateReportWithStrict(r.env.rep, r.env.pol.EffectiveStrict(r.env.opts.Strict))
}

// RunPostFlight validates Plan-vs-Code conformance, diff AST audits, affected tests,
// throttled Go build/vet/test/targeted-race/bench, and Top-K post audit rules.
func RunPostFlight(
	ctx context.Context,
	root string,
	opts contracts.PostOptions,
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
	pol.ApplyPostDesignSeverity(opts.Strict)
	rep := contracts.NewBaseReport(policy.StagePostFlight, absRoot, opts.SessionID, pol, sources)
	rep.FailOnNewOnly = opts.FailOnNewOnly
	if opts.CaptureFindings {
		rep.RawIssues = new([]contracts.Issue)
	}
	r := &postFlightRunner{
		env: postFlightEnv{
			ctx: ctx, absRoot: absRoot, pol: pol, opts: opts, ca: ca, ret: ret, rep: &rep,
			clf: analyzer.NewRepoFileClassifier(absRoot, pol.Runtime),
		},
		scope: postFlightScope{
			concurrentPkgSet: make(map[string]bool),
			changedPkgRelSet: make(map[string]bool),
		},
		audit: postFlightAuditState{
			auditedPkgDirs:       make(map[string]bool),
			emittedKeys:          make(map[string]bool),
			pendingFileMethodSRP: make(map[string][]pendingMethodSRP),
			skipHeuristicsFiles:  make(map[string]bool),
			fileClassMap:         make(map[string]analyzer.FileClassification),
		},
		query: postFlightQueryHints{
			tagSet: make(map[string]struct{}),
		},
	}
	r.initScope()
	r.discoverCodeIntel()
	r.checkPlanConformance()
	auditWorkspaceFiles(r)
	r.runWireCompatCheck()
	r.runPackageSemanticsCheck()
	r.runSQLAndCrossEndChecks()
	r.runExecutionSuites()
	r.runOutboxAndRetrieval()
	return rep, nil
}

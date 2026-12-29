package post

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func checkPlanBranchAndDigest(rep *contracts.GateReport, pol policy.Policy, plan contracts.PlanInput, cw analyzer.ChangedWorkspace) {
	if plan.GitBranch != "" && cw.IsGitRepo && cw.GitBranch != "" && plan.GitBranch != cw.GitBranch {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:  policy.RulePlanVsCodeDrift,
			Stage:   policy.StagePostFlight,
			Message: fmt.Sprintf("Pre-Flight plan %s was created on branch %q, but current branch is %q; re-run `yct-developer pre`", plan.ID, plan.GitBranch, cw.GitBranch),
		})
	}
	if plan.ID != "" && (plan.PlanSHA256 == "" || plan.ReportSHA256 == "") {
		contracts.SetCheck(rep, "plan_conformance", "block", "missing snapshot digest")
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
			Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock,
			Message: fmt.Sprintf("Pre-Flight plan %s is missing verification digest (plan_sha256/report_sha256); re-run `yct-developer pre`", plan.ID),
		})
	}
	if plan.PlanSHA256 != "" {
		checkPlan := plan
		checkPlan.PlanSHA256 = ""
		if raw, err := json.Marshal(checkPlan); err == nil {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:16]) != plan.PlanSHA256 {
				contracts.SetCheck(rep, "plan_conformance", "block", "snapshot digest mismatch")
				contracts.AppendIssue(rep, pol, contracts.Issue{
					RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
					Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock,
					Message: fmt.Sprintf("Pre-Flight plan %s snapshot digest mismatch (manual tampering detected); re-run `yct-developer pre`", plan.ID),
				})
			}
		}
	}
}

func checkPlanFileScope(rep *contracts.GateReport, pol policy.Policy, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace) map[string]bool {
	declared := make(map[string]bool, len(plan.TargetFiles))
	for _, f := range plan.TargetFiles {
		declared[contracts.NormalizeRelPath(root, f)] = true
	}
	var extraFiles []string
	for _, cf := range cw.ChangedFiles {
		if !strings.HasPrefix(cf, ".yct-dev/") && len(declared) > 0 && !declared[cf] {
			extraFiles = append(extraFiles, cf)
		}
	}
	if len(declared) > 0 && len(extraFiles) > pol.Runtime.ScopeDriftExtraMax {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID:  policy.RulePlanVsCodeDrift,
			Stage:   policy.StagePostFlight,
			Message: fmt.Sprintf("changed %d file(s) outside Pre-Flight plan (%s); threshold is %d", len(extraFiles), strings.Join(extraFiles, ", "), pol.Runtime.ScopeDriftExtraMax),
		})
	}
	if plan.ID != "" && !plan.Approved && len(cw.ChangedFiles) > 0 {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
			Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock,
			Message: fmt.Sprintf("Pre-Flight plan %s was not approved (blocked or incomplete); resolve Pre-Flight blockers before shipping", plan.ID),
		})
	}
	return declared
}

type changedPlanSymbols struct {
	reused   map[string]bool
	all      map[string]bool
	sawOnce  bool
	patterns []analyzer.PatternEvidence
}

func addPlanSymWithShort(dst map[string]bool, sym string) {
	s := contracts.NormalizeTargetSym(sym)
	if s == "" {
		return
	}
	dst[s] = true
	if idx := strings.LastIndex(s, "."); idx >= 0 && idx+1 < len(s) {
		dst[s[idx+1:]] = true
	}
}

func isGoTestEntryName(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	if len(name) == len(prefix) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(name[len(prefix):])
	return !unicode.IsLower(r)
}

func isGoTestEntrySymbol(sym string) bool {
	return isGoTestEntryName(sym, "Test") ||
		isGoTestEntryName(sym, "Benchmark") ||
		isGoTestEntryName(sym, "Fuzz") ||
		isGoTestEntryName(sym, "Example")
}

func recordGoFileSymbolsForPlan(fa analyzer.FileAnalysis, res *changedPlanSymbols) {
	for _, s := range fa.CalledSymbols {
		addPlanSymWithShort(res.reused, s)
		addPlanSymWithShort(res.all, s)
	}
	for _, s := range fa.ReferencedSymbols {
		addPlanSymWithShort(res.reused, s)
		addPlanSymWithShort(res.all, s)
	}
	for _, s := range fa.DeclaredSymbols {
		addPlanSymWithShort(res.all, s)
	}
	for _, s := range fa.Functions {
		addPlanSymWithShort(res.all, s)
		// Go test entrypoints are invoked by `go test`, never directly called in Go source.
		if fa.IsTest && isGoTestEntrySymbol(s) {
			addPlanSymWithShort(res.reused, s)
		}
	}
}

type planSymbolCollectCtx struct {
	pol             policy.Policy
	root            string
	plan            contracts.PlanInput
	declared        map[string]bool
	singleChangedGo bool
}

func collectSingleGoPlanSymbols(ctx planSymbolCollectCtx, gf string, res *changedPlanSymbols) {
	fa, aErr := analyzer.AnalyzeGoFileInRepo(ctx.root, filepath.Join(ctx.root, gf), nil, ctx.pol.Runtime)
	if aErr != nil {
		return
	}
	recordGoFileSymbolsForPlan(fa, res)
	res.sawOnce = res.sawOnce || fa.HasSyncOnce
	inScope := ctx.declared[contracts.NormalizeRelPath(ctx.root, gf)] || (len(ctx.declared) == 0 && (len(ctx.plan.TargetSymbols) > 0 || ctx.singleChangedGo))
	if !inScope {
		return
	}
	for _, ev := range fa.PatternEvidence {
		if matchesPatternTarget(ctx.plan.TargetSymbols, fa.Package, ev.Symbol) {
			res.patterns = append(res.patterns, ev)
		}
	}
}

func collectSingleNonGoPlanSymbols(root, cf string, res *changedPlanSymbols) {
	ext := strings.ToLower(filepath.Ext(cf))
	if isGoExtension(ext) {
		return
	}
	raw, rErr := os.ReadFile(filepath.Join(root, cf))
	if rErr != nil {
		return
	}
	srcStr := string(raw)
	for _, ds := range contracts.ExtractNonGoDeclaredSymbols(ext, srcStr) {
		addPlanSymWithShort(res.all, ds)
	}
	for _, rs := range extractNonGoReferencedSymbols(ext, srcStr) {
		addPlanSymWithShort(res.reused, rs)
		addPlanSymWithShort(res.all, rs)
	}
}

func collectChangedPlanSymbols(pol policy.Policy, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace, declared map[string]bool) changedPlanSymbols {
	res := changedPlanSymbols{
		reused: make(map[string]bool),
		all:    make(map[string]bool),
	}
	ctx := planSymbolCollectCtx{
		pol: pol, root: root, plan: plan, declared: declared, singleChangedGo: len(cw.ChangedGoFiles) == 1,
	}
	for _, gf := range cw.ChangedGoFiles {
		collectSingleGoPlanSymbols(ctx, gf, &res)
	}
	for _, cf := range cw.ChangedFiles {
		collectSingleNonGoPlanSymbols(root, cf, &res)
	}
	return res
}

func matchesPlanSymSet(set map[string]bool, rawSym string) bool {
	sym := contracts.NormalizeTargetSym(rawSym)
	if sym == "" {
		return false
	}
	if set[sym] {
		return true
	}
	if idx := strings.LastIndex(sym, "."); idx >= 0 {
		return set[sym[idx+1:]]
	}
	return false
}

func verifyPlanReuseAndResolutions(rep *contracts.GateReport, pol policy.Policy, plan contracts.PlanInput, syms changedPlanSymbols) {
	if len(plan.ReuseSymbols) > 0 {
		var missingReuse []string
		for _, sym := range plan.ReuseSymbols {
			sym = strings.TrimSpace(sym)
			if sym != "" && !matchesPlanSymSet(syms.reused, sym) {
				missingReuse = append(missingReuse, sym)
			}
		}
		if len(missingReuse) > 0 {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RuleDuplicationPrior, Stage: policy.StagePostFlight,
				Message: fmt.Sprintf("Pre-Flight plan declared reuse_symbols (%s) not invoked or referenced in changed files; verify no duplicate helper was introduced", strings.Join(missingReuse, ", ")),
			})
		}
	}
	for _, rr := range plan.RuleResolutions {
		ts := strings.TrimSpace(rr.TargetSymbol)
		if ts == "" || strings.EqualFold(strings.TrimSpace(rr.Status), "na") {
			continue
		}
		if !matchesPlanSymSet(syms.all, ts) {
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RulePlanVsCodeDrift, Stage: policy.StagePostFlight,
				Severity: policy.SeverityBlock, SeverityMode: contracts.SeverityForceBlock, Symbol: ts,
				Message: "Pre-Flight rule_resolution \"" + rr.RuleID + "\" target_symbol \"" + ts + "\" was not declared or referenced in changed files",
			})
		}
	}
}

func verifyPatternEvidenceList(dpLow string, patterns []analyzer.PatternEvidence, emit func(string)) {
	if (contracts.ContainsWholeToken(contracts.SplitTokenSet(dpLow), "strategy") || contracts.ContainsAny(dpLow, "策略", "表驱动", "table-driven", "table driven", "dispatch table")) &&
		!slices.ContainsFunc(patterns, func(ev analyzer.PatternEvidence) bool { return ev.Strategy }) {
		emit("Pre-Flight promised Strategy but the Go target lacks callable table dispatch or an interface call backed by a concrete implementation")
	}
	if contracts.ContainsAny(dpLow, "factory", "工厂") && !slices.ContainsFunc(patterns, func(ev analyzer.PatternEvidence) bool { return ev.Factory }) {
		emit("Pre-Flight promised Factory but the Go target lacks variant, interface or registry construction")
	}
	if contracts.ContainsAny(dpLow, "fsm", "state machine", "state-machine", "状态机") && !slices.ContainsFunc(patterns, func(ev analyzer.PatternEvidence) bool { return ev.FSM }) {
		emit("Pre-Flight promised FSM but the Go target lacks a transition table, state handler or transition guard")
	}
}

func verifyPromisedGoDesignPatterns(rep *contracts.GateReport, pol policy.Policy, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace, syms changedPlanSymbols) {
	if len(cw.ChangedGoFiles) == 0 {
		return
	}
	checkResolutionTestsInChangedFiles(rep, pol, root, plan, cw.ChangedGoFiles)
	dpLow := strings.ToLower(plan.DesignPattern)
	missing := func(message string) {
		contracts.AppendIssue(rep, pol, contracts.Issue{RuleID: policy.RuleDesignPatternSmell, Stage: policy.StagePostFlight, Message: message})
	}
	if contracts.ContainsAny(dpLow, "singleton", "单例", "sync.once") && !contracts.ContainsAny(dpLow, "inject", "注入") && !syms.sawOnce {
		missing("Pre-Flight design_pattern promised sync.Once/OnceValue singleton, but changed Go files lack sync.Once primitives in AST")
	}
	verifyPatternEvidenceList(dpLow, syms.patterns, missing)
	if contracts.ContainsAny(dpLow, "outbox", "事件驱动") && !changedTouchesOutbox(root, cw.ChangedGoFiles) {
		contracts.AppendIssue(rep, pol, contracts.Issue{
			RuleID: policy.RuleOutboxTopicWiring, Stage: policy.StagePostFlight,
			Message: "Pre-Flight design_pattern promised transactional Outbox delivery, but changed Go files contain neither EnqueuePubOutbox nor SQL outbox_events writes",
		})
	}
}

// scopeWorkspaceForPlanDrift narrows multi-round `--base` diffs to edits introduced after
// plan.HeadCommit when base -> plan.HeadCommit -> current HEAD form a forward lineage.
func scopeWorkspaceForPlanDrift(ctx context.Context, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace) analyzer.ChangedWorkspace {
	if !cw.IsGitRepo || cw.BaseCommit == "" || plan.HeadCommit == "" || cw.HeadCommit == "" || cw.BaseCommit == plan.HeadCommit {
		return cw
	}
	if !analyzer.IsGitAncestor(ctx, root, cw.BaseCommit, plan.HeadCommit) || !analyzer.IsGitAncestor(ctx, root, plan.HeadCommit, cw.HeadCommit) {
		return cw
	}
	delta := analyzer.CollectChangedWorkspace(ctx, root, plan.HeadCommit)
	if delta.GitError != "" {
		return cw
	}
	return delta
}

func CheckPlanDrift(rep *contracts.GateReport, pol policy.Policy, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace) {
	checkPlanDriftWithContext(context.Background(), rep, pol, root, plan, cw)
}

func checkPlanDriftWithContext(ctx context.Context, rep *contracts.GateReport, pol policy.Policy, root string, plan contracts.PlanInput, cw analyzer.ChangedWorkspace) {
	checkPlanBranchAndDigest(rep, pol, plan, cw)
	planCW := scopeWorkspaceForPlanDrift(ctx, root, plan, cw)
	declared := checkPlanFileScope(rep, pol, root, plan, planCW)
	if len(planCW.ChangedFiles) == 0 {
		return
	}
	if len(plan.ReuseSymbols) == 0 && len(plan.TargetSymbols) == 0 && strings.TrimSpace(plan.DesignPattern) == "" && len(plan.RuleResolutions) == 0 {
		return
	}
	syms := collectChangedPlanSymbols(pol, root, plan, planCW, declared)
	verifyPlanReuseAndResolutions(rep, pol, plan, syms)
	verifyPromisedGoDesignPatterns(rep, pol, root, plan, planCW, syms)
}

func dirHasGoTestFile(absDir string) bool {
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), "_test.go") {
			return true
		}
	}
	return false
}

func collectChangedProdDirs(absRoot string, changedGo []string, classMap map[string]analyzer.FileClassification) map[string]bool {
	prodDirs := make(map[string]bool)
	for _, gf := range changedGo {
		if strings.HasSuffix(gf, "_test.go") {
			continue
		}
		if cls, ok := classMap[gf]; ok && isSkippedCoverageClass(cls.Classification) {
			continue
		}
		if strings.HasPrefix(gf, "cmd/") && filepath.Base(gf) == "main.go" && fileLineCount(filepath.Join(absRoot, gf)) <= 45 {
			continue
		}
		prodDirs[filepath.Dir(gf)] = true
	}
	return prodDirs
}

func isSkippedCoverageClass(class analyzer.FileClass) bool {
	return class == analyzer.FileClassVendored || class == analyzer.FileClassGenerated || class == analyzer.FileClassTestFixture
}

func checkChangedTestCoverage(rep *contracts.GateReport, pol policy.Policy, absRoot string, cw analyzer.ChangedWorkspace, classMap map[string]analyzer.FileClassification) {
	if len(cw.ChangedGoFiles) == 0 {
		return
	}
	for dir := range collectChangedProdDirs(absRoot, cw.ChangedGoFiles, classMap) {
		absDir := absRoot
		if dir != "." {
			absDir = filepath.Join(absRoot, dir)
		}
		if !dirHasGoTestFile(absDir) && !isPureTypeGoPackage(absDir) {
			slashDir := filepath.ToSlash(dir)
			contracts.AppendIssue(rep, pol, contracts.Issue{
				RuleID: policy.RuleMissingTestsForChange, Stage: policy.StagePostFlight, File: slashDir,
				Message: "changed production package " + slashDir + " contains no *_test.go files; add unit tests covering new behavior",
			})
		}
	}
}

func goFileHasExecutableFunc(fullPath, name string) (parsed bool, hasExec bool) {
	src, rErr := os.ReadFile(fullPath)
	if rErr != nil {
		return false, false
	}
	if analyzer.HasGeneratedHeader(src) {
		return false, false
	}
	pf, pErr := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if pErr != nil {
		return false, true
	}
	for _, decl := range pf.Decls {
		if _, isFunc := decl.(*ast.FuncDecl); isFunc {
			return true, true
		}
	}
	foundLit := false
	ast.Inspect(pf, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			foundLit = true
			return false
		}
		return true
	})
	return true, foundLit
}

// isPureTypeGoPackage reports whether every non-test production Go file in absDir contains
// exclusively declarative type/const/var/struct/interface definitions (zero FuncDecl and zero FuncLit).
func isPureTypeGoPackage(absDir string) bool {
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return false
	}
	parsedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		parsed, hasExec := goFileHasExecutableFunc(filepath.Join(absDir, ent.Name()), ent.Name())
		if hasExec {
			return false
		}
		if parsed {
			parsedCount++
		}
	}
	return parsedCount > 0
}

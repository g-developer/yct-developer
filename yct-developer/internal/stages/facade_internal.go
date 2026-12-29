package stages

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/audit"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/in"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/post"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/pre"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/review"
)

// Internal compatibility aliases and wrappers used by root package tests.
type (
	inFlightRunState  = contracts.InFlightRunState
	inFlightEnv       = contracts.InFlightEnv
	postHighOrderDiff = audit.PostHighOrderDiff
	preTargetEvidence = pre.PreTargetEvidence
	naFalsifyInput    = pre.NAFalsifyInput
)

const mutationBaseAbsent = contracts.MutationBaseAbsent

func newBaseReport(stage policy.Stage, root, sessionID string, pol policy.Policy, sources []string) GateReport {
	return contracts.NewBaseReport(stage, root, sessionID, pol, sources)
}

func collectAllRepoFiles(absRoot string, clf *analyzer.RepoFileClassifier) []string {
	return contracts.CollectAllRepoFiles(absRoot, clf)
}

func detectQueryLanguages(absRoot string, files []string) []string {
	return contracts.DetectQueryLanguages(absRoot, files)
}

func splitTokenSet(s string) map[string]bool {
	return contracts.SplitTokenSet(s)
}

func containsWholeToken(toks map[string]bool, wants ...string) bool {
	return contracts.ContainsWholeToken(toks, wants...)
}

func gitDirtyRelPaths(ctx context.Context, root string) []string {
	return diff.GitDirtyRelPaths(ctx, root)
}

func runPostHighOrder(ctx context.Context, rep *GateReport, pol policy.Policy, opts PostOptions, changed []string, clf *analyzer.RepoFileClassifier) {
	audit.RunPostHighOrder(ctx, rep, pol, opts, changed, clf)
}

func runPostHighOrderWithDiff(ctx context.Context, rep *GateReport, pol policy.Policy, opts PostOptions, changed []string, d postHighOrderDiff, clf *analyzer.RepoFileClassifier) {
	audit.RunPostHighOrderWithDiff(ctx, rep, pol, opts, changed, d, clf)
}

func runInHighOrder(s *inFlightRunState, file string, src, baseline []byte, baseState contracts.MutationBaseState, moved bool) {
	audit.RunInHighOrder(s, file, src, baseline, baseState, moved)
}

func filterPostHighOrderIssuesByDiffWithScope(issues []crosslang.HighOrderIssue, auditAll, deepReview bool, files []crosslang.WorkspaceSourceFile, untracked map[string]bool, diffLines map[string]map[int]bool) []crosslang.HighOrderIssue {
	return audit.FilterPostHighOrderIssuesByDiffWithScope(issues, auditAll, deepReview, files, untracked, diffLines)
}

func runBuiltinRedTeamChecks(plan PlanInput, rt policy.RuntimeConfig, rep *GateReport, migSnippets []string, targetSnippets map[string]string) []ReviewFinding {
	return review.RunBuiltinRedTeamChecks(plan, rt, rep, migSnippets, targetSnippets)
}

func extractTargetFileSnippet(absPath string, data []byte, targetSymbols []string) string {
	return review.ExtractTargetFileSnippet(absPath, data, targetSymbols)
}

func falsifyNAResolution(in naFalsifyInput) string {
	return pre.FalsifyNAResolution(in)
}

func applyCodexOrUnifiedMultiPatchWithReader(root, defaultTarget, patchText string, read func(string) ([]byte, error), exact bool) ([]FileMutation, bool) {
	return in.ApplyCodexOrUnifiedMultiPatchWithReader(root, defaultTarget, patchText, read, exact)
}

func checkPlanDrift(rep *GateReport, pol policy.Policy, root string, plan PlanInput, cw analyzer.ChangedWorkspace) {
	post.CheckPlanDrift(rep, pol, root, plan, cw)
}

func checkOutboxTopicWiring(rep *GateReport, pol policy.Policy, absRoot string, files []string) {
	post.CheckOutboxTopicWiring(rep, pol, absRoot, files)
}

func verifyRequiredResolutionTestsPassed(rep *GateReport, pol policy.Policy, requiredTests []string, ranGoTest bool, observedTests, observedPkgTests map[string]string) bool {
	return post.VerifyRequiredResolutionTestsPassed(rep, pol, requiredTests, ranGoTest, observedTests, observedPkgTests)
}

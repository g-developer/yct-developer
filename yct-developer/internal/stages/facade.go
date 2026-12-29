// Package stages provides Pre-Flight, In-Flight, and Post-Flight verification stages.
package stages

import (
	"context"
	_ "embed"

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

//go:embed plan_design_rules.json
var embeddedPlanDesignRulesJSON []byte

func init() {
	review.SetPlanDesignRulesJSON(embeddedPlanDesignRulesJSON)
}

// Type aliases preserving 100% of external symbols across subpackages.
type (
	RuleResolution        = contracts.RuleResolution
	PlanFlowchart         = contracts.PlanFlowchart
	PlanInput             = contracts.PlanInput
	IssueSeverityMode     = contracts.IssueSeverityMode
	Issue                 = contracts.Issue
	GateStatus            = contracts.GateStatus
	IssueCounts           = contracts.IssueCounts
	FileAuditSummary      = contracts.FileAuditSummary
	CheckStatus           = contracts.CheckStatus
	ReviewFinding         = contracts.ReviewFinding
	ReviewResult          = contracts.ReviewResult
	PreCardGuidance       = contracts.PreCardGuidance
	PreConstraint         = contracts.PreConstraint
	ArchitectureDocReview = contracts.ArchitectureDocReview
	GateReport            = contracts.GateReport
	GoLoads               = contracts.GoLoads
	CodeIntelClient       = contracts.CodeIntelClient
	RuleRetriever         = contracts.RuleRetriever
	RootCauseSummary      = contracts.RootCauseSummary
	PackageHealthDelta    = contracts.PackageHealthDelta
	PreOptions            = contracts.PreOptions
	PostOptions           = contracts.PostOptions
	HookEdit              = contracts.HookEdit
	MutationOp            = contracts.MutationOp
	FileMutation          = contracts.FileMutation
	HookMutation          = contracts.HookMutation
	HookOptions           = contracts.HookOptions

	HookInput = in.HookInput
)

// Exported constants preserved from contracts.
const (
	SeverityPolicyDefault = contracts.SeverityPolicyDefault
	SeverityPreserveExact = contracts.SeverityPreserveExact
	SeverityForceBlock    = contracts.SeverityForceBlock

	StatusPass               = contracts.StatusPass
	StatusWarn               = contracts.StatusWarn
	StatusAuditRequired      = contracts.StatusAuditRequired
	StatusBlockNeedsEvidence = contracts.StatusBlockNeedsEvidence
	StatusBlock              = contracts.StatusBlock

	MutationAdd    = contracts.MutationAdd
	MutationUpdate = contracts.MutationUpdate
	MutationDelete = contracts.MutationDelete
	MutationRename = contracts.MutationRename
)

// NewGoLoads constructs a shared lazy Go workspace loader for stage entrypoints.
func NewGoLoads(ctx context.Context) *GoLoads {
	return contracts.NewGoLoads(ctx)
}

// FormatSkippedSummary formats skipped file counts by classification.
func FormatSkippedSummary(skipped map[string]int) string {
	return contracts.FormatSkippedSummary(skipped)
}

// FinalizeGateReport reconciles Counts, Checks, Status, and ExitCode on rep.
func FinalizeGateReport(rep *GateReport) {
	contracts.FinalizeGateReport(rep)
}

// FinalizeGateReportWithStrict applies the RFC §4.2.2 exit-code truth table on rep.
func FinalizeGateReportWithStrict(rep *GateReport, strict bool) {
	contracts.FinalizeGateReportWithStrict(rep, strict)
}

// RootCauseForRule returns a canonical (key, label) pair for a rule or signal ID.
func RootCauseForRule(id string) (string, string) {
	return contracts.RootCauseForRule(id)
}

// PackageDirForFile normalizes a repository-relative file path to its package directory.
func PackageDirForFile(file string) string {
	return contracts.PackageDirForFile(file)
}

// MergePostAndDeepAuditFindings deduplicates Track A and Track B findings.
func MergePostAndDeepAuditFindings(postReport GateReport, signals []crosslang.HighLevelSignal) []crosslang.UnifiedFinding {
	return contracts.MergePostAndDeepAuditFindings(postReport, signals)
}

// ValidateSpikeReportsFrozen checks the frozen spike reports under repoRoot.
func ValidateSpikeReportsFrozen(repoRoot string) error {
	return diff.ValidateSpikeReportsFrozen(repoRoot)
}

// ValidateIntentGoldFrozen checks the frozen intent gold dataset under repoRoot.
func ValidateIntentGoldFrozen(repoRoot string) error {
	return diff.ValidateIntentGoldFrozen(repoRoot)
}

// ValidateTrackBGoldFrozen checks the frozen Track B gold dataset under repoRoot.
func ValidateTrackBGoldFrozen(repoRoot string) error {
	return diff.ValidateTrackBGoldFrozen(repoRoot)
}

// CollectMigrationSnippets finds relevant SQL DDL / constraint lines from repository migrations recursively.
func CollectMigrationSnippets(absRoot string, plan PlanInput) []string {
	return review.CollectMigrationSnippets(absRoot, plan)
}

// CollectMigrationSnippetsWithRuntime finds relevant SQL DDL / constraint lines using rt.
func CollectMigrationSnippetsWithRuntime(absRoot string, plan PlanInput, rt policy.RuntimeConfig) []string {
	return review.CollectMigrationSnippetsWithRuntime(absRoot, plan, rt)
}

// RunPreFlightReview runs grounded built-in red-team review and optional external reviewer CLI.
func RunPreFlightReview(ctx context.Context, absRoot string, pol policy.Policy, plan PlanInput, rep *GateReport, migSnippets []string) ReviewResult {
	return review.RunPreFlightReview(ctx, absRoot, pol, plan, rep, migSnippets)
}

// ParsePlan reads a PlanInput strictly from YAML or JSON bytes.
func ParsePlan(data []byte) (PlanInput, error) {
	return pre.ParsePlan(data)
}

// LoadPlanSnapshot reads a saved Pre-Flight plan from runtime state cache.
func LoadPlanSnapshot(root, planID string) (PlanInput, bool, error) {
	return contracts.LoadPlanSnapshot(root, planID)
}

// LoadPlanSnapshotForSession reads a session-scoped or explicit Pre-Flight plan snapshot.
func LoadPlanSnapshotForSession(root, planID, sessionID string) (PlanInput, bool, error) {
	return contracts.LoadPlanSnapshotForSession(root, planID, sessionID)
}

// RunPreFlight executes Pre-Flight planning verification with default options.
func RunPreFlight(ctx context.Context, root string, plan PlanInput, sessionID string, ca CodeIntelClient, ret RuleRetriever) (GateReport, error) {
	return pre.RunPreFlight(ctx, root, plan, sessionID, ca, ret)
}

// RunPreFlightWithOptions executes Pre-Flight planning verification with opts.
func RunPreFlightWithOptions(ctx context.Context, root string, plan PlanInput, opts PreOptions, ca CodeIntelClient, ret RuleRetriever) (GateReport, error) {
	return pre.RunPreFlightWithOptions(ctx, root, plan, opts, ca, ret)
}

// ParseHookInput decodes stdin hook JSON payload when non-empty.
func ParseHookInput(raw []byte) (HookInput, bool) {
	return in.ParseHookInput(raw)
}

// RunInFlight executes fast AST checks, contract tips, and Top-K retrieval.
func RunInFlight(ctx context.Context, root, targetFile string, inlineContent []byte, sessionID string, ca CodeIntelClient, ret RuleRetriever) (GateReport, error) {
	return in.RunInFlight(ctx, root, targetFile, inlineContent, sessionID, ca, ret)
}

// RunInFlightWithOptions runs fail-closed hook payload checks, diff-scoped AST/API audits, and Top-K retrieval.
func RunInFlightWithOptions(ctx context.Context, root string, opts HookOptions, ca CodeIntelClient, ret RuleRetriever) (GateReport, error) {
	return in.RunInFlightWithOptions(ctx, root, opts, ca, ret)
}

// RunPostFlight runs full diff-scoped Post-Flight verification.
func RunPostFlight(ctx context.Context, root string, opts PostOptions, ca CodeIntelClient, ret RuleRetriever) (GateReport, error) {
	return post.RunPostFlight(ctx, root, opts, ca, ret)
}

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

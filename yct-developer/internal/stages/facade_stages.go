package stages

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/in"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/post"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/pre"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/review"
)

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

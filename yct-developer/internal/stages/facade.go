// Package stages provides Pre-Flight, In-Flight, and Post-Flight verification stages.
package stages

import (
	"context"
	_ "embed"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/contracts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages/in"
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

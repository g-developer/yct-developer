// Package contracts defines shared stage types, ports, and pure cross-stage helpers.
package contracts

import (
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/runner"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

// RuleResolution binds a retrieved Pre-Flight rule ID to an explicit implementation decision and invariant.
type RuleResolution struct {
	RuleID       string `yaml:"rule_id" json:"rule_id"`
	Status       string `yaml:"status" json:"status"` // adopt | adapt | na
	TargetSymbol string `yaml:"target_symbol,omitempty" json:"target_symbol,omitempty"`
	Invariant    string `yaml:"invariant,omitempty" json:"invariant,omitempty"`
	TestName     string `yaml:"test_name,omitempty" json:"test_name,omitempty"`
	Reason       string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// PlanFlowchart captures a subject or critical-path architecture diagram (Mermaid or arrow flow).
type PlanFlowchart struct {
	Name    string `yaml:"name,omitempty" json:"name,omitempty"`
	Kind    string `yaml:"kind,omitempty" json:"kind,omitempty"` // subject | critical_path | state_machine | concurrency | recovery | architecture
	Diagram string `yaml:"diagram,omitempty" json:"diagram,omitempty"`
	Path    string `yaml:"path,omitempty" json:"path,omitempty"`
}

// PlanInput defines the structured Pre-Flight implementation draft submitted before coding.
type PlanInput struct {
	ID                     string           `yaml:"id" json:"id"`
	Title                  string           `yaml:"title" json:"title"`
	Summary                string           `yaml:"summary" json:"summary"`
	Keywords               []string         `yaml:"keywords" json:"keywords"`
	TargetFiles            []string         `yaml:"target_files" json:"target_files"`
	TargetSymbols          []string         `yaml:"target_symbols" json:"target_symbols"`
	ReuseSymbols           []string         `yaml:"reuse_symbols" json:"reuse_symbols"`
	DesignPattern          string           `yaml:"design_pattern" json:"design_pattern"`
	FlowOutline            string           `yaml:"flow_outline" json:"flow_outline"`
	MainFlowchart          string           `yaml:"main_flowchart,omitempty" json:"main_flowchart,omitempty"`
	CriticalFlowcharts     []PlanFlowchart  `yaml:"critical_flowcharts,omitempty" json:"critical_flowcharts,omitempty"`
	DesignDocs             []string         `yaml:"design_docs,omitempty" json:"design_docs,omitempty"`
	ConcurrencyNotes       string           `yaml:"concurrency_notes" json:"concurrency_notes"`
	ErrorContract          string           `yaml:"error_contract" json:"error_contract"`
	LSPContracts           string           `yaml:"lsp_contracts,omitempty" json:"lsp_contracts,omitempty"`
	SkipPriorJustification string           `yaml:"skip_prior_justification" json:"skip_prior_justification"`
	LSPInterfaceChange     bool             `yaml:"lsp_interface_change" json:"lsp_interface_change"`
	Approved               bool             `yaml:"approved,omitempty" json:"approved,omitempty"`
	GitBranch              string           `yaml:"git_branch,omitempty" json:"git_branch,omitempty"`
	HeadCommit             string           `yaml:"head_commit,omitempty" json:"head_commit,omitempty"`
	SessionID              string           `yaml:"session_id,omitempty" json:"session_id,omitempty"`
	PlanSHA256             string           `yaml:"plan_sha256,omitempty" json:"plan_sha256,omitempty"`
	ReportSHA256           string           `yaml:"report_sha256,omitempty" json:"report_sha256,omitempty"`
	RuleResolutions        []RuleResolution `yaml:"rule_resolutions,omitempty" json:"rule_resolutions,omitempty"`
	SavedAt                string           `yaml:"saved_at,omitempty" json:"saved_at,omitempty"`
}

// PreOptions controls optional Pre-Flight behaviors such as adversarial review and strict resolution enforcement.
type PreOptions struct {
	SessionID          string
	SnapshotPath       string
	Review             bool
	RequireResolutions bool
	ReadOnly           bool
}

// PostOptions configures Post-Flight verification.
type PostOptions struct {
	CaptureFindings bool
	GoLoads         *analyzer.GoLoads
	PlanID          string
	PlanExplicit    bool
	BaseRef         string
	SessionID       string
	Packages        []string
	AuditAll        bool
	DeepReview      bool
	RunBench        bool
	SkipExec        bool
	SkipPlanCheck   bool
	Query           string
	ReadOnly        bool
	Strict          bool
	FailOnNewOnly   bool
}

// HookEdit represents a single replacement hunk in MultiEdit/replace_file_content style hook payloads.
type HookEdit struct {
	FilePath           string `json:"file_path,omitempty"`
	TargetFile         string `json:"target_file,omitempty"`
	OldString          string `json:"old_string"`
	NewString          string `json:"new_string"`
	TargetContent      string `json:"target_content"`
	ReplacementContent string `json:"replacement_content"`
	ReplaceAll         bool   `json:"replace_all"`
	AllowMultiple      bool   `json:"allow_multiple"`
}

// MutationOp identifies the file operation inside an In-Flight hook payload.
type MutationOp string

const (
	MutationAdd    MutationOp = "add"
	MutationUpdate MutationOp = "update"
	MutationDelete MutationOp = "delete"
	MutationRename MutationOp = "rename"
)

// FileMutation captures one file operation reconstructed from a tool hook payload.
type FileMutation struct {
	Op         MutationOp `json:"op"`
	TargetFile string     `json:"target_file"`
	MoveTo     string     `json:"move_to,omitempty"`
	Content    []byte     `json:"-"`
	HasContent bool       `json:"has_content"`
	Error      string     `json:"error,omitempty"`
}

// HookMutation describes reconstructed post-edit bytes or why reconstruction failed.
type HookMutation struct {
	TargetFile string
	Content    []byte
	HasContent bool
	Error      string
}

// HookOptions configures In-Flight verification.
type HookOptions struct {
	CaptureFindings      bool
	CompareWriteProposal bool
	TargetFile           string
	InlineContent        []byte
	HasInline            bool
	Mutations            []FileMutation
	HookEvent            string
	PayloadError         string
	SessionID            string
	ReadOnly             bool
}

// LoadedDesignArtifact captures a design document loaded during Pre-Flight review.
type LoadedDesignArtifact struct {
	Label      string
	Kind       string
	Body       string
	Flowcharts []PlanFlowchart
}

// DesignTextBlock names a text block evaluated by plan design rules.
type DesignTextBlock struct {
	Name string
	Text string
}

// PlanDesignFinding represents a blocking or advisory finding emitted by plan design rules.
type PlanDesignFinding struct {
	FindingID      string `json:"finding_id"`
	Kind           string `json:"kind"`
	RuleID         string `json:"rule_id"`
	Severity       string `json:"severity"`
	File           string `json:"file"`
	Line           int    `json:"line"`
	Evidence       string `json:"evidence"`
	Title          string `json:"title"`
	Recommendation string `json:"recommendation"`
}

// IssueSeverityMode controls whether an issue follows default policy mapping,
// preserves its exact heuristic sub-severity, or forces a hard block.
type IssueSeverityMode string

const (
	SeverityPolicyDefault IssueSeverityMode = ""
	SeverityPreserveExact IssueSeverityMode = "exact"
	SeverityForceBlock    IssueSeverityMode = "force_block"
)

// ForceBlockMode returns SeverityForceBlock when force is true.
func ForceBlockMode(force bool) IssueSeverityMode {
	if force {
		return SeverityForceBlock
	}
	return SeverityPolicyDefault
}

// Issue represents a policy-evaluated gate finding across any stage.
type Issue struct {
	RuleID          string            `json:"rule_id"`
	CanonicalFamily string            `json:"canonical_family,omitempty"`
	DedupKey        string            `json:"dedup_key,omitempty"`
	FoldedRules     []string          `json:"folded_rules,omitempty"`
	Stage           policy.Stage      `json:"stage"`
	Severity        policy.Severity   `json:"severity"`
	ReasonCode      string            `json:"reason_code,omitempty"`
	Confidence      string            `json:"confidence,omitempty"`
	Scope           string            `json:"scope,omitempty"` // diff | baseline
	Waived          bool              `json:"waived,omitempty"`
	WaiveNote       string            `json:"waive_note,omitempty"`
	File            string            `json:"file,omitempty"`
	Line            int               `json:"line,omitempty"`
	Symbol          string            `json:"symbol,omitempty"`
	Message         string            `json:"message"`
	SeverityMode    IssueSeverityMode `json:"-"` // preserve exact sub-severity or force block unless overridden
	RawMessages     []string          `json:"-"`

	ComplexityComparison  *analyzer.ComplexityComparison `json:"-"`
	ComplexityObservation int                            `json:"-"`
}

func issueIsForcedBlock(i Issue) bool {
	return i.SeverityMode == SeverityForceBlock
}

func issuePreservesExactSeverity(i Issue) bool {
	return i.SeverityMode == SeverityPreserveExact
}

// GateStatus summarizes overall decision for a stage run.
type GateStatus string

const (
	StatusPass               GateStatus = "pass"
	StatusWarn               GateStatus = "warn" // legacy compatibility alias
	StatusAuditRequired      GateStatus = "audit_required"
	StatusBlockNeedsEvidence GateStatus = "block_needs_evidence"
	StatusBlock              GateStatus = "block"
)

// IssueCounts summarizes issue distribution in mutually exclusive buckets so
// Block + AuditRequired + Advisory + Waived == Total always holds.
type IssueCounts struct {
	Total         int `json:"total"`
	Block         int `json:"block"`
	AuditRequired int `json:"audit_required"`
	Warn          int `json:"warn,omitempty"` // deprecated; canonicalized into AuditRequired (kept 0 so buckets never double-count)
	Advisory      int `json:"advisory"`
	Waived        int `json:"waived"`
}

// FileAuditSummary surfaces transparent file-classification skip counts and anti-bypass alerts on the report header (§4.1.1).
type FileAuditSummary struct {
	SkippedTotal           int            `json:"skipped_total"`
	SkippedByClass         map[string]int `json:"skipped_by_class,omitempty"`
	GeneratedHeaderCount   int            `json:"generated_header_introduced"`
	WaiverIntroducedCount  int            `json:"waiver_introduced"`
	ThirdPartyPatchedCount int            `json:"third_party_patched"`
	PatchedThirdPartyFiles []string       `json:"patched_third_party_files,omitempty"`
}

// CheckStatus tracks whether an individual gate check ran, skipped, degraded, or errored.
type CheckStatus struct {
	Status string `json:"status"` // pass | warn | block | skipped | error | degraded | advisory
	Detail string `json:"detail,omitempty"`
}

// ReviewFinding captures a grounded architectural or red-team observation during Pre-Flight review.
type ReviewFinding struct {
	Severity    policy.Severity `json:"severity"`
	File        string          `json:"file,omitempty"`
	RuleRef     string          `json:"rule_ref,omitempty"`
	Description string          `json:"description"`
	Falsifier   string          `json:"falsifier,omitempty"`
}

// ReviewResult holds the Pre-Flight red-team adversarial review bundle and reviewer verdict.
type ReviewResult struct {
	DesignVerdict         string              `json:"design_verdict"`
	BlockingFindings      []PlanDesignFinding `json:"blocking_findings"`
	DesignRecommendations []string            `json:"design_recommendations"`
	Performed             bool                `json:"performed"`
	Reviewer              string              `json:"reviewer"` // builtin-redteam | external-cmd
	Verdict               string              `json:"verdict"`  // pass | warn | block
	PromptDigest          string              `json:"prompt_digest,omitempty"`
	EvidenceFiles         []string            `json:"evidence_files,omitempty"`
	MigrationSnippets     []string            `json:"migration_snippets,omitempty"`
	Findings              []ReviewFinding     `json:"findings,omitempty"`
	Summary               string              `json:"summary,omitempty"`
}

// PreCardGuidance projects a matched snapshot L1 card onto Pre-Flight output so coding agents
// receive concrete architecture, concurrency, resilience, and lifecycle invariants before writing code.
type PreCardGuidance struct {
	CardID            string   `json:"card_id"`
	FamilyID          string   `json:"family_id,omitempty"`
	SeverityHint      string   `json:"severity_hint,omitempty"`
	Title             string   `json:"title"`
	FailureMode       string   `json:"failure_mode,omitempty"`
	FalsifierQuestion string   `json:"falsifier_question,omitempty"`
	VerificationSteps []string `json:"verification_steps,omitempty"`
	TriggerReason     string   `json:"trigger_reason,omitempty"`
}

// PreConstraint highlights a high-leverage constraint (core/builtin/card) actionable before editing.
type PreConstraint struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	Severity string `json:"severity,omitempty"`
	Title    string `json:"title"`
	Action   string `json:"action,omitempty"`
}

// ArchitectureDocReview summarizes structural checks on submitted design documents and flowcharts.
type ArchitectureDocReview struct {
	DesignDocsChecked       []string `json:"design_docs_checked,omitempty"`
	FlowchartsChecked       int      `json:"flowcharts_checked"`
	SequenceDiagramsChecked int      `json:"sequence_diagrams_checked,omitempty"`
	SubgraphScopes          int      `json:"subgraph_scopes,omitempty"`
	SubjectFlowNodes        int      `json:"subject_flow_nodes"`
	SubjectFlowEdges        int      `json:"subject_flow_edges"`
	HasFailurePath          bool     `json:"has_failure_path"`
	Findings                []string `json:"findings,omitempty"`
	MissingCriticalFlows    []string `json:"missing_critical_flows,omitempty"`
}

// GateReport is the auditable output emitted by pre, hook (in_flight), and post commands.
type GateReport struct {
	HighOrderIssues       []crosslang.HighOrderIssue   `json:"high_order_issues,omitempty"`
	HighOrderGaps         []crosslang.HighOrderGap     `json:"high_order_gaps,omitempty"`
	RawIssues             *[]Issue                     `json:"-"`
	Stage                 policy.Stage                 `json:"stage"`
	Status                GateStatus                   `json:"status"`
	ExitCode              int                          `json:"exit_code"`
	Root                  string                       `json:"root"`
	SessionID             string                       `json:"session_id,omitempty"`
	PlanID                string                       `json:"plan_id,omitempty"`
	PolicyMode            policy.Mode                  `json:"policy_mode"`
	EffectiveStrict       bool                         `json:"effective_strict,omitempty"`
	FailOnNewOnly         bool                         `json:"fail_on_new_only,omitempty"`
	BuildVetStatus        string                       `json:"build_vet_status,omitempty"`
	WireCompatStatus      string                       `json:"wire_compat_status,omitempty"`
	PolicySources         []string                     `json:"policy_sources"`
	Counts                IssueCounts                  `json:"counts"`
	BaselineCounts        *IssueCounts                 `json:"baseline_counts,omitempty"`
	AddedCounts           *IssueCounts                 `json:"added_counts,omitempty"`
	FileAudit             FileAuditSummary             `json:"file_audit"`
	SkippedFiles          []analyzer.SkippedFileRecord `json:"skipped_files,omitempty"`
	Checks                map[string]CheckStatus       `json:"checks,omitempty"`
	DegradedReasons       []string                     `json:"degraded_reasons,omitempty"`
	DurationsMS           map[string]int64             `json:"durations_ms,omitempty"`
	Retrieval             retrieval.QueryResult        `json:"retrieval"`
	ApplicableConstraints []PreConstraint              `json:"applicable_constraints,omitempty"`
	MatchedCards          []PreCardGuidance            `json:"matched_cards,omitempty"`
	ArchitectureReview    *ArchitectureDocReview       `json:"architecture_review,omitempty"`
	Review                *ReviewResult                `json:"review,omitempty"`
	Issues                []Issue                      `json:"issues,omitempty"`
	Coverage              *yctca.CoverageSummary       `json:"coverage,omitempty"`
	Prior                 *yctca.PriorResult           `json:"prior,omitempty"`
	Impacts               []yctca.ImpactReport         `json:"impacts,omitempty"`
	AffectedTests         *yctca.AffectedTestsResult   `json:"affected_tests,omitempty"`
	SerenaDirectives      []yctca.SerenaDirective      `json:"serena_directives,omitempty"`
	Execution             []runner.StepResult          `json:"execution,omitempty"`
	ExternalTools         []runner.ExternalToolResult  `json:"external_tools,omitempty"`
	TopRootCauses         []RootCauseSummary           `json:"top_root_causes,omitempty"`
	PackageHealth         []PackageHealthDelta         `json:"package_health,omitempty"`
	CreatedAt             string                       `json:"created_at"`
}

// NewBaseReport initializes a GateReport with default status and check map.
func NewBaseReport(stage policy.Stage, root, sessionID string, pol policy.Policy, sources []string) GateReport {
	if sources == nil {
		sources = []string{}
	}
	return GateReport{
		Stage:         stage,
		Status:        StatusPass,
		ExitCode:      0,
		Root:          root,
		SessionID:     sessionID,
		PolicyMode:    pol.Mode,
		PolicySources: sources,
		Checks:        make(map[string]CheckStatus),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
}

func unwrapDegradedDetail(detail string) string {
	s := strings.TrimSpace(detail)
	for strings.HasPrefix(s, "degraded(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[len("degraded(") : len(s)-1])
	}
	return s
}

// SetCheck records a named check outcome and appends degraded/error reasons to the report.
func SetCheck(rep *GateReport, name, status, detail string) {
	if rep == nil || name == "" {
		return
	}
	if rep.Checks == nil {
		rep.Checks = make(map[string]CheckStatus)
	}
	if status == "degraded" {
		detail = unwrapDegradedDetail(detail)
	}
	rep.Checks[name] = CheckStatus{Status: status, Detail: detail}
	if status == "degraded" || status == "error" || strings.HasPrefix(status, "online(no-coverage") {
		msg := name + ":" + status
		if detail != "" {
			msg += "(" + detail + ")"
		}
		for _, ex := range rep.DegradedReasons {
			if ex == msg {
				return
			}
		}
		rep.DegradedReasons = append(rep.DegradedReasons, msg)
	}
}

// RecordSkippedFile appends a skipped file record and updates file audit counts.
func RecordSkippedFile(rep *GateReport, cls analyzer.FileClassification) {
	if rep == nil {
		return
	}
	rep.SkippedFiles = append(rep.SkippedFiles, analyzer.SkippedFileRecord{
		File:           cls.File,
		Classification: cls.Classification,
		Provenance:     cls.Provenance,
		Reason:         cls.Reason,
	})
	rep.FileAudit.SkippedTotal = len(rep.SkippedFiles)
	if rep.FileAudit.SkippedByClass == nil {
		rep.FileAudit.SkippedByClass = make(map[string]int)
	}
	rep.FileAudit.SkippedByClass[string(cls.Classification)]++
}

var severityRankMap = map[policy.Severity]int{
	policy.SeverityBlock:         4,
	policy.SeverityAuditRequired: 3,
	policy.SeverityAdvisory:      2,
	policy.SeverityOff:           1,
}

func severityRankLocal(s policy.Severity) int {
	return severityRankMap[s.Canonical()]
}

type issueRulePolicy struct {
	preserveElevatedSeverity bool
	exemptConfidenceCap      bool
	trackComplexityObs       bool
}

func lookupIssueRulePolicy(ruleID string) issueRulePolicy {
	switch ruleID {
	case policy.RulePreDesignRedTeamFinding:
		return issueRulePolicy{preserveElevatedSeverity: true}
	case policy.RuleParseOrIOError, policy.RuleGitScopeError:
		return issueRulePolicy{exemptConfidenceCap: true}
	case policy.RuleFunctionComplexityWarn:
		return issueRulePolicy{trackComplexityObs: true}
	default:
		return issueRulePolicy{}
	}
}

func resolveIssueBaseSeverity(pol policy.Policy, issue Issue) (policy.Severity, bool) {
	polSev := pol.SeverityFor(issue.Stage, issue.RuleID, issue.Severity)
	sev := polSev
	forced := issueIsForcedBlock(issue)
	if issuePreservesExactSeverity(issue) && issue.Severity.Valid() {
		sev = issue.Severity.Canonical()
		if polSev == policy.SeverityOff && !forced {
			sev = policy.SeverityOff
		}
	}
	// Explicit finding severity (e.g. Pre-Flight --review Block) must not silently downgrade below warn->block when raised directly.
	if lookupIssueRulePolicy(issue.RuleID).preserveElevatedSeverity && issue.Severity.Valid() &&
		severityRankLocal(issue.Severity) > severityRankLocal(sev) && sev != policy.SeverityOff {
		sev = issue.Severity.Canonical()
	}
	if forced {
		sev = policy.SeverityBlock
	}
	return sev.Canonical(), forced
}

func capConfidenceSeverity(pol policy.Policy, issue Issue, sev policy.Severity, forced bool) policy.Severity {
	if forced || sev != policy.SeverityBlock {
		return sev
	}
	if !strings.EqualFold(strings.TrimSpace(pol.Runtime.ConfidenceFloor), "high") {
		return sev
	}
	if lookupIssueRulePolicy(issue.RuleID).exemptConfidenceCap {
		return sev
	}
	if strings.EqualFold(issue.Confidence, "medium") || strings.EqualFold(issue.Confidence, "low") {
		return policy.SeverityAuditRequired
	}
	return sev
}

func evaluateIssue(pol policy.Policy, issue Issue) (Issue, bool) {
	sev, forced := resolveIssueBaseSeverity(pol, issue)
	if sev == policy.SeverityOff {
		return Issue{}, false
	}
	sev = capConfidenceSeverity(pol, issue, sev, forced)
	if !forced && issue.Waived && strings.TrimSpace(issue.WaiveNote) != "" {
		sev = policy.SeverityAdvisory
	} else if issue.Waived {
		// Record an explicit advisory when a waiver lacks a mandatory reason.
		issue.Waived = false
	}
	issue.Severity = sev
	return issue, true
}

// AppendIssue evaluates policy severity and appends a unique issue to GateReport.
func AppendIssue(rep *GateReport, pol policy.Policy, issue Issue) {
	AppendObservedIssue(rep, pol, issue, true)
}

func recordRawObservedIssue(rep *GateReport, issue Issue, rawMessages []string) {
	if rep.RawIssues == nil {
		return
	}
	raw := issue
	if lookupIssueRulePolicy(issue.RuleID).trackComplexityObs && issue.DedupKey != "" {
		// Keep sibling split messages linked to the first raw observation slot.
		raw.ComplexityObservation = len(*rep.RawIssues) + 1
	}
	if len(rawMessages) == 0 {
		*rep.RawIssues = append(*rep.RawIssues, raw)
		return
	}
	for _, message := range rawMessages {
		raw.Message = message
		if raw.Scope == "baseline" && strings.HasPrefix(issue.Message, "[baseline] ") {
			raw.Message = "[baseline] " + message
		}
		*rep.RawIssues = append(*rep.RawIssues, raw)
	}
}

// AppendObservedIssue keeps policy-admitted emissions before the legacy projection.
func AppendObservedIssue(rep *GateReport, pol policy.Policy, issue Issue, unique bool) {
	issue, admitted := evaluateIssue(pol, issue)
	if !admitted {
		return
	}
	rawMessages := issue.RawMessages
	issue.RawMessages = nil
	recordRawObservedIssue(rep, issue, rawMessages)
	if !unique {
		return
	}
	rep.Issues = append(rep.Issues, issue)
	rep.Counts.Total++
	if issue.Waived && !issueIsForcedBlock(issue) {
		rep.Counts.Waived++
		return
	}
	switch issue.Severity {
	case policy.SeverityBlock:
		rep.Counts.Block++
		rep.Status = StatusBlock
		rep.ExitCode = 2
	case policy.SeverityAuditRequired:
		rep.Counts.AuditRequired++
		if rep.Status != StatusBlock && rep.Status != StatusBlockNeedsEvidence {
			rep.Status = StatusAuditRequired
		}
	case policy.SeverityAdvisory:
		rep.Counts.Advisory++
	}
}

// FinalizeGateReport reconciles Counts, Checks, Status, and ExitCode so GateReport cannot emit contradictory verdicts.
func FinalizeGateReport(rep *GateReport) {
	if rep == nil {
		return
	}
	FinalizeGateReportWithStrict(rep, rep.EffectiveStrict)
}

func addIssueToCounts(c *IssueCounts, iss Issue) {
	c.Total++
	if iss.Waived {
		c.Waived++
		return
	}
	switch iss.Severity {
	case policy.SeverityBlock:
		c.Block++
	case policy.SeverityAuditRequired:
		c.AuditRequired++
	case policy.SeverityAdvisory:
		c.Advisory++
	}
}

func reconcileReportCounts(rep *GateReport) (totalCounts, baselineCounts, addedCounts IssueCounts, hasForcedDiffBlock bool) {
	for i := range rep.Issues {
		iss := &rep.Issues[i]
		iss.Severity = iss.Severity.Canonical()
		isBaseline := rep.FailOnNewOnly && iss.Scope == "baseline"
		if issueIsForcedBlock(*iss) {
			if isBaseline {
				iss.SeverityMode = SeverityPreserveExact
			} else {
				iss.Severity = policy.SeverityBlock
				iss.Waived = false
				hasForcedDiffBlock = true
			}
		}
		addIssueToCounts(&totalCounts, *iss)
		if iss.Scope == "baseline" {
			addIssueToCounts(&baselineCounts, *iss)
		} else {
			addIssueToCounts(&addedCounts, *iss)
		}
	}
	return totalCounts, baselineCounts, addedCounts, hasForcedDiffBlock
}

func resolveCheckVerdictFlags(checks map[string]CheckStatus, tools []runner.ExternalToolResult) (hasBlockingCheck, hasAuditCheck, hasIncompleteTool bool) {
	for _, chk := range checks {
		st := strings.ToLower(strings.TrimSpace(chk.Status))
		if st == "block" || st == "error" {
			hasBlockingCheck = true
		} else if st == "warn" || st == "audit_required" {
			hasAuditCheck = true
		}
	}
	for _, toolRes := range tools {
		if toolRes.Required && toolRes.OutcomeClass == runner.ToolOutcomeRequiredCheckIncomplete {
			hasIncompleteTool = true
			break
		}
	}
	return hasBlockingCheck, hasAuditCheck, hasIncompleteTool
}

func applyFinalGateVerdict(rep *GateReport, counts IssueCounts, hasForcedBlock, strict bool) {
	hasBlockingCheck, hasAuditCheck, hasIncompleteTool := resolveCheckVerdictFlags(rep.Checks, rep.ExternalTools)
	switch {
	case hasForcedBlock || counts.Block > 0 || hasBlockingCheck:
		rep.Status = StatusBlock
		rep.ExitCode = 2
	case (counts.AuditRequired > 0 || hasAuditCheck || hasIncompleteTool) && strict:
		rep.Status = StatusBlockNeedsEvidence
		rep.ExitCode = 2
	case counts.AuditRequired > 0 || hasAuditCheck:
		rep.Status = StatusAuditRequired
		rep.ExitCode = 0
	default:
		rep.Status = StatusPass
		rep.ExitCode = 0
	}
}

// FinalizeGateReportWithStrict applies the RFC §4.2.2 exit-code truth table, escalating unresolved
// audit_required issues or incomplete required external tools to StatusBlockNeedsEvidence (ExitCode 2) under strict/CI mode.
func FinalizeGateReportWithStrict(rep *GateReport, strict bool) {
	if rep == nil {
		return
	}
	rep.EffectiveStrict = strict
	counts, baselineCounts, addedCounts, hasForcedBlock := reconcileReportCounts(rep)
	rep.Counts = counts
	rep.TopRootCauses, rep.PackageHealth = summarizeGateIssues(rep.Issues)
	rep.FileAudit.SkippedTotal = len(rep.SkippedFiles)
	if len(rep.SkippedFiles) > 0 && len(rep.FileAudit.SkippedByClass) == 0 {
		rep.FileAudit.SkippedByClass = analyzer.SummarizeSkippedByClass(rep.SkippedFiles)
	}
	verdictCounts := counts
	if rep.FailOnNewOnly {
		rep.BaselineCounts = &baselineCounts
		rep.AddedCounts = &addedCounts
		verdictCounts = addedCounts
	} else {
		rep.BaselineCounts = nil
		rep.AddedCounts = nil
	}
	applyFinalGateVerdict(rep, verdictCounts, hasForcedBlock, strict)
}

package findings

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/p3bindings"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

type Binding = p3bindings.Binding

type EvaluationOutcome string

const (
	OutcomeConfirmedViolation   EvaluationOutcome = "confirmed_violation"
	OutcomeProbableViolation    EvaluationOutcome = "probable_violation"
	OutcomeInsufficientEvidence EvaluationOutcome = "insufficient_evidence"
	OutcomeNotApplicable        EvaluationOutcome = "not_applicable"
)

var validEvaluationOutcomes = map[EvaluationOutcome]bool{
	OutcomeConfirmedViolation:   true,
	OutcomeProbableViolation:    true,
	OutcomeInsufficientEvidence: true,
	OutcomeNotApplicable:        true,
}

func (outcome EvaluationOutcome) validate() error {
	if !validEvaluationOutcomes[outcome] {
		return fmt.Errorf("invalid evaluation_outcome %q", outcome)
	}
	return nil
}

func (outcome EvaluationOutcome) MarshalJSON() ([]byte, error) {
	if err := outcome.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(outcome))
}

func (outcome *EvaluationOutcome) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	parsed := EvaluationOutcome(value)
	if err := parsed.validate(); err != nil {
		return err
	}
	*outcome = parsed
	return nil
}

type Finding struct {
	NativeRequired    int                               `json:"native_required,omitempty"`
	Source            string                            `json:"source"`
	Stage             string                            `json:"stage,omitempty"`
	Layer             string                            `json:"layer,omitempty"`
	FindingKind       string                            `json:"finding_kind,omitempty"`
	Severity          string                            `json:"severity"`
	Capability        string                            `json:"capability,omitempty"`
	PredicateID       string                            `json:"predicate_id,omitempty"`
	PredicateVersion  int                               `json:"predicate_version,omitempty"`
	CardID            string                            `json:"card_id,omitempty"`
	Binding           *Binding                          `json:"binding,omitempty"`
	Issue             *stages.Issue                     `json:"issue,omitempty"`
	Signal            *crosslang.HighLevelSignal        `json:"signal,omitempty"`
	Topology          *archgraph.Finding                `json:"topology,omitempty"`
	SemanticEdge      *archgraph.SemanticEdge           `json:"semantic_edge,omitempty"`
	Architecture      *archgraph.SemanticAuditCandidate `json:"architecture_candidate,omitempty"`
	ScopeCoverage     *crosslang.InfraScopeGap          `json:"scope_coverage,omitempty"`
	EvaluationOutcome EvaluationOutcome                 `json:"evaluation_outcome,omitempty"`

	ComplexityAttribution analyzer.ComplexityAttribution `json:"complexity_attribution,omitempty"`
	ComplexityComparison  *analyzer.ComplexityComparison `json:"complexity_comparison,omitempty"`

	EvidenceVersion          string                                         `json:"evidence_version,omitempty"`
	K8sReadiness             *crosslang.K8sReadinessDeclaration             `json:"k8s_readiness,omitempty"`
	K8sPreStopGrace          *crosslang.K8sPreStopGrace                     `json:"k8s_prestop_grace,omitempty"`
	ComposePrivileged        *crosslang.ComposePrivilegedDeclaration        `json:"compose_privileged,omitempty"`
	ComposeStopSignal        *crosslang.ComposeStopSignalDeclaration        `json:"compose_stop_signal,omitempty"`
	SysctlTCPTimeWaitRecycle *crosslang.SysctlTCPTimeWaitRecycleDeclaration `json:"sysctl_tcp_tw_recycle,omitempty"`
	GoLockOrderCycle         *crosslang.GoLockOrderCycle                    `json:"go_lock_order_cycle,omitempty"`
	NginxRetryDeclaration    *crosslang.NginxRetryDeclaration               `json:"nginx_retry_declaration,omitempty"`
	SQLQueryDeclaration      *crosslang.SQLQueryDeclaration                 `json:"sql_query_declaration,omitempty"`
	SQLLockWait              *crosslang.SQLLockWaitDeclaration              `json:"sql_lock_wait,omitempty"`
	SQLMultiSourceMetric     *crosslang.SQLMultiSourceMetricDeclaration     `json:"sql_multi_source_metric,omitempty"`
	SQLLateEvent             *crosslang.SQLLateEventDeclaration             `json:"sql_late_event,omitempty"`
	DockerImageReference     *crosslang.DockerImageReferenceDeclaration     `json:"docker_image_reference,omitempty"`
	GoSubprocess             *crosslang.GoSubprocessDeclaration             `json:"go_subprocess,omitempty"`
	GoSubprocessPipe         *crosslang.GoSubprocessPipeDeclaration         `json:"go_subprocess_pipe,omitempty"`
	GoPayloadRead            *crosslang.GoPayloadReadDeclaration            `json:"go_payload_read,omitempty"`
	GoOutbound               *crosslang.GoOutboundDeclaration               `json:"go_outbound,omitempty"`
	K8sIngressAdmission      *crosslang.K8sIngressAdmissionDeclaration      `json:"k8s_ingress_admission,omitempty"`
	NginxRetryBudget         *crosslang.NginxRetryBudgetDeclaration         `json:"nginx_retry_budget,omitempty"`
	K8sResourceLimits        *crosslang.K8sResourceLimitsDeclaration        `json:"k8s_resource_limits,omitempty"`
	K8sRuntimeBudget         *crosslang.K8sRuntimeBudgetDeclaration         `json:"k8s_runtime_budget,omitempty"`
	K8sLivenessExternal      *crosslang.K8sLivenessExternalDeclaration      `json:"k8s_liveness_external,omitempty"`
	K8sOutlierPolicy         *crosslang.K8sOutlierPolicyDeclaration         `json:"k8s_outlier_policy,omitempty"`
	GoRetryBackoff           *crosslang.GoRetryBackoffDeclaration           `json:"go_retry_backoff,omitempty"`
	GoLoopSpawn              *crosslang.GoLoopSpawnDeclaration              `json:"go_loop_spawn,omitempty"`
	GoTaskLifecycle          *crosslang.GoTaskLifecycleDeclaration          `json:"go_task_lifecycle,omitempty"`
	GoHeavyWork              *crosslang.GoHeavyWorkDeclaration              `json:"go_heavy_work,omitempty"`
	GoResource               *crosslang.GoResourceDeclaration               `json:"go_resource,omitempty"`
	GoHTTPTransport          *crosslang.GoHTTPTransportDeclaration          `json:"go_http_transport,omitempty"`
	GoDBPoolContract         *crosslang.GoDBPoolContractDeclaration         `json:"go_db_pool_contract,omitempty"`
	GoHTTPBodyDrain          *crosslang.GoHTTPBodyDrainDeclaration          `json:"go_http_body_drain,omitempty"`
	GoRetryAmplification     *crosslang.GoRetryAmplificationDeclaration     `json:"go_retry_amplification,omitempty"`
	GoCircuitBreaker         *crosslang.GoCircuitBreakerDeclaration         `json:"go_circuit_breaker,omitempty"`
	GoTimeoutInversion       *crosslang.GoTimeoutInversionDeclaration       `json:"go_timeout_inversion,omitempty"`
	GoDownstreamBulkhead     *crosslang.GoDownstreamBulkheadDeclaration     `json:"go_downstream_bulkhead,omitempty"`
	GoMutexValueCopy         *crosslang.GoMutexValueCopyDeclaration         `json:"go_mutex_value_copy,omitempty"`
	GoDeferUnlockLoop        *crosslang.GoDeferUnlockLoopDeclaration        `json:"go_defer_unlock_loop,omitempty"`
	NginxKeepalive           *crosslang.NginxKeepaliveDeclaration           `json:"nginx_keepalive,omitempty"`
	NginxStreamingBuffer     *crosslang.NginxStreamingBufferDeclaration     `json:"nginx_streaming_buffer,omitempty"`
	LinuxBudget              *crosslang.LinuxBudgetDeclaration              `json:"linux_budget,omitempty"`
	SysctlSwappiness         *crosslang.SysctlSwappinessDeclaration         `json:"sysctl_swappiness,omitempty"`
	GoArchitectureBoundary   *crosslang.GoArchitectureBoundaryDeclaration   `json:"go_architecture_boundary,omitempty"`
	GoHotLoop                *crosslang.GoHotLoopEvidence                   `json:"go_hot_loop,omitempty"`
	GoPool                   *crosslang.GoPoolEvidence                      `json:"go_pool,omitempty"`
	GoPipeline               *crosslang.GoPipelineEvidence                  `json:"go_pipeline,omitempty"`
}

type Counts struct {
	Raw          int `json:"raw"`
	Deduplicated int `json:"deduplicated"`
	Displayed    int `json:"displayed"`
}

type ComplexityAttributionSummary struct {
	Existing       int `json:"existing"`
	NewOrWorsened  int `json:"new_or_worsened"`
	Unattributable int `json:"unattributable"`
	Enforced       int `json:"enforced"`
}

type Layer struct {
	Counts
	NativeRequired int               `json:"native_required"`
	BySeverity     map[string]Counts `json:"by_severity"`
	Details        []Finding         `json:"details"`
}

type Presentation struct {
	SchemaVersion      string                        `json:"schema_version"`
	Stage              string                        `json:"stage"`
	Root               string                        `json:"root"`
	Raw                []Finding                     `json:"raw_findings"`
	Deduplicated       []Finding                     `json:"deduplicated_findings"`
	Layers             map[string]*Layer             `json:"layers"`
	Unclassified       Layer                         `json:"unclassified"`
	ComplexitySummary  Counts                        `json:"complexity_summary"`
	NativeRequired     int                           `json:"native_required"`
	NativeEvidence     any                           `json:"native_evidence"`
	BaseCoverage       *CoverageSummary              `json:"base_coverage,omitempty"`
	TypeCoverage       []archfacts.Coverage          `json:"type_coverage,omitempty"`
	TopologyState      string                        `json:"topology_state"`
	InfraSemanticGraph *archgraph.InfraSemanticGraph `json:"infra_semantic_graph,omitempty"`

	ComplexityAttributionSummary ComplexityAttributionSummary `json:"complexity_attribution_summary"`
	TopRootCauses                []RootCauseSummary           `json:"top_root_causes,omitempty"`
	PackageHealth                []PackageHealthDelta         `json:"package_health,omitempty"`
}

type CoverageSummary struct {
	State           string               `json:"state"`
	Denominator     *int                 `json:"denominator"`
	ParseFailures   int                  `json:"parse_failures"`
	Degraded        int                  `json:"degraded"`
	DegradationRate *float64             `json:"degradation_rate"`
	Rows            []archfacts.Coverage `json:"rows"`
}

func LocalCoverage(rows []archfacts.Coverage, omitted bool) *CoverageSummary {
	c := &CoverageSummary{State: "complete", Rows: append([]archfacts.Coverage{}, rows...)}
	for _, row := range rows {
		if row.State == archfacts.SyntaxInvalid {
			c.ParseFailures++
		}
		if row.State != archfacts.Complete {
			c.Degraded++
		}
	}
	if !omitted {
		total := len(rows)
		c.Denominator = &total
		if total > 0 {
			rate := float64(c.Degraded) / float64(total)
			c.DegradationRate = &rate
		}
	}
	switch {
	case omitted:
		c.State = "truncated"
	case c.Degraded != 0:
		c.State = "partial"
	case len(rows) == 0:
		c.State = "external_unavailable"
	}
	return c
}

func New(stage, root string, raw, dedup []Finding, limits map[string]int) Presentation {
	p := Presentation{
		SchemaVersion: "p3-findings/1", Stage: stage, Root: root, Raw: append([]Finding{}, raw...),
		Deduplicated: append([]Finding{}, dedup...), Layers: make(map[string]*Layer),
		Unclassified: newLayer(), TopologyState: "not_requested",
	}
	for _, name := range []string{"C0", "C1", "A1", "A2", "A3"} {
		layer := newLayer()
		p.Layers[name] = &layer
	}
	mixedComplexitySubjects := p.collectRawStats()
	p.attributeDeduplicatedComplexity(mixedComplexitySubjects)
	p.populateDisplayLayers(limits)
	p.TopRootCauses, p.PackageHealth = summarizePresentation(p.Deduplicated)
	return p
}

func (p *Presentation) collectRawStats() map[string]bool {
	firstObservation := make(map[string]int)
	mixed := make(map[string]bool)
	for _, row := range p.Raw {
		layer := p.layer(row)
		count := layer.BySeverity[row.Severity]
		count.Raw++
		layer.BySeverity[row.Severity] = count
		layer.Raw++
		if !row.complexity() {
			continue
		}
		p.ComplexitySummary.Raw++
		if issue := row.Issue; issue != nil && issue.ComplexityObservation != 0 {
			key := issue.DedupKey
			if first, ok := firstObservation[key]; !ok {
				firstObservation[key] = issue.ComplexityObservation
			} else if first != issue.ComplexityObservation {
				mixed[key] = true
			}
		}
	}
	return mixed
}

func (p *Presentation) attributeDeduplicatedComplexity(mixed map[string]bool) {
	for i := range p.Deduplicated {
		row := &p.Deduplicated[i]
		if !row.complexity() {
			continue
		}
		row.ComplexityAttribution = analyzer.ComplexityUnattributable
		if row.Issue != nil {
			p.ComplexityAttributionSummary.Enforced += row.NativeRequired
			if comparison := row.Issue.ComplexityComparison; comparison != nil && !mixed[row.Issue.DedupKey] {
				row.ComplexityComparison = comparison
				row.ComplexityAttribution = comparison.Attribution
			}
		}
		switch row.ComplexityAttribution {
		case analyzer.ComplexityExisting:
			p.ComplexityAttributionSummary.Existing++
		case analyzer.ComplexityNewOrWorsened:
			p.ComplexityAttributionSummary.NewOrWorsened++
		default:
			p.ComplexityAttributionSummary.Unattributable++
		}
	}
}

func (p *Presentation) populateDisplayLayers(limits map[string]int) {
	displayOrder := slices.Clone(p.Deduplicated)
	slices.SortStableFunc(displayOrder, func(a, b Finding) int {
		return severityRank(b.Severity) - severityRank(a.Severity)
	})
	for _, row := range displayOrder {
		layer := p.layer(row)
		count := layer.BySeverity[row.Severity]
		count.Deduplicated++
		layer.Deduplicated++
		layer.NativeRequired += row.NativeRequired
		p.NativeRequired += row.NativeRequired
		if row.complexity() {
			p.ComplexitySummary.Deduplicated++
		}
		limit, ok := limits[row.Layer]
		if !ok {
			limit = 10
		}
		if layer.Displayed < limit {
			count.Displayed++
			layer.Displayed++
			layer.Details = append(layer.Details, row)
			if row.complexity() {
				p.ComplexitySummary.Displayed++
			}
		}
		layer.BySeverity[row.Severity] = count
	}
}

func newLayer() Layer {
	return Layer{BySeverity: map[string]Counts{"block": {}, "audit_required": {}, "advisory": {}}, Details: []Finding{}}
}

func (p *Presentation) layer(row Finding) *Layer {
	if layer := p.Layers[row.Layer]; layer != nil {
		return layer
	}
	return &p.Unclassified
}

func severityRank(severity string) int {
	switch severity {
	case "block":
		return 3
	case "audit_required":
		return 2
	default:
		return 1
	}
}

func applyBindingMetadata(row *Finding) {
	if row == nil || row.Binding == nil {
		return
	}
	applyBindingMetadataFrom(row, *row.Binding)
}

func applyBindingMetadataFrom(row *Finding, binding Binding) {
	if row == nil {
		return
	}
	row.PredicateID = binding.Predicate
	row.PredicateVersion = binding.Version
	row.CardID = binding.Card
}

func bindingByPredicate(predicate string) (Binding, bool) {
	return p3bindings.ByPredicate(predicate)
}

func (r Finding) complexity() bool {
	return (r.Signal != nil && r.Signal.CanonicalFamily == string(policy.FamilyFunctionComplexity)) ||
		(r.Issue != nil && r.Issue.RuleID == policy.RuleFunctionComplexityWarn)
}

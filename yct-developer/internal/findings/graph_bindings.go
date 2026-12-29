package findings

import (
	"fmt"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/p3bindings"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/stages"
)

const goSQLPoolConfigScope = "go-local-sql-pool-configuration"
const goSQLPoolConfigVersion = "go-sql-pool-config/1"

type sqlPoolOutcomeSpec struct {
	reportOutOfScope bool
	apply            func(edge archgraph.SemanticEdge, row *Finding) error
}

var sqlPoolOutcomeHandlers = map[EvaluationOutcome]sqlPoolOutcomeSpec{
	OutcomeInsufficientEvidence: {
		apply: func(_ archgraph.SemanticEdge, _ *Finding) error {
			return nil
		},
	},
	OutcomeConfirmedViolation: {
		reportOutOfScope: true,
		apply: func(edge archgraph.SemanticEdge, row *Finding) error {
			proof := edge.PoolConfig
			binding, ok := bindings[[2]string{crosslang.SigNetConnPoolOrKeepAliveMissing, goSQLPoolConfigScope}]
			if !ok || edge.ResolutionState != "resolved" || edge.Target == "" ||
				proof.MaxOpen.Declared == nil || proof.MaxIdle.Declared == nil || len(edge.EvidenceAnchors) != 9 {
				return fmt.Errorf("SQL pool finding %s: incomplete confirmed proof or missing binding", edge.Source)
			}
			row.Layer, row.Severity = binding.Layer, binding.SeverityPolicy
			row.Capability, row.Binding = binding.Capability, &binding
			return nil
		},
	},
}

// GoSQLPoolConfig projects fresh typed proof within the files selected by deep-audit.
func GoSQLPoolConfig(graph *archgraph.SemanticGraph, coverage []archfacts.Coverage) ([]Finding, []error) {
	audited := make(map[string]bool, len(coverage))
	for _, row := range coverage {
		if row.Predicate == "local-syntax" && row.State == archfacts.Complete {
			audited[row.Subject] = true
		}
	}
	var result []Finding
	var diagnostics []error
	for _, edge := range graph.Edges {
		row, diag, ok := projectSQLPoolEdge(graph, audited, edge)
		if diag != nil {
			diagnostics = append(diagnostics, diag)
		}
		if ok {
			result = append(result, row)
		}
	}
	return result, diagnostics
}

func isValidSQLPoolEdgeShape(edge archgraph.SemanticEdge) bool {
	return edge.AnalysisScope == goSQLPoolConfigScope &&
		edge.Kind == "DependsOn" &&
		edge.FrameworkOrigin == "database/sql" &&
		edge.EvidenceVersion == goSQLPoolConfigVersion &&
		len(edge.EvidenceAnchors) > 0
}

func firstOutOfScopeAnchor(graph *archgraph.SemanticGraph, audited map[string]bool, anchors []archfacts.Anchor) (archfacts.Anchor, bool) {
	i := slices.IndexFunc(anchors, func(at archfacts.Anchor) bool {
		_, inView := graph.View.Files[at.File]
		return !inView || !audited[at.File] || at.Line <= 0 || at.Column <= 0
	})
	if i < 0 {
		return archfacts.Anchor{}, false
	}
	return anchors[i], true
}

func projectSQLPoolEdge(graph *archgraph.SemanticGraph, audited map[string]bool, edge archgraph.SemanticEdge) (Finding, error, bool) {
	proof := edge.PoolConfig
	if proof == nil || proof.Outcome == "" {
		return Finding{}, nil, false
	}
	outcome := EvaluationOutcome(proof.Outcome)
	if !isValidSQLPoolEdgeShape(edge) {
		return Finding{}, fmt.Errorf("SQL pool finding %s: unsupported typed evidence", edge.Source), false
	}
	spec, supported := sqlPoolOutcomeHandlers[outcome]
	if badAnchor, outOfScope := firstOutOfScopeAnchor(graph, audited, edge.EvidenceAnchors); outOfScope {
		if spec.reportOutOfScope {
			return Finding{}, fmt.Errorf("SQL pool finding %s: anchor %s is outside complete deep-audit scope",
				edge.Source, badAnchor.File), false
		}
		return Finding{}, nil, false
	}
	if !supported {
		return Finding{}, fmt.Errorf("SQL pool finding %s: unsupported outcome %q", edge.Source, outcome), false
	}
	row := Finding{
		Source: "go_semantic_graph", Stage: "review", FindingKind: string(outcome),
		Severity: "advisory", SemanticEdge: &edge, EvaluationOutcome: outcome,
	}
	if err := spec.apply(edge, &row); err != nil {
		return Finding{}, err, false
	}
	applyBindingMetadata(&row)
	return row, nil, true
}

// ArchitectureCandidates exposes the typed phase-three architecture witnesses
// through the same binding path as the other findings.
func ArchitectureCandidates(graph *archgraph.SemanticGraph) []Finding {
	if graph == nil {
		return nil
	}
	result := appendEdgeArchitectureCandidates(nil, graph.Edges)
	result, seen := appendAuditCandidates(result, graph.AuditCandidates)
	return appendResponsibilityCandidates(result, graph.Responsibilities, seen)
}

func appendEdgeArchitectureCandidates(result []Finding, edges []archgraph.SemanticEdge) []Finding {
	for i := range edges {
		edge := &edges[i]
		if edge.Boundary != nil && isArchitectureBoundaryRule(edge.Boundary.Rule) {
			if binding, ok := architectureBinding(edge.Boundary.Rule); ok {
				row := Finding{
					Source: "go_semantic_graph", Stage: "review", Layer: binding.Layer,
					FindingKind: edge.Boundary.Outcome, Severity: binding.SeverityPolicy,
					Capability: binding.Capability, Binding: &binding, SemanticEdge: edge,
					EvaluationOutcome: EvaluationOutcome(edge.Boundary.Outcome),
				}
				applyBindingMetadata(&row)
				result = append(result, row)
			}
		}
		if edge.DIP != nil && (edge.DIP.Outcome == string(OutcomeConfirmedViolation) || edge.DIP.Outcome == string(OutcomeProbableViolation)) {
			if binding, ok := bindingByPredicate("arch.boundary.dip_concrete_infra_dep"); ok {
				sev := binding.SeverityPolicy
				if edge.DIP.Outcome == string(OutcomeProbableViolation) && sev == "" {
					sev = "advisory"
				}
				row := Finding{
					Source: "go_semantic_graph", Stage: "review", Layer: binding.Layer,
					FindingKind: edge.DIP.Outcome, Severity: sev,
					Capability: binding.Capability, Binding: &binding, SemanticEdge: edge,
					EvaluationOutcome: EvaluationOutcome(edge.DIP.Outcome),
				}
				applyBindingMetadata(&row)
				result = append(result, row)
			}
		}
	}
	return result
}

func appendAuditCandidates(result []Finding, candidates []archgraph.SemanticAuditCandidate) ([]Finding, map[[2]string]bool) {
	seen := make(map[[2]string]bool, len(candidates))
	for i := range candidates {
		candidate := candidates[i]
		binding, ok := architectureBinding(candidate.Rule)
		if !ok {
			continue
		}
		seen[[2]string{candidate.Rule, candidate.Discriminator}] = true
		row := Finding{
			Source: "go_semantic_graph", Stage: "review", Layer: binding.Layer,
			FindingKind: candidate.Outcome, Severity: binding.SeverityPolicy,
			Capability: binding.Capability, Binding: &binding,
			EvaluationOutcome: EvaluationOutcome(candidate.Outcome),
			Architecture:      &candidate,
		}
		applyBindingMetadata(&row)
		result = append(result, row)
	}
	return result, seen
}

func appendResponsibilityCandidates(result []Finding, resp *archgraph.ResponsibilityClusterFacts, seen map[[2]string]bool) []Finding {
	if resp == nil {
		return result
	}
	for _, rc := range resp.AuditCandidates {
		if seen[[2]string{rc.Rule, rc.Receiver}] {
			continue
		}
		binding, ok := architectureBinding(rc.Rule)
		if !ok {
			continue
		}
		cand := archgraph.SemanticAuditCandidate{
			Rule: rc.Rule, Outcome: rc.Outcome, Discriminator: rc.Receiver,
		}
		row := Finding{
			Source: "go_semantic_graph", Stage: "review", Layer: binding.Layer,
			FindingKind: rc.Outcome, Severity: binding.SeverityPolicy,
			Capability: binding.Capability, Binding: &binding,
			EvaluationOutcome: EvaluationOutcome(rc.Outcome),
			Architecture:      &cand,
		}
		applyBindingMetadata(&row)
		result = append(result, row)
	}
	return result
}

var architectureBoundaryRules = map[string]bool{
	"arch.dto.inbound_transport_leak_to_core":      true,
	"arch.dto.persistence_entity_outbound_leak":    true,
	"arch.boundary.repository_impl_to_domain":      true,
	"arch.boundary.transaction_handle_to_domain":   true,
	"arch.boundary.ambient_dep_in_core":            true,
	"arch.boundary.core_transitive_io_taint":       true,
	"arch.boundary.cfg_decision_effect_interleave": true,
}

func isArchitectureBoundaryRule(rule string) bool {
	return architectureBoundaryRules[rule]
}

var architectureSignalFallbacks = []string{
	"arch_nonexhaustive_state_transitions", "arch_dto_layer_leakage",
	"arch_wire_backward_compat_break", "arch_proto_field_reservation_break",
	"arch_silent_fail_closed_drop", "arch_non_atomic_outbox_publish",
	"arch_decision_effect_coupling", "arch_dip_and_role_cycle", "arch_god_object_lcom",
	"arch_scattered_behavioral_dispatch", "arch_missing_acl_and_surface_bloat",
}

func architectureBinding(rule string) (Binding, bool) {
	if binding, ok := bindingByPredicate(rule); ok {
		return binding, true
	}
	capName := architectureCapability(rule)
	for _, signal := range architectureSignalFallbacks {
		if binding, ok := bindings[[2]string{signal, capName}]; ok && binding.Predicate == rule {
			return binding, true
		}
	}
	return Binding{}, false
}

var architectureRuleCapabilities = map[string]string{
	"arch.state.nonexhaustive_enum_dispatch":             "go-enum-state-dispatch",
	"arch.state.illegal_or_terminal_transition":          "go-state-transition",
	"arch.dto.inbound_transport_leak_to_core":            "go-dto-boundary",
	"arch.dto.persistence_entity_outbound_leak":          "go-dto-boundary",
	"arch.wire.exported_json_yaml_tag_or_field_break":    "go-wire-compat",
	"arch.wire.proto_tag_removed_or_reused":              "go-proto-field-reservation",
	"arch.error.silent_fail_closed_drop":                 "go-silent-fail-closed",
	"arch.contract.tx_write_direct_mq_publish_no_outbox": "go-tx-direct-mq-publish",
	"arch.pattern.service_locator_hidden_dep":            "go-service-locator-hidden-dependency",
	"arch.boundary.repository_impl_to_domain":            "go-repository-implementation-boundary",
	"arch.boundary.transaction_handle_to_domain":         "go-transaction-handle-boundary",
	"arch.cohesion.package_function_cluster_mixing":      "go-package-function-cluster-mixing",
	"arch.pattern.shotgun_surgery":                       "go-shotgun-surgery",
	"arch.lsp.stubbed_contract_implementation":           "go-stubbed-contract-implementation",
	"arch.lsp.concrete_type_branch_on_abstraction":       "go-concrete-type-branch-abstraction",
	"arch.lsp.postcondition_contract_break":              "go-postcondition-contract-break",
	"arch.pattern.decorator_order_semantic_dependency":   "go-decorator-order-semantic-dependency",
	"arch.pattern.decorator_reentrant_side_effect":       "go-decorator-reentrant-side-effect",
}

func architectureCapability(rule string) string {
	return architectureRuleCapabilities[rule]
}

func Issues(issues []stages.Issue) []Finding {
	result := make([]Finding, 0, len(issues))
	for _, issue := range issues {
		kind := "probable_violation"
		if issue.RuleID == policy.RuleFunctionComplexityWarn {
			kind = "metric"
		}
		row := Finding{Source: "track_a", Layer: ruleLayers[issue.RuleID], FindingKind: kind, Severity: string(issue.Severity), Issue: &issue}
		if issue.RuleID == policy.RuleExportSignatureBreak && issue.ReasonCode == "public_wire_compat_mutation" {
			predicate, capability, signal := "arch.wire.exported_json_yaml_tag_or_field_break", "go-wire-compat", "arch_wire_backward_compat_break"
			if strings.Contains(issue.Message, "protobuf:") {
				predicate, capability, signal = "arch.wire.proto_tag_removed_or_reused", "go-proto-field-reservation", "arch_proto_field_reservation_break"
			}
			if binding, ok := bindings[[2]string{signal, capability}]; ok && binding.Predicate == predicate {
				row.Layer, row.Capability, row.Binding = binding.Layer, binding.Capability, &binding
			}
		}
		applyBindingMetadata(&row)
		result = append(result, row)
	}
	return result
}

func InfraScopeGaps(gaps []crosslang.InfraScopeGap) []Finding {
	result := make([]Finding, 0, len(gaps))
	for _, gap := range gaps {
		row := Finding{
			Source: "track_b", Severity: "advisory", FindingKind: "insufficient_evidence", ScopeCoverage: &gap,
			EvaluationOutcome: OutcomeInsufficientEvidence,
		}
		if binding, ok := scopeGapBinding(gap.Predicate); ok {
			applyBindingMetadataFrom(&row, binding)
		}
		result = append(result, row)
	}
	return result
}

func scopeGapBinding(predicate string) (Binding, bool) {
	switch predicate {
	case "nginx-explicit-timeout":
		return bindingByPredicate("net.outbound.deadline_unbounded")
	case "nginx-keepalive":
		return bindingByPredicate("infra.nginx.keepalive_link_broken")
	default:
		return Binding{}, false
	}
}

// Topology contains validated witnesses. Their old pack does not assert a violation.
func Topology(rows []archgraph.Finding) []Finding {
	result := make([]Finding, 0, len(rows))
	for _, row := range rows {
		layer := topologyLayer(row.Kind)
		finding := Finding{Source: "go_topology", Layer: layer, FindingKind: "observation", Severity: "advisory", Topology: &row}
		if binding, ok := topologyBinding(row.Kind); ok {
			finding.FindingKind = "probable_violation"
			finding.Layer, finding.Binding = binding.Layer, &binding
			applyBindingMetadata(&finding)
		}
		result = append(result, finding)
	}
	return result
}

func topologyLayer(kind string) string {
	switch kind {
	case "conditional_concrete_io", "conditional_concrete_dependency", "assembled_port",
		"external_protocol_interpretation", "import_scc":
		return "A1"
	case "consumer_interface_usage", "named_enum_dispatch", "cross_package_state_write", "observed_state_transition":
		return "A2"
	default:
		if strings.HasPrefix(kind, "dto_") {
			return "A1"
		}
		return ""
	}
}

func topologyBinding(kind string) (Binding, bool) {
	predicate := map[string]string{
		"external_protocol_interpretation": "arch.dto.inbound_transport_leak_to_core",
		"import_scc":                       "arch.boundary.role_layer_cycle",
		"cross_package_state_write":        "arch.boundary.role_layer_cycle",
	}
	if strings.HasPrefix(kind, "dto_") {
		predicate[kind] = "arch.dto.inbound_transport_leak_to_core"
	}
	want, ok := predicate[kind]
	if !ok {
		return Binding{}, false
	}
	for _, binding := range p3bindings.All() {
		if binding.Predicate == want {
			return binding, true
		}
	}
	return Binding{}, false
}

var signalLayers = map[string]string{
	crosslang.SigArchOverlongFunction: "C0", crosslang.SigArchHighCyclomaticComplexity: "C0",
	crosslang.SigArchExcessiveFanOut: "A1", crosslang.SigArchCrossLayerCoupling: "A1",
	crosslang.SigArchLargeBranchChain: "C0", crosslang.SigArchInterfaceBloat: "A2",
	crosslang.SigArchPackageFileBloat: "A2", crosslang.SigArchNestedModuleLayout: "A1",
	crosslang.SigArchMilestoneFileDrift: "A2",
	crosslang.SigLinuxFDOrResourceLeak: "C1", crosslang.SigLinuxUnboundedPipeProcess: "C1",
	crosslang.SigLinuxUnboundedMemoryOrIO: "C1", crosslang.SigLinuxContainerCgroupOOM: "C1",
	crosslang.SigLinuxKernelSysctlRisk: "C1", crosslang.SigNetMissingTimeout: "C1",
	crosslang.SigNetConnPoolOrKeepAliveMissing: "C1", crosslang.SigNetRetryStormOrNoBackoff: "C1",
	crosslang.SigNetMissingCircuitOrBackpressure: "C1", crosslang.SigNetLBHealthcheckOrDrainRisk: "C1",
	crosslang.SigConcLockOrderInversion: "C1", crosslang.SigConcIOUnderLock: "C1",
	crosslang.SigConcUnboundedQueueOrTasks: "C1", crosslang.SigConcTaskLeakOrNoCancel: "A3",
	crosslang.SigGoMutexCopyOrDeferLeak: "C1",
	crosslang.SigAlgoNestedLookupInLoop: "C0", crosslang.SigAlgoRepeatedAllocInHotLoop: "C0",
	crosslang.SigAlgoLargeContainerDegrade: "C1", crosslang.SigPipeSilentNullFallback: "C1",
	crosslang.SigPipeMultiSourceMetricDrift: "C1", crosslang.SigPipeIdempotencyKeyOverwrite: "C1",
	crosslang.SigPipeWatermarkRollback: "C1", crosslang.SigPipeLateOutOfOrderData: "C1",
	crosslang.SigPipeDirtyWriteIsolation: "C1",
}

var ruleLayers = map[string]string{
	policy.RuleFunctionComplexityWarn: "C0", policy.RuleIgnoredErrorRisk: "C0",
	policy.RuleUncheckedTypeAssertion: "C0", policy.RuleMultiLangPitfall: "C0",
	policy.RuleIOInsideLock: "C1", policy.RuleGoMutexCopy: "C1", policy.RuleSQLQueryInLoop: "C1",
	policy.RuleUnboundedSelect: "C1", policy.RuleUnboundedReadAll: "C1", policy.RuleHTTPNoTimeout: "C1",
	policy.RuleHTTPServerNoTimeouts: "C1", policy.RuleDeferInLoopLeak: "C1",
	policy.RuleSQLTxMissingRollback: "C1", policy.RuleResourceLeakAndErr: "C1",
	policy.RuleLockWithoutDeferUnlock: "C1", policy.RuleTimerLeakInLoop: "C1",
	policy.RuleDependencyLayerRisk: "A1", policy.RuleOutboxTopicWiring: "A1",
	policy.RuleExportSignatureBreak: "A1", policy.RuleInitHeavyIO: "A1",
	policy.RuleLargeInterfaceISP: "A2", policy.RuleGodStructSRP: "A2", policy.RuleStrategyBranchSmell: "A2",
	policy.RuleGoroutineLifecycleLeak: "A3", policy.RuleHandlerCtxDetached: "A3",
}

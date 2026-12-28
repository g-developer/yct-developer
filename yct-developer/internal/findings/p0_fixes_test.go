package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archgraph"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestP0MetricObservationSeparationAndAllBindings(t *testing.T) {
	// Pure complexity metric must never claim scattered_behavioral_dispatch or lcom4.
	metricSigs := Signals([]crosslang.HighLevelSignal{
		{
			SignalID: crosslang.SigArchHighCyclomaticComplexity, Domain: crosslang.DomainArchitecture,
			AdapterKind: "go", File: "a.go", SectionOrSymbol: "fn", LineStart: 10, LineEnd: 10,
			Severity: "audit_required", Confidence: "high",
		},
		{
			SignalID: crosslang.SigArchOverlongFunction, Domain: crosslang.DomainArchitecture,
			AdapterKind: "go", File: "a.go", SectionOrSymbol: "fn", LineStart: 20, LineEnd: 20,
			Severity: "advisory", Confidence: "high",
		},
		{
			SignalID: crosslang.SigAlgoRepeatedAllocInHotLoop, Domain: crosslang.DomainAlgorithmHotDS,
			AdapterKind: "python", File: "a.py", SectionOrSymbol: "fn", LineStart: 30, LineEnd: 30,
			Severity: "advisory", Confidence: "medium",
			Detail: "json.dumps() invoked repeatedly inside loop",
		},
	})
	if len(metricSigs) != 3 {
		t.Fatalf("got %d findings, want 3", len(metricSigs))
	}
	if metricSigs[0].FindingKind != "metric" || metricSigs[0].PredicateID != "metric.function.cyclomatic_complexity" {
		t.Fatalf("unexpected cyclomatic finding: %+v", metricSigs[0])
	}
	if metricSigs[1].FindingKind != "metric" || metricSigs[1].PredicateID != "metric.function.length" {
		t.Fatalf("unexpected length finding: %+v", metricSigs[1])
	}
	if metricSigs[2].PredicateID != "algo.alloc.hot_encoder_allocation" {
		t.Fatalf("json.dumps misclassified as %q", metricSigs[2].PredicateID)
	}

	// Topology observed_state_transition must remain an observation without terminal-transition violation binding.
	topo := Topology([]archgraph.Finding{
		{Kind: "observed_state_transition", Subject: "qdrantCircuitBreaker.allow"},
		{Kind: "conditional_concrete_io", Subject: "fn"},
	})
	for _, row := range topo {
		if row.FindingKind != "observation" || row.Binding != nil || row.PredicateID != "" {
			t.Fatalf("observation misclassified as violation: %+v", row)
		}
	}

	// Disambiguated composite bindings + ArchitectureCandidates coverage (edge.DIP, Responsibilities, 26+ predicates).
	multi := Signals([]crosslang.HighLevelSignal{{
		SignalID: "arch_consumer_isp_violation", Domain: crosslang.DomainArchitecture,
		AdapterKind: "go", File: "svc.go", SectionOrSymbol: "Svc", LineStart: 5, LineEnd: 5,
		Severity: "audit_required", Confidence: "high",
		Capability: "go-architecture-consumer-interface-matrix",
		Detail:     "disjoint method clusters across consumers",
	}})
	if multi[0].PredicateID != "arch.pattern.consumer_method_disjoint_clusters" {
		t.Fatalf("composite binding failed to disambiguate disjoint clusters: %+v", multi[0])
	}

	graph := &archgraph.SemanticGraph{
		Edges: []archgraph.SemanticEdge{
			{
				Kind: "DependsOn", Source: "Type:domain.Svc", Target: "Type:sql.DB",
				EvidenceAnchors: []archfacts.Anchor{{File: "domain/svc.go", Line: 10, Column: 1}},
				DIP:             &archgraph.DependencyAssessment{Outcome: "confirmed_violation", Reason: "domain depends on infra"},
			},
		},
		AuditCandidates: []archgraph.SemanticAuditCandidate{
			{Rule: "arch.pattern.scattered_behavioral_dispatch", Outcome: "probable_violation", Discriminator: "Type:Kind"},
			{Rule: "arch.boundary.role_layer_cycle", Outcome: "probable_violation"},
			{Rule: "go.iface.provider_single_impl_pollution", Outcome: "probable_violation", Discriminator: "Interface:Repo"},
			{Rule: "go.gin.ctx_async_goroutine_escape", Outcome: "probable_violation", Discriminator: "handle"},
		},
		Responsibilities: &archgraph.ResponsibilityClusterFacts{
			AuditCandidates: []archgraph.ResponsibilityCandidate{
				{Rule: "arch.cohesion.lcom4_disjoint_responsibilities", Outcome: "probable_violation", Receiver: "Type:God"},
			},
		},
	}
	archFindings := ArchitectureCandidates(graph)
	preds := make(map[string]bool)
	for _, f := range archFindings {
		preds[f.PredicateID] = true
		if f.FindingKind == "" || f.Binding == nil {
			t.Fatalf("unprojected architecture candidate: %+v", f)
		}
	}
	for _, want := range []string{
		"arch.boundary.dip_concrete_infra_dep",
		"arch.pattern.scattered_behavioral_dispatch",
		"arch.boundary.role_layer_cycle",
		"go.iface.provider_single_impl_pollution",
		"go.gin.ctx_async_goroutine_escape",
		"arch.cohesion.lcom4_disjoint_responsibilities",
	} {
		if !preds[want] {
			t.Fatalf("missing predicate %q in ArchitectureCandidates: got %+v", want, preds)
		}
	}

	p := New("review", t.TempDir(), metricSigs, metricSigs, nil)
	if len(p.TopRootCauses) == 0 || p.TopRootCauses[0].Key != "function_complexity" || p.TopRootCauses[0].Count != 2 {
		t.Fatalf("expected function_complexity top root cause with count 2, got %+v", p.TopRootCauses)
	}
	if len(p.PackageHealth) != 1 || p.PackageHealth[0].Package != "." || p.PackageHealth[0].Total != 3 {
		t.Fatalf("unexpected package health delta: %+v", p.PackageHealth)
	}
}

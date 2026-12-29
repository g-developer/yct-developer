package findings

import (
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
)

func TestLegacySignalsProjectPredicateCardWithoutTypedWitness(t *testing.T) {
	cases := []struct {
		name      string
		signal    string
		detail    string
		predicate string
		card      string
	}{
		{
			name:      "foreign storage boundary",
			signal:    crosslang.SigArchCrossLayerCoupling,
			detail:    "module directly reads a foreign private base table",
			predicate: "arch.pattern.missing_acl_adapter",
			card:      "card.refactoring.dependency_hygiene_and_minimal_surface",
		},
		{
			name:      "known length allocation",
			signal:    crosslang.SigAlgoRepeatedAllocInHotLoop,
			detail:    "map populated inside known-length loop without preallocation",
			predicate: "algo.alloc.known_cardinality_prealloc_missing",
			card:      "card.performance.hot_path_prealloc_and_escape",
		},
		{
			name:      "typescript encoder allocation",
			signal:    crosslang.SigAlgoRepeatedAllocInHotLoop,
			detail:    "JSON.stringify called repeatedly inside hot loop",
			predicate: "algo.alloc.hot_encoder_allocation",
			card:      "card.performance.linear_string_and_buffer_reuse",
		},
		{
			name:      "dirty write boundary",
			signal:    crosslang.SigPipeDirtyWriteIsolation,
			detail:    "function executes multiple DB writes without a transaction boundary",
			predicate: "pipe.tx.write_isolation_boundary_missing",
			card:      "card.storage.bound_transaction_lock_wait",
		},
		{
			name:      "nested lookup",
			signal:    crosslang.SigAlgoNestedLookupInLoop,
			detail:    "nested loop performing a linear equality scan",
			predicate: "algo.loop.repeated_linear_lookup",
			card:      "card.performance.index_repeated_lookup",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := Signals([]crosslang.HighLevelSignal{{
				SignalID: tc.signal, Domain: crosslang.DomainAlgorithmHotDS,
				AdapterKind: "legacy", File: "sample", SectionOrSymbol: "run",
				LineStart: 1, LineEnd: 1, Severity: "advisory", Confidence: "medium",
				Detail: tc.detail,
			}})
			if len(rows) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(rows), rows)
			}
			if rows[0].Binding != nil {
				t.Fatalf("raw legacy signal must not claim typed binding: %+v", rows[0])
			}
			if rows[0].PredicateID != tc.predicate || rows[0].CardID != tc.card || rows[0].PredicateVersion != 1 {
				t.Fatalf("legacy predicate/card projection mismatch: %+v", rows[0])
			}
		})
	}
}

func TestInfraScopeGapsProjectPredicateCardWithoutTypedWitness(t *testing.T) {
	rows := InfraScopeGaps([]crosslang.InfraScopeGap{
		{Coverage: structCoverage("nginx-explicit-timeout"), File: "nginx.conf", LineStart: 1, LineEnd: 2},
		{Coverage: structCoverage("nginx-keepalive"), File: "nginx.conf", LineStart: 3, LineEnd: 4},
	})
	if len(rows) != 2 || rows[0].Binding != nil || rows[1].Binding != nil {
		t.Fatalf("scope gaps must remain untyped: %+v", rows)
	}
	if rows[0].PredicateID != "net.outbound.deadline_unbounded" || rows[0].CardID != "card.resilience.explicit_deadline_propagation" {
		t.Fatalf("timeout scope mapping mismatch: %+v", rows[0])
	}
	if rows[1].PredicateID != "infra.nginx.keepalive_link_broken" || rows[1].CardID != "card.performance.nginx_upstream_keepalive_and_buffering" {
		t.Fatalf("keepalive scope mapping mismatch: %+v", rows[1])
	}
}

func structCoverage(predicate string) archfacts.Coverage {
	return archfacts.Coverage{Predicate: predicate, State: archfacts.Partial}
}

func TestLayoutHygieneSignalsProjectPredicateMetadata(t *testing.T) {
	cases := []struct {
		signal    string
		layer     string
		predicate string
	}{
		{crosslang.SigArchPackageFileBloat, "A2", "arch.cohesion.package_function_cluster_mixing"},
		{crosslang.SigArchNestedModuleLayout, "A1", "arch.boundary.shared_util_domain_pollution"},
		{crosslang.SigArchMilestoneFileDrift, "A2", "arch.cohesion.package_function_cluster_mixing"},
	}
	for _, tc := range cases {
		rows := Signals([]crosslang.HighLevelSignal{{
			SignalID: tc.signal, Domain: crosslang.DomainArchitecture,
			AdapterKind: "go", File: "internal/pkg/a.go", SectionOrSymbol: "package:internal/pkg",
			LineStart: 1, LineEnd: 1, Severity: "advisory", Confidence: "high",
			Detail: "layout hygiene test",
		}})
		if len(rows) != 1 || rows[0].Layer != tc.layer || rows[0].PredicateID != tc.predicate {
			t.Fatalf("signal %s projection mismatch: %+v", tc.signal, rows)
		}
	}
}

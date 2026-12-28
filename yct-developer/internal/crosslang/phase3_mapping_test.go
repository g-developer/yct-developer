package crosslang

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestPhase3LegacyComplexityCardsAreDispersed(t *testing.T) {
	cards := []tokenize.CardV2{
		{CardID: "card.refactoring.break_god_object_with_guard_tests", Status: "active", Stack: "lang_agnostic", Title: "break god object"},
		{CardID: "card.refactoring.go_consumer_interface_and_package_design", Status: "active", Stack: "go", Title: "Go package design"},
		{CardID: "card.refactoring.strategy_state_over_branch_chains", Status: "active", Stack: "lang_agnostic", Title: "strategy"},
		{CardID: "card.refactoring.dependency_hygiene_and_minimal_surface", Status: "active", Stack: "lang_agnostic", Title: "dependency hygiene"},
		{CardID: "card.refactoring.dependency_inversion_and_acyclic_layers", Status: "active", Stack: "lang_agnostic", Title: "dependency inversion"},
		{CardID: "card.refactoring.separate_decisions_from_effects", Status: "active", Stack: "lang_agnostic", Title: "legacy mother"},
	}
	base := HighLevelSignal{Domain: DomainArchitecture, File: "pkg/a.go", SectionOrSymbol: "A", LineStart: 1, LineEnd: 4, Severity: "audit_required"}
	cases := []struct {
		name, signal, adapter, detail, wantCard string
	}{
		{"go-mid", SigArchHighCyclomaticComplexity, "go", "function A has cyclomatic complexity 16 (>=12 threshold)", "card.refactoring.go_consumer_interface_and_package_design"},
		{"ts-mid", SigArchHighCyclomaticComplexity, "typescript", "TS/JS function A has cyclomatic complexity 16 (>=12 threshold)", "card.refactoring.dependency_hygiene_and_minimal_surface"},
		{"folded", SigArchHighCyclomaticComplexity, "typescript", "function A has cyclomatic complexity 46 [folded arch_overlong_function: function A spans 270 lines]", "card.refactoring.break_god_object_with_guard_tests"},
		{"branch", SigArchLargeBranchChain, "go", "function A has a 6-branch switch dispatch chain", "card.refactoring.strategy_state_over_branch_chains"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := base
			sig.SignalID, sig.AdapterKind, sig.Detail = tc.signal, tc.adapter, tc.detail
			obs := BindSignalsToLangAgnosticCards([]HighLevelSignal{sig}, cards)
			if len(obs) != 1 || obs[0].CardID != tc.wantCard {
				t.Fatalf("binding = %+v, want card %s", obs, tc.wantCard)
			}
			if obs[0].CardID == "card.refactoring.separate_decisions_from_effects" {
				t.Fatal("legacy mother card was selected")
			}
		})
	}
}

func TestPhase3TypedBindingCarriesPredicateToObligation(t *testing.T) {
	cards := []tokenize.CardV2{{
		CardID: "card.refactoring.dependency_inversion_and_acyclic_layers", Status: "active", Stack: "lang_agnostic", Title: "dependency inversion",
	}}
	sig := HighLevelSignal{
		SignalID: SigArchCrossLayerCoupling, Capability: GoDomainInfraDependencyCapability,
		Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/a.go", SectionOrSymbol: "import:x", LineStart: 3, LineEnd: 3,
		Severity: "audit_required",
	}
	obs := BindSignalsToLangAgnosticCards([]HighLevelSignal{sig}, cards)
	if len(obs) != 1 || obs[0].CardID != cards[0].CardID || obs[0].PredicateID == "" {
		t.Fatalf("typed binding = %+v, want card and predicate", obs)
	}
}

package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestB11KnownCardinalityUsesGoHotLoopEvidence(t *testing.T) {
	signal := crosslang.HighLevelSignal{
		SignalID: crosslang.SigAlgoRepeatedAllocInHotLoop, Domain: crosslang.DomainAlgorithmHotDS,
		AdapterKind: "go", File: "sample.go", SectionOrSymbol: "run", LineStart: 8, LineEnd: 8,
		Severity: "advisory", Confidence: "high", Capability: "go-known-length-slice-growth",
		GoHotLoop: &crosslang.GoHotLoopEvidence{
			LoopAnchor: archfacts.Anchor{File: "sample.go", Line: 6, Column: 2},
			CallAnchor: archfacts.Anchor{File: "sample.go", Line: 8, Column: 3},
			Operation:  "known-length-slice-growth",
		},
	}
	rows := Signals([]crosslang.HighLevelSignal{signal})
	if len(rows) != 1 || rows[0].Binding == nil || rows[0].Binding.Predicate != "algo.alloc.known_cardinality_prealloc_missing" || rows[0].EvidenceVersion != "go-hot-loop/1" || rows[0].GoHotLoop == nil {
		t.Fatalf("known-cardinality evidence did not bind through GoHotLoop: %+v", rows)
	}

	signal.GoHotLoop = nil
	rows = Signals([]crosslang.HighLevelSignal{signal})
	if len(rows) != 1 || rows[0].Binding != nil || rows[0].EvidenceVersion != "" || rows[0].Capability != "" || rows[0].Signal == nil || rows[0].Signal.Capability != "" {
		t.Fatalf("missing known-cardinality evidence must clear typed binding: %+v", rows)
	}
}

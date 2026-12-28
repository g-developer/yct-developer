package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestB10MissingEvidenceStaysRawOnly(t *testing.T) {
	cases := []struct {
		name       string
		signalID   string
		capability string
	}{
		{name: "resource", signalID: crosslang.SigLinuxFDOrResourceLeak, capability: "go-unclosed-handle"},
		{name: "transport", signalID: crosslang.SigNetConnPoolOrKeepAliveMissing, capability: "go-http-transport-reuse"},
		{name: "bulkhead", signalID: crosslang.SigNetMissingCircuitOrBackpressure, capability: "go-downstream-bulkhead"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := Signals([]crosslang.HighLevelSignal{{
				SignalID: tc.signalID, Domain: crosslang.DomainNetworkLB, AdapterKind: "go",
				File: "sample.go", SectionOrSymbol: "run", LineStart: 1, LineEnd: 1,
				Severity: "advisory", Confidence: "high", Capability: tc.capability,
			}})
			if len(rows) != 1 || rows[0].Binding != nil || rows[0].EvidenceVersion != "" || rows[0].Capability != "" || rows[0].Signal == nil || rows[0].Signal.Capability != "" {
				t.Fatalf("missing evidence must clear typed binding: %+v", rows)
			}
		})
	}
}

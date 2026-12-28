package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestB8TypedEvidenceProjectsAndMissingEvidenceDoesNotBind(t *testing.T) {
	signals := crosslang.AnalyzeGoFile("sample.go", []byte(`package sample
import "os/exec"
func run() { exec.Command("worker") }
`))
	rows := Signals(signals)
	var bound bool
	for _, row := range rows {
		if row.Signal != nil && row.Signal.Capability == "go-subprocess-command" {
			bound = true
			if row.Binding == nil || row.Binding.Predicate != "linux.subprocess.missing_deadline_or_cancel" ||
				row.EvidenceVersion != "go-subprocess-declaration/1" || row.GoSubprocess == nil {
				t.Fatalf("missing subprocess binding evidence: %+v", row)
			}
		}
	}
	if !bound {
		t.Fatal("missing subprocess typed binding")
	}

	for _, withoutEvidence := range []crosslang.HighLevelSignal{
		{SignalID: crosslang.SigLinuxUnboundedPipeProcess, Domain: crosslang.DomainLinuxSystem, AdapterKind: "go", File: "sample.go", SectionOrSymbol: "run", LineStart: 2, LineEnd: 2, Severity: "audit_required", Confidence: "high", Capability: "go-subprocess-command"},
		{SignalID: crosslang.SigLinuxUnboundedMemoryOrIO, Domain: crosslang.DomainLinuxSystem, AdapterKind: "go", File: "sample.go", SectionOrSymbol: "run", LineStart: 3, LineEnd: 3, Severity: "block", Confidence: "high", Capability: "go-unbounded-payload-read"},
		{SignalID: crosslang.SigNetMissingTimeout, Domain: crosslang.DomainNetworkLB, AdapterKind: "go", File: "sample.go", SectionOrSymbol: "run", LineStart: 4, LineEnd: 4, Severity: "audit_required", Confidence: "high", Capability: "go-outbound-deadline"},
		{SignalID: crosslang.SigNetMissingTimeout, Domain: crosslang.DomainNetworkLB, AdapterKind: "go", File: "sample.go", SectionOrSymbol: "run", LineStart: 5, LineEnd: 5, Severity: "audit_required", Confidence: "high", Capability: "go-detached-caller-context"},
		{SignalID: crosslang.SigNetMissingCircuitOrBackpressure, Domain: crosslang.DomainNetworkLB, AdapterKind: "kubernetes", File: "ingress.yaml", SectionOrSymbol: "Ingress:public", LineStart: 2, LineEnd: 2, Severity: "audit_required", Confidence: "high", Capability: "k8s-ingress-admission"},
		{SignalID: crosslang.SigNetRetryStormOrNoBackoff, Domain: crosslang.DomainNetworkLB, AdapterKind: "nginx", File: "nginx.conf", SectionOrSymbol: "location:/api", LineStart: 2, LineEnd: 2, Severity: "audit_required", Confidence: "high", Capability: "nginx-retry-budget"},
	} {
		rows = Signals([]crosslang.HighLevelSignal{withoutEvidence})
		if len(rows) != 1 || rows[0].Binding != nil || rows[0].EvidenceVersion != "" || rows[0].Capability != "" {
			t.Fatalf("missing evidence must retain raw signal without contract binding: %+v", rows)
		}
	}
}

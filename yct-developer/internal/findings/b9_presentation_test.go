package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestB9TypedEvidencePresentationAndMissingEvidence(t *testing.T) {
	limits := crosslang.AnalyzeInfraFile("deploy.yaml", []byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec: {template: {spec: {containers: [{name: api}]}}}
`))
	outlier := crosslang.AnalyzeInfraFile("rule.yaml", []byte(`{apiVersion: networking.istio.io/v1beta1, kind: DestinationRule, metadata: {name: api}, spec: {}}`))
	spawn := crosslang.AnalyzeGoFile("sample.go", []byte(`package sample
func run(xs []int) { for range xs { go func() {}() } }
`))

	want := map[string]string{
		"k8s-resource-limits":                 "k8s-resource-limits/1",
		"k8s-outlier-policy":                  "k8s-outlier-policy/1",
		crosslang.GoDirectLoopSpawnCapability: "go-loop-spawn/1",
	}
	var typed []crosslang.HighLevelSignal
	for _, signals := range [][]crosslang.HighLevelSignal{limits, outlier, spawn} {
		for _, signal := range signals {
			if version, ok := want[signal.Capability]; ok {
				rows := Signals([]crosslang.HighLevelSignal{signal})
				if len(rows) != 1 || rows[0].Binding == nil || rows[0].EvidenceVersion != version {
					t.Fatalf("typed B9 signal did not bind: capability=%s rows=%+v", signal.Capability, rows)
				}
				typed = append(typed, signal)
			}
		}
	}
	if len(typed) != len(want) {
		t.Fatalf("missing typed B9 capabilities: got %d signals %+v", len(typed), typed)
	}

	for _, signal := range typed {
		withoutEvidence := signal
		withoutEvidence.Capability = signal.Capability
		withoutEvidence.K8sResourceLimits = nil
		withoutEvidence.K8sOutlierPolicy = nil
		withoutEvidence.GoLoopSpawn = nil
		rows := Signals([]crosslang.HighLevelSignal{withoutEvidence})
		if len(rows) != 1 || rows[0].Binding != nil || rows[0].EvidenceVersion != "" || rows[0].Capability != "" {
			t.Fatalf("missing B9 evidence must retain raw-only presentation: capability=%s rows=%+v", signal.Capability, rows)
		}
	}
}

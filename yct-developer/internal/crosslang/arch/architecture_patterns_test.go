package arch_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"
)

func architectureSignalCount(signals []crosslang.HighLevelSignal, id string) int {
	count := 0
	for _, signal := range signals {
		if signal.SignalID == id {
			count++
		}
	}
	return count
}

func TestArchitecturePatternSignals(t *testing.T) {
	tests := []struct {
		name string
		path string
		src  string
		id   string
		want int
	}{
		{
			name: "repeated route switches need registry",
			path: "internal/collector/routes.go",
			src: `package collector
func one(sourceID string) string { switch sourceID { case "a": return "a" }; return "" }
func two(sourceID string) string { switch sourceID { case "b": return "b" }; return "" }
func three(sourceID string) string { switch sourceID { case "c": return "c" }; return "" }
`,
			id:   crosslang.SigArchFactoryRegistryGap,
			want: 1,
		},
		{
			name: "registry suppresses repeated route switches",
			path: "internal/collector/routes.go",
			src: `package collector
func dispatch(sourceID string, registry map[string]func() string) string {
	switch sourceID { case "a": return registry[sourceID]() }
	switch sourceID { case "b": return registry[sourceID]() }
	switch sourceID { case "c": return registry[sourceID]() }
	return ""
}
`,
			id:   crosslang.SigArchFactoryRegistryGap,
			want: 0,
		},
		{
			name: "adapter raw state literal",
			path: "internal/adapter/status_adapter.go",
			src: `package adapter
func convert(status int) string {
	switch status {
	case 1: return "pending"
	case 2: return "done"
	default: return "unknown"
	}
}
`,
			id:   crosslang.SigArchStateMagicInAdapter,
			want: 1,
		},
		{
			name: "named state constants are not magic",
			path: "internal/adapter/status_adapter.go",
			src: `package adapter
const (
	StatePending = 1
	StateDone = 2
)
func convert(status int) string {
	switch status {
	case StatePending: return "pending"
	case StateDone: return "done"
	default: return "unknown"
	}
}
`,
			id:   crosslang.SigArchStateMagicInAdapter,
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := crosslang.AnalyzeFile(tc.path, []byte(tc.src))
			if count := architectureSignalCount(got, tc.id); count != tc.want {
				t.Fatalf("signal %s count=%d want=%d: %+v", tc.id, count, tc.want, got)
			}
		})
	}
}

func TestArchitectureStateTransitionAsymmetry(t *testing.T) {
	asymmetric := []byte(`package workflow
const InFlight = "IN_FLIGHT"
func Retry(state string) string {
	switch state { case "PENDING": return InFlight; default: return state }
}
func ManualReplay(state string) string {
	switch state { case "PENDING": return "DONE"; default: return state }
}
`)
	got := crosslang.AnalyzeFile("internal/workflow/transitions.go", asymmetric)
	if count := architectureSignalCount(got, crosslang.SigArchStateTransitionAsymmetry); count != 1 {
		t.Fatalf("asymmetric transitions count=%d want=1: %+v", count, got)
	}

	symmetric := []byte(`package workflow
const InFlight = "IN_FLIGHT"
func Retry(state string) string {
	switch state { case "PENDING": return InFlight; default: return state }
}
func ManualReplay(state string) string {
	switch state { case "PENDING": return InFlight; default: return state }
}
`)
	if got := crosslang.AnalyzeFile("internal/workflow/transitions.go", symmetric); architectureSignalCount(got, crosslang.SigArchStateTransitionAsymmetry) != 0 {
		t.Fatalf("symmetric transitions were flagged: %+v", got)
	}

	withoutIntermediate := []byte(`package workflow
func Retry(state string) string {
	switch state { case "PENDING": return "DONE"; default: return state }
}
func ManualReplay(state string) string {
	switch state { case "PENDING": return "DONE"; default: return state }
}
`)
	if got := crosslang.AnalyzeFile("internal/workflow/transitions.go", withoutIntermediate); architectureSignalCount(got, crosslang.SigArchStateTransitionAsymmetry) != 0 {
		t.Fatalf("transition without an observed intermediate state was flagged: %+v", got)
	}
}

func TestArchitecturePatternSignalsStayOutsideCanonicalSet(t *testing.T) {
	for _, id := range []string{crosslang.SigArchFactoryRegistryGap, crosslang.SigArchStateMagicInAdapter, crosslang.SigArchStateTransitionAsymmetry} {
		for _, canonical := range crosslang.AllCanonicalSignals {
			if strings.EqualFold(id, canonical) {
				t.Fatalf("non-canonical architecture signal %q entered AllCanonicalSignals", id)
			}
		}
	}
}

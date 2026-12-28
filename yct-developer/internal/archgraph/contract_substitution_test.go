package archgraph

import (
	"context"
	"slices"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoContractSubstitutionRequiresProductionInstance(t *testing.T) {
	root := t.TempDir()
	const module = "example.test/stub"
	const entry = `package main
import "example.test/stub/service"
func main() {
`
	writeFiles(t, root, map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.26.0\n",
		"service/service.go": `package service
type Writer interface { Write(string) }
type Service struct { writer Writer }
func New(writer Writer) *Service { return &Service{writer: writer} }
func (svc *Service) Save(message string) { svc.writer.Write(message) }

type Stub struct{}
func Placeholder() *Stub { return &Stub{} }
func (*Stub) Write(string) { (panic)("stub") }
type Good struct{}
func (Good) Write(string) {}
type Guarded struct{}
func (Guarded) Write(message string) {
	if message == "" { panic("empty") }
}
type Unused struct{}
func (Unused) Write(string) { panic("unused") }

type BatchWriter struct{ messages []string }
var pending = []string{"queued"}
func (w *BatchWriter) Write(string) { w.messages = append(w.messages, pending...) }

type RecordingWriter struct{ messages []string }
func (w *RecordingWriter) Write(message string) { w.messages = append(w.messages, message) }
`,
		"shadow/shadow.go": `package shadow
type Shadow struct{}
func panic(string) {}
func (Shadow) Write(string) { panic("shadowed builtin") }
`,
		"service/fake_test.go": `package service
type Fake struct{}
func (Fake) Write(string) { panic("test double") }
func useDouble() { svc := New(Fake{}); svc.Save("ready") }
`,
		"cmd/wired/main.go": entry + `	writer := service.Placeholder()
	var svc = service.New(writer)
	svc.Save("ready")
}
`,
		"cmd/separate/main.go": entry + `	unused := service.New(service.Placeholder())
	used := service.New(service.Good{})
	_ = unused
	used.Save("ready")
}
`,
		"cmd/rebound/main.go": entry + `	svc := service.New(service.Placeholder())
	svc = service.New(service.Good{})
	svc.Save("ready")
}
`,
		"cmd/branch/main.go": entry + `	svc := service.New(service.Placeholder())
	if enabled() { svc.Save("ready") }
}
func enabled() bool { return false }
`,
		"cmd/guard/main.go": entry + `	svc := service.New(service.Guarded{})
	svc.Save("ready")
}
`,
		"cmd/shadow/main.go": `package main
import (
	"example.test/stub/service"
	"example.test/stub/shadow"
)
func main() {
	svc := service.New(shadow.Shadow{})
	svc.Save("ready")
}
`,
		"cmd/producer/main.go": entry + `	svc := service.New(writer)
	svc.Save("ready")
}
var writer *service.Stub
`,
		"cmd/appendprefix/main.go": entry + `	first := service.New(&service.BatchWriter{})
	first.Save("ready")
	later := service.New(service.Placeholder())
	later.Save("ready")
}
`,
		"cmd/writeprefix/main.go": entry + `	first := service.New(&service.RecordingWriter{})
	first.Save("ready")
	later := service.New(service.Good{})
	later.Save("ready")
}
`,
	})

	pack, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if pack.Version != "go-topology/1" || graph.Version != contractSubstitutionVersion {
		t.Fatalf("unexpected versions: topology %q, semantic graph %q", pack.Version, graph.Version)
	}

	const stub = "Method:(*example.test/stub/service.Stub).Write"
	candidates := make([]SemanticAuditCandidate, 0, 1)
	for _, candidate := range graph.AuditCandidates {
		if candidate.Rule == stubbedContractRule {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) != 1 {
		t.Fatalf("got candidates %+v", graph.AuditCandidates)
	}
	candidate := candidates[0]
	wantSites := []DispatchSite{
		{"Function:" + module + "/cmd/wired.main", archfacts.Anchor{File: "cmd/wired/main.go", Line: 6, Column: 2}},
		{stub, archfacts.Anchor{File: "service/service.go", Line: 9, Column: 30}},
	}
	if candidate.Rule != stubbedContractRule || candidate.Outcome != "confirmed_violation" || !slices.Equal(candidate.Sites, wantSites) {
		t.Fatalf("unexpected candidate: %+v", candidate)
	}

	edgesByAssembly := make(map[archfacts.Anchor]SemanticEdge)
	for _, edge := range graph.Edges {
		if edge.AnalysisScope != "go-production-field-dispatch" {
			continue
		}
		if edge.AssemblyAt == nil || edge.Field == nil || edge.Field.Name != "writer" ||
			edge.Kind != "Dispatches" || edge.Constructor != "Constructor:"+module+"/service.New" {
			t.Fatalf("unexpected dispatch edge: %+v", edge)
		}
		edgesByAssembly[*edge.AssemblyAt] = edge
	}
	expected := []struct {
		file, target, reason string
		line, column         int
	}{
		{"wired", stub, "", 5, 12},
		{"separate", "", "unproven_production_instance_call", 4, 12},
		{"separate", "Method:(example.test/stub/service.Good).Write", "", 5, 10},
		{"rebound", "", "unproven_production_instance_call", 4, 9},
		{"rebound", "", "unproven_production_instance_call", 5, 8},
		{"branch", "", "unproven_production_instance_call", 4, 9},
		{"guard", "Method:(example.test/stub/service.Guarded).Write", "", 4, 9},
		{"shadow", "Method:(example.test/stub/shadow.Shadow).Write", "", 7, 9},
		{"producer", "", "unproven_concrete_producer", 4, 9},
		{"appendprefix", "Method:(*example.test/stub/service.BatchWriter).Write", "", 4, 11},
		{"appendprefix", "", "unproven_production_instance_call", 6, 11},
		{"writeprefix", "Method:(*example.test/stub/service.RecordingWriter).Write", "", 4, 11},
		{"writeprefix", "Method:(example.test/stub/service.Good).Write", "", 6, 11},
	}
	if len(edgesByAssembly) != len(expected) {
		t.Fatalf("got %d assembly dispatches, want %d", len(edgesByAssembly), len(expected))
	}
	for _, want := range expected {
		at := archfacts.Anchor{File: "cmd/" + want.file + "/main.go", Line: want.line, Column: want.column}
		edge, ok := edgesByAssembly[at]
		if !ok || edge.Target != want.target || edge.Reason != want.reason {
			t.Errorf("dispatch at %+v = %+v, want target %q, reason %q", at, edge, want.target, want.reason)
			continue
		}
		if want.reason != "" && (edge.ResolutionState != "unknown" || edge.Confidence != "unknown") {
			t.Errorf("unproven assembly presented as resolved: %+v", edge)
		}
		if !slices.Contains(edge.EvidenceAnchors, at) {
			t.Errorf("missing assembly witness %+v in %+v", at, edge.EvidenceAnchors)
		}
		if want.target == stub {
			wantAnchors := []archfacts.Anchor{
				{File: "cmd/wired/main.go", Line: 4, Column: 12},  // producer call
				{File: "service/service.go", Line: 8, Column: 1},  // producer declaration
				{File: "service/service.go", Line: 4, Column: 52}, // named field initialization
				{File: "service/service.go", Line: 2, Column: 25}, // port declaration
				{File: "service/service.go", Line: 5, Column: 44}, // port call
				wantSites[0].At, wantSites[1].At,
			}
			for _, anchor := range wantAnchors {
				if !slices.Contains(edge.EvidenceAnchors, anchor) {
					t.Errorf("missing witness %+v in %+v", anchor, edge.EvidenceAnchors)
				}
			}
		}
	}
}

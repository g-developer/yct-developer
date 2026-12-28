package archgraph

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoWriterPostconditionRequiresTypedGuardAndReturn(t *testing.T) {
	const module = "example.test/writerproof"
	const entry = `package main
import "example.test/writerproof/service"
var payload = []byte("ready")
func main() {
	sink := service.New(&service.Adapter{})
	sink.Send(payload)
}
`
	const service = `package service
import "io"
type Sink struct{ w io.Writer }
func New(w io.Writer) *Sink { return &Sink{w: w} }
func (s *Sink) Send(p []byte) (int, error) { return s.w.Write(p) }
type Adapter struct{}
`
	const write = "func (*Adapter) Write(p []byte) (int, error) "
	const fallbackShort = write + `{
	if len(p) == 0 { return 0, nil }
	return 0, nil
}
`
	const guardedShort = write + `{
	if len(p) > 0 { return 0, nil }
	return len(p), nil
}
`
	wantProof := []archfacts.Anchor{
		{File: "cmd/short/main.go", Line: 6, Column: 2},
		{File: "service/writer.go", Line: 5, Column: 53},
		{File: "service/writer.go", Line: 7, Column: 1},
		{File: "service/writer.go", Line: 8, Column: 5},
		{File: "service/writer.go", Line: 9, Column: 2},
	}
	cases := []struct {
		name, body, outcome, reason string
	}{
		{"short", fallbackShort, "confirmed_violation", ""},
		{"empty", write + `{
	if len(p) == 0 { return 0, nil }
	return len(p), nil
}
`, "", ""},
		{"full", write + `{ return len(p), nil }`, "", ""},
		{"shadow_len", `func len([]byte) int { return 1 }
` + write + `{
	if len(p) > 0 { return 0, nil }
	return 0, nil
}
`, "insufficient_evidence", "unproven_writer_path"},
		{"shadow_nil", `func (*Adapter) Error() string { return "short" }
func (nil *Adapter) Write(p []byte) (int, error) {
	if len(p) > 0 { return 0, nil }
	return 0, nil
}
`, "insufficient_evidence", "unproven_writer_error"},
		{"other_guard_input", `var other = []byte("unrelated")
` + write + `{
	if len(other) > 0 { return 0, nil }
	return len(p), nil
}
`, "insufficient_evidence", "unproven_writer_path"},
		{"other_return_input", `var other = []byte("unrelated")
` + write + `{ return len(other), nil }`, "insufficient_evidence", "unproven_writer_count"},
		{"rebound_input", write + `{
	p = []byte("replacement")
	if len(p) > 0 { return 0, nil }
	return 0, nil
}
`, "insufficient_evidence", "unproven_writer_path"},
		{"opaque", `func count(p []byte) int { return len(p) }
` + write + `{ return count(p), nil }`, "insufficient_evidence", "unproven_writer_count"},
		{"unknown_input", guardedShort, "insufficient_evidence", "unproven_writer_length"},
		{"nil_call", guardedShort, "", ""},
		{"nil_forward", guardedShort, "", ""},
		{"shadow_nil_call", guardedShort, "insufficient_evidence", "unproven_writer_length"},
		{"shadow_nil_forward", fallbackShort, "confirmed_violation", ""},
		{"empty_slice", guardedShort, "", ""},
		{"constant_slice", fallbackShort, "confirmed_violation", ""},
		{"non_nil_error", write + `{
	if len(p) > 0 { return 0, io.ErrShortWrite }
	return len(p), nil
}
`, "insufficient_evidence", "unproven_writer_error"},
	}
	postconditionCandidates := func(graph *SemanticGraph) []SemanticAuditCandidate {
		var out []SemanticAuditCandidate
		for _, candidate := range graph.AuditCandidates {
			if candidate.Rule == writerPostconditionRule {
				out = append(out, candidate)
			}
		}
		return out
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mainSource := strings.Replace(entry, "Send(payload)", `Send([]byte("ready"))`, 1)
			serviceSource := service
			switch tc.name {
			case "unknown_input":
				mainSource = entry
			case "nil_call":
				mainSource = strings.Replace(entry, "Send(payload)", "Send(nil)", 1)
			case "nil_forward":
				mainSource = entry
				serviceSource = strings.Replace(service, "Write(p)", "Write(nil)", 1)
			case "shadow_nil_call":
				mainSource = strings.ReplaceAll(entry, "payload", "nil")
			case "shadow_nil_forward":
				serviceSource = strings.Replace(service, "Send(p []byte) (int, error) { return s.w.Write(p) }",
					"Send(nil []byte) (int, error) { return s.w.Write(nil) }", 1)
			case "empty_slice":
				mainSource = strings.Replace(entry, "Send(payload)", "Send([]byte{})", 1)
			case "constant_slice":
				mainSource = strings.Replace(entry, "Send(payload)", "Send([]byte{1})", 1)
			}
			writeFiles(t, root, map[string]string{
				"go.mod":            "module " + module + "\n\ngo 1.26.0\n",
				"service/writer.go": serviceSource + tc.body,
				"cmd/short/main.go": mainSource,
			})
			_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
			if err != nil {
				t.Fatal(err)
			}
			edge := requireWriterDispatch(t, graph)
			if edge.Source != "Method:io.Writer.Write" || edge.Target != "Method:(*"+module+"/service.Adapter).Write" ||
				edge.ResolutionState != "resolved" || edge.Confidence != "high" || edge.Reason != "" ||
				edge.FrameworkOrigin != "io" || edge.EvidenceVersion != writerPostconditionVersion {
				t.Fatalf("unexpected dispatch: %+v", edge)
			}
			if tc.outcome == "" {
				if edge.Postcondition != nil {
					t.Fatalf("unexpected postcondition: %+v", edge.Postcondition)
				}
			} else if edge.Postcondition == nil || *edge.Postcondition != (PostconditionAssessment{writerPostconditionRule, tc.outcome, tc.reason}) {
				t.Fatalf("unexpected postcondition: %+v", edge.Postcondition)
			}
			postCandidates := postconditionCandidates(graph)
			if tc.outcome != "confirmed_violation" {
				if len(postCandidates) != 0 {
					t.Fatalf("unexpected writer postcondition candidates: %+v", postCandidates)
				}
				return
			}
			if len(postCandidates) != 1 {
				t.Fatalf("unexpected writer postcondition candidates: %+v", postCandidates)
			}
			candidate := postCandidates[0]
			if candidate.Rule != writerPostconditionRule || candidate.Outcome != tc.outcome || candidate.Discriminator != "io.Writer.Write" ||
				len(candidate.Sites) != len(wantProof) {
				t.Fatalf("unexpected candidate: %+v", candidate)
			}
			for i, want := range wantProof {
				if tc.name == "shadow_nil_forward" && i == 1 {
					want.Column = 55
				}
				if candidate.Sites[i].At != want || !slices.Contains(edge.EvidenceAnchors, want) {
					t.Errorf("witness %d = %+v, want %+v on candidate and edge", i, candidate.Sites[i], want)
				}
			}
			if arg := (archfacts.Anchor{File: "cmd/short/main.go", Line: 6, Column: 12}); !slices.Contains(edge.EvidenceAnchors, arg) {
				t.Errorf("missing Write argument witness %+v on dispatch edge", arg)
			}
		})
	}

	t.Run("other_external_interface", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, map[string]string{
			"go.mod": "module " + module + "\n\ngo 1.26.0\n",
			"service/writer.go": `package service
import "io"
type Sink struct{ w io.ReadWriter }
func New(w io.ReadWriter) *Sink { return &Sink{w: w} }
func (s *Sink) Send(p []byte) (int, error) { return s.w.Write(p) }
type Adapter struct{}
func (*Adapter) Read(p []byte) (int, error) { return len(p), nil }
` + write + `{
	if len(p) > 0 { return 0, nil }
	return 0, nil
}
`,
			"cmd/short/main.go": entry,
		})
		_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
		if err != nil {
			t.Fatal(err)
		}
		edge := requireWriterDispatch(t, graph)
		if edge.Source != "Method:io.ReadWriter.Write" || edge.Target != "" ||
			edge.Reason != "unproven_concrete_method_selection" || edge.FrameworkOrigin != "none" ||
			edge.Postcondition != nil || len(postconditionCandidates(graph)) != 0 {
			t.Fatalf("unexpected evidence for io.ReadWriter: %+v, %+v", edge, postconditionCandidates(graph))
		}
	})
}

func requireWriterDispatch(t *testing.T, graph *SemanticGraph) SemanticEdge {
	t.Helper()
	var edges []SemanticEdge
	for _, edge := range graph.Edges {
		if edge.AnalysisScope == "go-production-field-dispatch" {
			edges = append(edges, edge)
		}
	}
	if len(edges) != 1 {
		t.Fatalf("want one production dispatch, got %+v", edges)
	}
	return edges[0]
}

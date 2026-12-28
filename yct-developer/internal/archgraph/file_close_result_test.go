package archgraph

import (
	"context"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoFileCloseResultRoutes(t *testing.T) {
	const src = `package closers
import (
	std "os"
	errs "errors"
)

func Joined(path string, prior error) error {
	f, err := std.Create(path)
	if err != nil { return err }
	if combined := errs.Join(prior, f.Close()); combined != nil { return combined }
	return nil
}

func Assigned(path string, prior error) error {
	f, err := std.Create(path)
	if err != nil { return err }
	var combined error
	combined = errs.Join(prior, f.Close())
	if combined != nil { return (combined) }
	return nil
}

func Bare(path string) error {
	f, err := std.Create(path)
	if err != nil { return err }
	f.Close()
	return nil
}

func ReadOnly(path string) error {
	f, err := std.Open(path)
	if err != nil { return err }
	_ = f.Close()
	return nil
}

func Direct(dir string) error {
	f, err := std.CreateTemp(dir, "unused-*")
	if err != nil { return err }
	return (f.Close())
}

func WrongReturn(path string, prior error) error {
	f, err := std.Create(path)
	if err != nil { return err }
	if combined := errs.Join(prior, f.Close()); combined != nil { return prior }
	return nil
}

func FakeJoin(path string, Join func(...error) error) error {
	f, err := std.Create(path)
	if err != nil { return err }
	if combined := Join(f.Close()); combined != nil { return combined }
	return nil
}

func OtherCondition(path string, prior error) error {
	f, err := std.Create(path)
	if err != nil { return err }
	if combined := errs.Join(f.Close()); prior != nil { return combined }
	return nil
}

func Gap(path string) error {
	f, err := std.Create(path)
	if err != nil { return err }
	combined := errs.Join(f.Close())
	_ = combined
	if combined != nil { return combined }
	return nil
}

func LooseReturn(path string) any {
	f, err := std.Create(path)
	if err != nil { return err }
	return f.Close()
}

func Rebound(path string, other *std.File) error {
	f, err := std.Open(path)
	if err != nil { return err }
	f = other
	return f.Close()
}

func Addressed(path string) error {
	f, err := std.Create(path)
	if err != nil { return err }
	_ = &f
	return f.Close()
}

func MethodExpr(path string) error {
	f, err := std.Create(path)
	if err != nil { return err }
	return (*std.File).Close(f)
}

func WrongGuard(path string, prior error) error {
	f, err := std.Create(path)
	if err != nil { return prior }
	return f.Close()
}

func GuardInit(path string) error {
	f, err := std.Create(path)
	if err := err; err != nil { return err }
	return f.Close()
}

func InLoop(paths []string) error {
	for _, path := range paths {
		f, err := std.Open(path)
		if err != nil { return err }
		defer f.Close()
	}
	return nil
}

func Nested(path string, run bool) error {
	f, err := std.Create(path)
	if err != nil { return err }
	if run { return f.Close() }
	defer f.Close()
	return func() error { return f.Close() }()
}
`
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":   "module example.test/closers\n\ngo 1.26.0\n",
		"close.go": src,
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != fileCloseResultGraphVersion || len(graph.AuditCandidates) != 0 {
		t.Fatalf("graph version %q, candidates %+v", graph.Version, graph.AuditCandidates)
	}
	const writable, readOnly, unknown = "created_writable", "read_only", "unknown"
	const resultReason, receiverReason, guardReason = "unproven_close_result", "unproven_close_receiver", "unproven_file_error_guard"
	want := map[string]struct {
		mode, result, reason, closeAt string
	}{
		"Joined":         {writable, "returned_via_errors_join", "", "f.Close()"},
		"Assigned":       {writable, "returned_via_errors_join", "", "f.Close()"},
		"Bare":           {writable, "discarded", "", "f.Close()"},
		"ReadOnly":       {readOnly, "discarded", "", "f.Close()"},
		"Direct":         {writable, "returned_directly", "", "f.Close()"},
		"WrongReturn":    {writable, unknown, resultReason, "f.Close()"},
		"FakeJoin":       {writable, unknown, resultReason, "f.Close()"},
		"OtherCondition": {writable, unknown, resultReason, "f.Close()"},
		"Gap":            {writable, unknown, resultReason, "f.Close()"},
		"LooseReturn":    {unknown, unknown, guardReason, "f.Close()"},
		"Rebound":        {unknown, unknown, receiverReason, "f.Close()"},
		"Addressed":      {unknown, unknown, receiverReason, "f.Close()"},
		"MethodExpr":     {unknown, unknown, receiverReason, "(*std.File).Close(f)"},
		"WrongGuard":     {unknown, unknown, guardReason, "f.Close()"},
		"GuardInit":      {unknown, unknown, guardReason, "f.Close()"},
	}
	lines := strings.Split(src, "\n")
	loopEdges := 0
	for _, edge := range graph.Edges {
		if edge.LoopFileClose != nil {
			loopEdges++
			if edge.Source != "Function:example.test/closers.InLoop" || edge.EvidenceVersion != loopFileCloseEvidenceVersion ||
				edge.ResolutionState != "resolved" || edge.LoopFileClose.Invocation != "owning_function_exit_if_registered" {
				t.Fatalf("unexpected loop registration: %+v", edge)
			}
		}
		detail := edge.FileCloseResult
		if detail == nil {
			continue
		}
		name := strings.TrimPrefix(edge.Source, "Function:example.test/closers.")
		expected, ok := want[name]
		if !ok {
			t.Fatalf("unexpected Close result: %+v", edge)
		}
		delete(want, name)
		state, outcome := "resolved", "insufficient_evidence"
		if expected.reason != "" {
			state = "unknown"
		}
		if expected.mode == readOnly {
			outcome = "not_applicable"
		}
		if edge.Kind != "Releases" || edge.AnalysisScope != fileCloseResultScope ||
			edge.FrameworkOrigin != "os" || edge.EvidenceVersion != fileCloseResultEvidenceVersion ||
			edge.ResolutionState != state || edge.Reason != expected.reason ||
			*detail != (FileCloseResultEvidence{expected.mode, expected.result, outcome}) {
			t.Fatalf("%s: edge %+v, evidence %+v", name, edge, detail)
		}
		if expected.mode == unknown && edge.Target != "" ||
			expected.mode != unknown && !strings.HasPrefix(edge.Target, "Resource:*os.File@close.go:") {
			t.Fatalf("%s: unexpected resource %q", name, edge.Target)
		}
		at := edge.EvidenceAnchors[0]
		if at.File != "close.go" || !strings.HasPrefix(lines[at.Line-1][at.Column-1:], expected.closeAt) {
			t.Fatalf("%s: invalid Close anchor %+v", name, at)
		}
		if expected.result == "returned_via_errors_join" || name == "WrongReturn" {
			ret := edge.EvidenceAnchors[len(edge.EvidenceAnchors)-1]
			returned := "return "
			if name == "WrongReturn" {
				returned += "prior"
			}
			if ret.File != "close.go" || !strings.HasPrefix(lines[ret.Line-1][ret.Column-1:], returned) {
				t.Fatalf("%s: missing return anchor %+v", name, ret)
			}
		}
	}
	if len(want) != 0 || loopEdges != 1 {
		t.Fatalf("missing Close routes: %+v, loop edges: %d", want, loopEdges)
	}
}

func TestGoFileCloseResultFileObject(t *testing.T) {
	const src = `package closers
import (
	stdjson "encoding/json"
	"errors"
	"os"
)

func ReplacedValue(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	*(f) = os.File{}
	return f.Close()
}

func ThroughAlias(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	alias := f
	*alias = os.File{}
	return f.Close()
}

func Transferred(path string, use func(*os.File) error) error {
	f, err := os.Open(path)
	if err != nil { return err }
	if joined := errors.Join(use(f), f.Close()); joined != nil { return joined }
	return nil
}

func Captured(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	_ = func() string { return f.Name() }
	return f.Close()
}

func MethodValue(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	_ = f.Name
	return f.Close()
}

func OtherEncoder(path string, NewEncoder func(*os.File)) error {
	f, err := os.Open(path)
	if err != nil { return err }
	NewEncoder(f)
	return f.Close()
}

func PassedToCallback(path string, consume func(*stdjson.Encoder)) error {
	f, err := os.Open(path)
	if err != nil { return err }
	consume(stdjson.NewEncoder(f))
	return f.Close()
}

func SavedOutside(path string, receiver **stdjson.Encoder) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	*receiver = enc
	return f.Close()
}

func NestedEncoder(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	{
		enc := stdjson.NewEncoder(f)
		enc.SetEscapeHTML(false)
	}
	return f.Close()
}

func ReassignedEncoder(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc = nil
	return f.Close()
}

func EncoderAddress(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	_ = &enc
	return f.Close()
}

func EncoderCapture(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	_ = func() { enc.SetEscapeHTML(false) }
	return f.Close()
}

func EncoderMethodValue(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	_ = enc.Encode
	return f.Close()
}

func ChainedEncoder(path string, value any) error {
	f, err := os.Open(path)
	if err != nil { return err }
	_ = stdjson.NewEncoder(f).Encode(value)
	return f.Close()
}

func ScheduledEncoder(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	go enc.SetEscapeHTML(false)
	return f.Close()
}

func DeferredEncoder(path string) error {
	f, err := os.Open(path)
	if err != nil { return err }
	enc := stdjson.NewEncoder(f)
	defer enc.SetEscapeHTML(false)
	return f.Close()
}

func SafeRead(path string, buffer []byte) error {
	f, err := os.Open(path)
	if err != nil { return err }
	_, readErr := (f.Read)(buffer)
	_ = f.Close()
	return readErr
}

func SafeJoin(path string, value any) error {
	f, err := os.Create(path)
	if err != nil { return err }
	defer os.Remove(f.Name())
	_, writeErr := f.Write(nil)
	enc := stdjson.NewEncoder((f))
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	encodeErr := enc.Encode(value)
	if joined := errors.Join(writeErr, encodeErr, f.Close()); joined != nil { return joined }
	_ = f
	return nil
}
`
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":   "module example.test/closers\n\ngo 1.26.0\n",
		"close.go": src,
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		evidence FileCloseResultEvidence
		useAt    string
	}{
		"ReplacedValue":      {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f) = os.File{}"},
		"ThroughAlias":       {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f"},
		"Transferred":        {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f), f.Close()"},
		"Captured":           {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f.Name()"},
		"MethodValue":        {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f.Name"},
		"OtherEncoder":       {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f)"},
		"PassedToCallback":   {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f))"},
		"SavedOutside":       {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc"},
		"NestedEncoder":      {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f)"},
		"ReassignedEncoder":  {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc = nil"},
		"EncoderAddress":     {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc"},
		"EncoderCapture":     {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc.SetEscapeHTML"},
		"EncoderMethodValue": {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc.Encode"},
		"ChainedEncoder":     {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "f).Encode"},
		"ScheduledEncoder":   {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc.SetEscapeHTML"},
		"DeferredEncoder":    {FileCloseResultEvidence{"unknown", "unknown", "insufficient_evidence"}, "enc.SetEscapeHTML"},
		"SafeRead":           {FileCloseResultEvidence{"read_only", "discarded", "not_applicable"}, ""},
		"SafeJoin":           {FileCloseResultEvidence{"created_writable", "returned_via_errors_join", "insufficient_evidence"}, ""},
	}
	lines := strings.Split(src, "\n")
	for _, edge := range graph.Edges {
		if edge.FileCloseResult == nil {
			continue
		}
		name := strings.TrimPrefix(edge.Source, "Function:example.test/closers.")
		expected, ok := want[name]
		if !ok {
			t.Fatalf("unexpected Close result: %+v", edge)
		}
		delete(want, name)
		t.Run(name, func(t *testing.T) {
			if *edge.FileCloseResult != expected.evidence {
				t.Fatalf("evidence %+v, want %+v", *edge.FileCloseResult, expected.evidence)
			}
			if expected.useAt == "" {
				if edge.ResolutionState != "resolved" || edge.Reason != "" || edge.Target == "" {
					t.Fatalf("unexpected resolved edge: %+v", edge)
				}
				return
			}
			if edge.ResolutionState != "unknown" || edge.Reason != "unproven_file_object" || edge.Target != "" {
				t.Fatalf("unexpected unknown edge: %+v", edge)
			}
			at := edge.EvidenceAnchors[len(edge.EvidenceAnchors)-1]
			if at.File != "close.go" || !strings.HasPrefix(lines[at.Line-1][at.Column-1:], expected.useAt) {
				t.Fatalf("missing unsupported file use anchor: %+v", at)
			}
		})
	}
	if len(want) != 0 {
		t.Fatalf("missing Close results: %+v", want)
	}
}

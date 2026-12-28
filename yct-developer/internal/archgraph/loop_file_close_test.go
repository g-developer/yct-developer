package archgraph

import (
	"context"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoLoopFileCloseRegistration(t *testing.T) {
	const src = `package loopclose
import std "os"

func Counting(paths []string) error {
	for i := 0; i < len(paths); i++ {
		file, err := std.Open(paths[i])
		if err != nil { return err }
		defer file.Close()
		_ = file.Close()
	}
	return nil
}

func WrongReceiver(paths []string, other *std.File) error {
	for _, path := range paths {
		file, err := std.Open(path)
		if err != nil { return err }
		defer other.Close()
		_ = file.Close()
	}
	return nil
}

func GuardInit(paths []string) error {
	for _, path := range paths {
		file, err := std.Open(path)
		if err := err; err != nil { return err }
		defer file.Close()
	}
	return nil
}

func Nested(paths []string) {
	for _, path := range paths {
		for _, nested := range []string{path} {
			file, err := std.Open(nested)
			if err != nil { return }
			defer file.Close()
		}
		func() {
			for _, nested := range []string{path} {
				file, err := std.Open(nested)
				if err != nil { return }
				defer file.Close()
			}
		}()
		helper(path)
	}
}

func helper(path string) {
	file, err := std.Open(path)
	if err != nil { return }
	defer file.Close()
}
`
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":    "module example.test/loopclose\n\ngo 1.26.0\n",
		"closes.go": src,
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != loopFileCloseGraphVersion || len(graph.AuditCandidates) != 0 {
		t.Fatalf("graph version %q, candidates %+v", graph.Version, graph.AuditCandidates)
	}

	want := map[string]struct {
		loop, reason string
	}{
		"Counting":      {"for i := 0;", ""},
		"WrongReceiver": {"for _, path := range paths", "unproven_close_receiver"},
		"GuardInit":     {"for _, path := range paths", "unproven_open_error_guard"},
		"Nested":        {"for _, nested := range", ""},
	}
	lines := strings.Split(src, "\n")
	for _, edge := range graph.Edges {
		detail := edge.LoopFileClose
		if detail == nil {
			continue
		}
		name := strings.TrimPrefix(edge.Source, "Function:example.test/loopclose.")
		expected, ok := want[name]
		if !ok || edge.Reason != expected.reason {
			t.Fatalf("unexpected loop Close edge: %+v", edge)
		}
		delete(want, name)
		if edge.Kind != "Releases" || edge.AnalysisScope != loopFileCloseScope ||
			edge.FrameworkOrigin != "os" || edge.EvidenceVersion != loopFileCloseEvidenceVersion ||
			detail.Invocation != "owning_function_exit_if_registered" || detail.Outcome != "insufficient_evidence" {
			t.Fatalf("%s: invalid registration evidence: %+v", name, edge)
		}
		if expected.reason == "" {
			if edge.ResolutionState != "resolved" || !strings.HasPrefix(edge.Target, "Resource:*os.File@closes.go:") {
				t.Fatalf("%s: missing Open binding: %+v", name, edge)
			}
		} else if edge.ResolutionState != "unknown" || edge.Target != "" {
			t.Fatalf("%s: unexpected Open binding: %+v", name, edge)
		}
		wantAnchors := []string{expected.loop, "std.Open(", "if err", "Close()", "file.Close()"}
		if name == "WrongReceiver" {
			wantAnchors[4] = "other.Close()"
		}
		if len(edge.EvidenceAnchors) != len(wantAnchors) {
			t.Fatalf("%s: missing source anchors: %+v", name, edge.EvidenceAnchors)
		}
		for i, at := range edge.EvidenceAnchors {
			if at.File != "closes.go" || !strings.HasPrefix(lines[at.Line-1][at.Column-1:], wantAnchors[i]) {
				t.Fatalf("%s: anchor %+v does not start at %q", name, at, wantAnchors[i])
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing loop Close evidence: %+v", want)
	}
}

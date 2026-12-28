package archgraph

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoSubprocessContextOrigin(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": `module example.invalid/subprocess-context

go 1.26
`,
		"context.go": `package subprocess

import (
	timing "context"
	child "os/exec"
	"time"
)

func Timeout(parent timing.Context, timeout time.Duration) (*child.Cmd, timing.CancelFunc) {
	ctx, cancel := timing.WithTimeout(parent, timeout)
	return child.CommandContext(ctx, "fixture-helper"), cancel
}

func Incoming(ctx timing.Context) *child.Cmd {
	return child.CommandContext(ctx, "fixture-helper")
}

func Reassigned(parent timing.Context, timeout time.Duration) (*child.Cmd, timing.CancelFunc) {
	ctx, cancel := timing.WithTimeout(parent, timeout)
	ctx = parent
	return child.CommandContext(ctx, "fixture-helper"), cancel
}

func Addressed(parent timing.Context, timeout time.Duration) (*child.Cmd, timing.CancelFunc) {
	ctx, cancel := timing.WithTimeout(parent, timeout)
	remember(&ctx)
	return child.CommandContext(ctx, "fixture-helper"), cancel
}

func remember(ptr *timing.Context) { _ = ptr }

func Plain() *child.Cmd {
	return child.Command("fixture-helper")
}

type localAPI struct{}

func (localAPI) CommandContext(_ timing.Context, name string) string { return name }

func SameName(ctx timing.Context) string {
	child := localAPI{}
	return child.CommandContext(ctx, "fixture-helper")
}
`,
	})
	pack, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if pack.Version != "go-topology/1" || graph.Version != "semantic-graph/12" || len(graph.AuditCandidates) != 0 {
		t.Fatalf("topology %s, semantic graph %s, audit candidates %+v", pack.Version, graph.Version, graph.AuditCandidates)
	}
	at := func(line, column int) archfacts.Anchor {
		return archfacts.Anchor{File: "context.go", Line: line, Column: column}
	}
	want := map[string]struct {
		constructor, origin, reason string
		anchors                     []archfacts.Anchor
	}{
		"Timeout":    {"os/exec.CommandContext", "local_context_with_timeout", "", []archfacts.Anchor{at(11, 9), at(11, 30), at(10, 17)}},
		"Incoming":   {"os/exec.CommandContext", "unknown", "unproven_local_context_origin", []archfacts.Anchor{at(15, 9), at(15, 30)}},
		"Reassigned": {"os/exec.CommandContext", "unknown", "unstable_context_binding", []archfacts.Anchor{at(21, 9), at(21, 30), at(19, 17)}},
		"Addressed":  {"os/exec.CommandContext", "unknown", "unstable_context_binding", []archfacts.Anchor{at(27, 9), at(27, 30), at(25, 17)}},
		"Plain":      {"os/exec.Command", "no_context_parameter", "", []archfacts.Anchor{at(33, 9)}},
	}
	for _, edge := range graph.Edges {
		if edge.CommandContext == nil {
			continue
		}
		const caller = "Function:example.invalid/subprocess-context."
		name := strings.TrimPrefix(edge.Source, caller)
		expected, ok := want[name]
		if !ok {
			t.Fatalf("unexpected subprocess context edge: %+v", edge)
		}
		delete(want, name)
		callAt := expected.anchors[0]
		target := fmt.Sprintf("Resource:*os/exec.Cmd@%s:%d:%d", callAt.File, callAt.Line, callAt.Column)
		state := "resolved"
		if expected.reason != "" {
			state = "unknown"
		}
		if edge.Kind != "Constructs" || edge.Target != target || edge.FrameworkOrigin != "os/exec" ||
			edge.EvidenceVersion != "go-subprocess-context-origin/1" || edge.AnalysisScope != "go-subprocess-context-origin" ||
			edge.ResolutionState != state || edge.Reason != expected.reason || !slices.Equal(edge.EvidenceAnchors, expected.anchors) {
			t.Errorf("%s: unexpected construction edge: %+v", name, edge)
		}
		if got := *edge.CommandContext; got != (SubprocessContextEvidence{expected.constructor, expected.origin, "insufficient_evidence"}) {
			t.Errorf("%s: unexpected context evidence: %+v", name, got)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing subprocess context edges: %+v", want)
	}
}

package archgraph

import (
	"context"
	"slices"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoConcreteTypeBranchChangesReceiverState(t *testing.T) {
	root := t.TempDir()
	const module = "example.test/typebranch"
	const core = `package core
import "example.test/typebranch/storage"

type Status uint8
const (Pending Status = iota; Approved; Rejected; SameAsApproved = Approved)
type Review struct{ State Status }

func CanChange(s Status) bool {
	switch s { case Pending: return true; case Approved, Rejected: return false; default: return false }
}
func (r *Review) Approve() {
	switch r.State { default: return; case Approved, Rejected: return; case Pending: r.State = Approved }
}

type Scorer interface{ Score() int }

func (r *Review) Decide(source Scorer) {
	switch source.(type) {
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = Rejected
	}
	return
}

func (r *Review) Equivalent(source Scorer) {
	switch source.(type) {
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = SameAsApproved
	}
}

func (r *Review) DifferentObjects(source Scorer, other *Review) {
	switch source.(type) {
	case *storage.Memory, *storage.Other: r.State = Approved
	case *storage.Archive: other.State = Rejected
	}
}

func (r *Review) CoveredByInterface(source Scorer) {
	switch source.(type) {
	case interface{ ScoreFast() int }: return
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = Rejected
	}
}

func (r *Review) AfterPanic(source Scorer) {
	panic("cannot reach switch")
	switch source.(type) {
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = Rejected
	}
}

func Compute(source Scorer) int {
	switch c := source.(type) {
	case interface{ ScoreFast() int }: return c.ScoreFast()
	default: return source.Score()
	}
}

func Label(source Scorer) string {
	switch source.(type) {
	case *storage.Memory: return "local"
	case *storage.Archive: return "archive"
	default: return "other"
	}
}
`
	writeFiles(t, root, map[string]string{
		"go.mod":         "module " + module + "\n\ngo 1.26.0\n",
		"core/review.go": core,
		"core/guards.go": `package core
import "example.test/typebranch/storage"

func (r *Review) NormalizesAfter(source Scorer) {
	switch source.(type) {
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = Rejected
	}
	r.State = Approved
}

func (r *Review) NormalizesOnReturn(source Scorer) int {
	switch source.(type) {
	case *storage.Memory: r.State = Approved
	case *storage.Archive: r.State = Rejected
	}
	return r.normalize()
}

func (r *Review) normalize() int {
	r.State = Approved
	return 0
}

type BadgeReview struct{ Badge Status }

func (r *BadgeReview) RefreshBadge() {
	switch r.Badge {
	case r.Badge: return
	case Pending: r.Badge = Approved
	}
}

func (r *BadgeReview) ShowSource(source Scorer) {
	switch source.(type) {
	case *storage.Memory: r.Badge = Approved
	case *storage.Archive: r.Badge = Rejected
	}
}

type Screen struct{ Mode Status }

func (s *Screen) RefreshMode(first Status) {
	switch s.Mode {
	case first: return
	case Pending: s.Mode = Approved
	}
}

func (s *Screen) ShowSource(source Scorer) {
	switch source.(type) {
	case *storage.Memory: s.Mode = Approved
	case *storage.Archive: s.Mode = Rejected
	}
}
`,
		"storage/storage.go": `package storage
type Memory struct{}
func (*Memory) Score() int { return 10 }
func (*Memory) ScoreFast() int { return 10 }
type Archive struct{}
func (*Archive) Score() int { return 10 }
type Other struct{}
func (*Other) Score() int { return 10 }
`,
		"rendering/adapt.go": `package rendering
import "example.test/typebranch/storage"
type Presentation struct{ Layout uint8 }
func (p *Presentation) Adapt(value any) {
	switch value.(type) {
	case *storage.Memory: p.Layout = 1
	case *storage.Archive: p.Layout = 2
	}
}
`,
		"broken/type.go": "package broken\nvar _ int = \"type error\"\n",
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const method = "Method:(*" + module + "/core.Review).Decide"
	const abstraction = "Interface:" + module + "/core.Scorer"
	if len(graph.AuditCandidates) != 1 {
		t.Fatalf("expected one candidate, got %+v", graph.AuditCandidates)
	}
	candidate := graph.AuditCandidates[0]
	if candidate.Rule != concreteTypeBranchRule || candidate.Outcome != "probable_violation" ||
		candidate.Discriminator != abstraction || len(candidate.Sites) != 5 || candidate.Sites[0].Source != method {
		t.Fatalf("unexpected candidate: %+v", candidate)
	}
	want := []struct {
		target, value string
		decl          archfacts.Anchor
	}{
		{"Type:*" + module + "/storage.Memory", "1", archfacts.Anchor{File: "storage/storage.go", Line: 2, Column: 6}},
		{"Type:*" + module + "/storage.Archive", "2", archfacts.Anchor{File: "storage/storage.go", Line: 5, Column: 6}},
	}
	var routes []SemanticEdge
	unknown := make(map[string]string)
	for _, edge := range graph.Edges {
		if edge.AnalysisScope != concreteTypeBranchScope {
			continue
		}
		if edge.EvidenceVersion != concreteTypeBranchVersion || edge.Kind != "Dispatches" {
			t.Fatalf("unexpected branch edge: %+v", edge)
		}
		if edge.ResolutionState == "unknown" {
			if len(edge.EvidenceAnchors) == 0 {
				t.Fatalf("expected a source anchor for unknown branch: %+v", edge)
			}
			unknown[edge.Source] = edge.Reason
			continue
		}
		routes = append(routes, edge)
	}
	if len(routes) != len(want) {
		t.Fatalf("expected two decided routes, got %+v", routes)
	}
	for i, route := range routes {
		expected := want[i]
		detail := route.TypeBranch
		if route.Source != method || route.Target != expected.target ||
			route.Field == nil || route.Field.Owner != module+"/core.Review" || route.Field.Name != "State" ||
			route.Field.At != (archfacts.Anchor{File: "core/review.go", Line: 6, Column: 21}) ||
			detail == nil || detail.Abstraction != abstraction || detail.Value != expected.value ||
			detail.CaseAt == nil || detail.WriteAt == nil || !slices.Contains(route.EvidenceAnchors, expected.decl) ||
			candidate.Sites[1+2*i] != (DispatchSite{expected.target, *detail.CaseAt}) ||
			candidate.Sites[2+2*i] != (DispatchSite{method, *detail.WriteAt}) {
			t.Fatalf("unexpected route: %+v, detail: %+v", route, detail)
		}
	}
	for name, reason := range map[string]string{
		"Method:(*" + module + "/core.Review).Equivalent":         "unproven_distinct_receiver_state_writes",
		"Method:(*" + module + "/core.Review).DifferentObjects":   "unproven_distinct_receiver_state_writes",
		"Method:(*" + module + "/core.Review).CoveredByInterface": "unproven_distinct_receiver_state_writes",
		"Method:(*" + module + "/core.Review).AfterPanic":         "unproven_type_switch_entry",
		"Method:(*" + module + "/core.Review).NormalizesAfter":    "unproven_final_receiver_state",
		"Method:(*" + module + "/core.Review).NormalizesOnReturn": "unproven_final_receiver_state",
		"Method:(*" + module + "/core.BadgeReview).ShowSource":    "unproven_distinct_receiver_state_writes",
		"Method:(*" + module + "/core.Screen).ShowSource":         "unproven_distinct_receiver_state_writes",
		"Function:" + module + "/core.Label":                      "unproven_core_receiver",
	} {
		if unknown[name] != reason {
			t.Errorf("%s: got unknown reason %q, want %q", name, unknown[name], reason)
		}
		delete(unknown, name)
	}
	if len(unknown) != 0 {
		t.Errorf("unexpected unknown branches: %+v", unknown)
	}
	for _, coverage := range graph.TypeCoverage {
		wantState := archfacts.Complete
		if coverage.Subject == module+"/broken" {
			wantState = archfacts.Partial
		}
		if coverage.State != wantState {
			t.Errorf("unexpected coverage: %+v", coverage)
		}
	}
	if len(graph.TypeCoverage) != 4 {
		t.Errorf("expected scoped coverage of all four packages, got %+v", graph.TypeCoverage)
	}
}

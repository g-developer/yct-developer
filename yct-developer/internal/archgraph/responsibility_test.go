package archgraph

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoResponsibilityComponents(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.test/responsibilities\n\ngo 1.26.0\n",
		"split/inventory.go": `package split
type Workbench struct { stock, deposits int }

func (w *Workbench) ReserveStock(n int) bool {
	if n < 0 || n > w.stock { return false }
	w.stock -= n
	return true
}
func (w Workbench) OnHand() int { return w.stock }
`,
		"split/ledger.go": `package split
func (w *Workbench) Deposit(n int) bool {
	if n <= 0 { return false }
	w.deposits += n
	return true
}
func (w *Workbench) DepositTotal() int { return (*w).deposits }
`,
		"linked/track.go": `package linked
type Tracker[T any] struct { left, right int }
func (t *Tracker[T]) AdvanceLeft(n int) { t.left += n }
func (t *Tracker[T]) AdvanceRight(n int) { t.right += n }
func (t *Tracker[T]) AdvanceBoth(n int) {
	t.AdvanceLeft(n)
	(*Tracker[T]).AdvanceRight(t, n)
}

type Peer struct { given, inherited int }
func (p *Peer) Give(n int) { p.given += n }
func (p *Peer) Inherit(n int) { p.inherited += n }
func (p *Peer) Compare(other *Peer) int {
	other.Inherit(1)
	return p.given + other.inherited
}
`,
		"flows/inventory.go": `package flows
type Inventory struct{ OnHand int }
func Receive(i *Inventory, n int) { updateStock(i,n) }
func updateStock(i *Inventory, n int) { i.OnHand += n }
func FormatName(name string) string { return "[" + name + "]" }
`,
		"flows/accounting.go": `package flows
type Ledger struct{ Balance int }
func Credit(l *Ledger, n int) { postCredit[int](l,n) }
func postCredit[T ~int](l *Ledger, n T) { l.Balance += int(n) }
`,
		"broken/type.go": "package broken\nvar _ int = \"bad\"\n",
	})

	pack, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sidecar := graph.Responsibilities
	if sidecar == nil {
		t.Fatal("missing responsibility facts")
	}
	if pack.Version != "go-topology/1" || graph.Version != SemanticGraphVersion || sidecar.Version != responsibilityClusterVersion {
		t.Fatalf("unexpected versions: %s %s %s", pack.Version, graph.Version, sidecar.Version)
	}
	var partial []string
	for _, item := range graph.TypeCoverage {
		if item.State != archfacts.Complete {
			partial = append(partial, item.Subject)
		}
	}
	if !slices.Equal(partial, []string{"example.test/responsibilities/broken"}) {
		t.Fatalf("partial packages = %v", partial)
	}

	workbench := receiverByName(t, sidecar, "/split.Workbench")
	if workbench.LCOM4 != 2 || len(workbench.Gaps) != 0 {
		t.Fatalf("Workbench = %+v", workbench)
	}
	wantFields := map[string]string{"OnHand,ReserveStock": "stock", "Deposit,DepositTotal": "deposits"}
	for _, component := range workbench.Components {
		names := memberNames(component)
		slices.Sort(names)
		key := strings.Join(names, ",")
		field := wantFields[key]
		if field == "" {
			t.Fatalf("unexpected Workbench members: %v", names)
		}
		var writes int
		for _, use := range component.FieldUses {
			if use.Field.Name != field || use.Field.At.File != "split/inventory.go" || use.Field.At.Line != 2 || use.At.Line == 0 {
				t.Fatalf("invalid field evidence: %+v", use)
			}
			if use.Access == "write" {
				writes++
				if use.Guard == nil || use.Guard.File != use.At.File || use.Guard.Line >= use.At.Line {
					t.Fatalf("invalid guard/write anchors: %+v", use)
				}
			}
		}
		if writes != 1 {
			t.Fatalf("%s writes = %d", key, writes)
		}
		delete(wantFields, key)
	}
	if len(wantFields) != 0 {
		t.Fatalf("missing components: %v", wantFields)
	}

	tracker := receiverByName(t, sidecar, "/linked.Tracker")
	if tracker.LCOM4 != 1 || len(tracker.Gaps) != 0 ||
		len(tracker.Components[0].Calls) != 2 {
		t.Fatalf("Tracker = %+v", tracker)
	}
	peer := receiverByName(t, sidecar, "/linked.Peer")
	if peer.LCOM4 != 2 {
		t.Fatalf("Peer = %+v", peer)
	}
	for _, component := range peer.Components {
		for _, use := range component.FieldUses {
			if strings.HasSuffix(use.Method, ".Compare") && use.Field.Name != "given" {
				t.Fatalf("another object's field joined the receiver: %+v", use)
			}
		}
	}
	if !slices.Equal(sidecar.AuditCandidates, []ResponsibilityCandidate{{
		Rule: "arch.cohesion.lcom4_disjoint_responsibilities", Outcome: "probable_violation", Receiver: workbench.Receiver,
	}}) {
		t.Fatalf("unexpected cohesion candidates: %+v", sidecar.AuditCandidates)
	}

	wantCalls := map[string]string{"Credit": "postCredit", "Receive": "updateStock"}
	for _, cluster := range sidecar.PackageFunctions {
		if cluster.Package != "example.test/responsibilities/flows" || len(cluster.Members) != 2 ||
			len(cluster.Calls) != 1 || len(cluster.Roots) != 1 {
			t.Fatalf("invalid package cluster: %+v", cluster)
		}
		root := shortResponsibilityName(cluster.Roots[0])
		call := cluster.Calls[0]
		if shortResponsibilityName(call.Source) != root || shortResponsibilityName(call.Target) != wantCalls[root] ||
			call.Kind != "Call" || len(call.EvidenceAnchors) != 1 || call.EvidenceAnchors[0].Line == 0 ||
			call.EvidenceAnchors[0].File != cluster.Members[0].At.File {
			t.Fatalf("invalid %s call: %+v", root, call)
		}
		delete(wantCalls, root)
	}
	if len(wantCalls) != 0 {
		t.Fatalf("missing package calls: %v", wantCalls)
	}

	entities := make(map[string]ProgramEntity)
	for _, entity := range graph.Entities {
		entities[entity.ID] = entity
	}
	for _, receiver := range sidecar.Receivers {
		if entities[receiver.Receiver].Kind != "Type" {
			t.Fatalf("missing receiver entity %s", receiver.Receiver)
		}
		for _, component := range receiver.Components {
			for _, member := range component.Members {
				if entities[member.Entity].Kind != "Method" || member.At.Line == 0 {
					t.Fatalf("invalid method: %+v", member)
				}
			}
		}
	}
}

func TestGoResponsibilityComponentsKeepWeakEvidenceObservational(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod": "module example.test/adjacent\n\ngo 1.26.0\n",
		"state.go": `package adjacent

type Inner struct { left int }
func (i *Inner) Change(n int) { i.left += n }
type Settings struct { Inner; left, right int }
func (s *Settings) Left() int { return s.left }
func (s *Settings) SetLeft(n int) { s.left = n }
func (s *Settings) Right() int { return s.right }
func (s *Settings) SetRight(n int) { s.right = n }

func (s *Settings) ViaValue(other *Settings, n int) {
	left := other.Inner.left
	f := s.SetRight
	f(left + n)
	s.Change(n)
}

type Mixed struct { count, label int }
func (m *Mixed) Track(n int) bool {
	if n <= 0 { return false }
	m.count += n
	return true
}
func (m Mixed) Format(n int) int {
	if n < 0 { return 0 }
	m.label += n
	return m.label
}

type Dead struct { live, dormant int }
func (d *Dead) Apply(n int) bool {
	if n <= 0 { return false }
	d.live += n
	return true
}
func (d *Dead) Dormant(n int, b bool, v any) {
	switch v.(type) { case int: if b { return } }
	if false { d.dormant += n }
	switch 1 { case 2: d.dormant++ }
	for false { d.dormant++ }
	_ = false && func() bool { d.dormant++; return true }()
	panic("end")
	d.dormant++
}
func (d *Dead) AfterJoin(n int) {
	if n > 0 { return } else { return }
	d.dormant += n
}

type Counters struct { in, out int }
func (c *Counters) In(n int) bool {
	if n <= 0 { return false }
	c.in += n
	return true
}
func (c *Counters) Out(n int) bool {
	if n <= 0 { return false }
	c.out += n
	return true
}

type Escaping struct { a, b int }
func (e *Escaping) A(n int) bool {
	if n <= 0 { return false }
	e.a += n
	indirect := e.B
	_ = indirect
	return true
}
func (e *Escaping) B(n int) bool {
	if n <= 0 { return false }
	e.b += n
	return true
}
func (e *Escaping) ReadA() int { return e.a }
func (e *Escaping) ReadB() int { return e.b }

type DeadUpdate struct { a, b int }
func (w *DeadUpdate) AddA(n int) { if n == n { return }; w.a += n }
func (w *DeadUpdate) AddB(n int) { if n <= 0 { return }; w.b += n }
func (w *DeadUpdate) A() int { return w.a }
func (w *DeadUpdate) B() int { return w.b }

type AddZero struct { a, b int }
const zero = 1 - 1
func (w *AddZero) AddA(n int) { if n != 0 { return }; w.a += n }
func (w *AddZero) SubA(n int) { if zero != (n) { return }; w.a -= n }
func (w *AddZero) AddB(n int) { if n <= 0 { return }; w.b += n }
func (w *AddZero) A() int { return w.a }
func (w *AddZero) B() int { return w.b }

type DeadRead struct { a, b int }
func (w *DeadRead) AddA(n int) { if n <= 0 { return }; w.a += n }
func (w *DeadRead) AddB(n int) { if n <= 0 { return }; w.b += n }
func (w *DeadRead) A() int { for range 0 { return w.a }; return 0 }
func (w *DeadRead) NegativeRange() int { for range -1 { return w.a }; return 0 }
func (w *DeadRead) B() int { return w.b }

type Reachable struct { a int; f float64 }
func (w *Reachable) Positive(n int) { if zero >= n { return }; w.a += n }
func (w *Reachable) Negative(n int) { if n >= zero { return }; w.a -= n }
func (w *Reachable) One() int { for range 1 { return w.a }; return 0 }
func (w *Reachable) Unknown(n int) int { for range n { return w.a }; return 0 }
func (w *Reachable) IEEE(n float64) { if n == n { return }; w.f += n }

func One() int { return first() }
func first() int { return 1 }
func Two() int { f := first; _ = f; return second() }
func second() int { return 2 }
func Unreachable() int {
	if false { return first() }
	return second()
}
`,
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sidecar := graph.Responsibilities
	if sidecar == nil || len(sidecar.AuditCandidates) > 0 {
		t.Fatalf("weak evidence yielded candidates or disappeared: %+v", sidecar)
	}
	for _, want := range []struct {
		name string
		lcom int
	}{{".Settings", 3}, {".Mixed", 2}, {".Dead", 3}, {".Counters", 2}, {".Escaping", 2},
		{".DeadUpdate", 3}, {".AddZero", 2}, {".DeadRead", 4}, {".Reachable", 2}} {
		receiver := receiverByName(t, sidecar, want.name)
		if receiver.LCOM4 != want.lcom {
			t.Errorf("%s lcom4 = %d, want %d", want.name, receiver.LCOM4, want.lcom)
		}
		for _, component := range receiver.Components {
			for _, use := range component.FieldUses {
				if use.Field.Name == "dormant" {
					t.Errorf("unreachable state use: %+v", use)
				}
				if use.Field.Name == "label" && use.Access == "write" {
					t.Errorf("value receiver write attributed to shared state: %+v", use)
				}
			}
		}
		if want.name == ".Escaping" && !slices.ContainsFunc(receiver.Gaps, func(gap archfacts.ResponsibilityGap) bool {
			return gap.Reason == "receiver_method_value" && gap.At.Line > 0
		}) {
			t.Errorf("missing method value gap: %+v", receiver)
		}
	}
	for _, want := range []struct {
		receiver, method, access string
		guarded                  bool
	}{
		{".DeadUpdate", "AddA", "", false},
		{".AddZero", "AddA", "write", false},
		{".AddZero", "SubA", "write", false},
		{".DeadRead", "AddA", "write", true},
		{".DeadRead", "A", "", false},
		{".DeadRead", "NegativeRange", "", false},
		{".Reachable", "Positive", "write", true},
		{".Reachable", "Negative", "write", true},
		{".Reachable", "One", "read", false},
		{".Reachable", "Unknown", "read", false},
		{".Reachable", "IEEE", "write", false},
	} {
		receiver := receiverByName(t, sidecar, want.receiver)
		count := 0
		for _, component := range receiver.Components {
			for _, use := range component.FieldUses {
				if shortResponsibilityName(use.Method) != want.method {
					continue
				}
				count++
				if use.Access != want.access || (use.Guard != nil) != want.guarded ||
					use.At.File != "state.go" || use.At.Line == 0 || use.Field.At.Line == 0 {
					t.Errorf("%s.%s unexpected field use: %+v", want.receiver, want.method, use)
				}
			}
		}
		if want.access != "" && count != 1 {
			t.Errorf("%s.%s field uses = %d, want one", want.receiver, want.method, count)
		}
	}
	if len(sidecar.PackageFunctions) != 2 {
		t.Fatalf("indirect/dead calls connected function groups: %+v", sidecar.PackageFunctions)
	}
	for _, cluster := range sidecar.PackageFunctions {
		names := memberNames(cluster.ResponsibilityComponent)
		if slices.Contains(names, "first") && !slices.Equal(names, []string{"One", "first"}) {
			t.Errorf("incorrect first component: %v", names)
		}
		if slices.Contains(names, "second") && !slices.Equal(names, []string{"Two", "Unreachable", "second"}) {
			t.Errorf("incorrect second component: %v", names)
		}
	}
}

func receiverByName(t *testing.T, sidecar *ResponsibilityClusterFacts, name string) ReceiverComponents {
	t.Helper()
	for _, receiver := range sidecar.Receivers {
		if strings.Contains(receiver.Receiver, name) {
			return receiver
		}
	}
	t.Fatalf("missing receiver %s", name)
	return ReceiverComponents{}
}

func memberNames(component ResponsibilityComponent) []string {
	var names []string
	for _, member := range component.Members {
		names = append(names, shortResponsibilityName(member.Entity))
	}
	return names
}

func shortResponsibilityName(id string) string {
	return id[strings.LastIndex(id, ".")+1:]
}

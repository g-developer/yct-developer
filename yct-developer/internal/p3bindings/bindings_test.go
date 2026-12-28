package p3bindings

import "testing"

func TestRuntimeBindingsLoadWithoutCollapsingCompositeRows(t *testing.T) {
	if err := LoadError(); err != nil {
		t.Fatalf("load runtime bindings: %v", err)
	}
	rows := All()
	if len(rows) != 133 {
		t.Fatalf("runtime binding count = %d, want 133", len(rows))
	}
	matched := Lookup("arch_consumer_isp_violation", "go-architecture-consumer-interface-matrix")
	if len(matched) != 2 {
		t.Fatalf("composite lookup count = %d, want 2", len(matched))
	}
	if matched[0].Predicate == matched[1].Predicate {
		t.Fatalf("composite lookup collapsed predicates: %+v", matched)
	}
}

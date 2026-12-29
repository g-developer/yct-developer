package golang_test

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func TestLockGraphKeepsEightNodeCoverage(t *testing.T) {
	for _, n := range []int{7, 8} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var src strings.Builder
			src.WriteString("package p\n")
			for i := range n {
				fmt.Fprintf(&src, "func f%d(){ mu%d.Lock(); mu%d.Lock() }\n", i, i, (i+1)%n)
			}
			got, state := crosslang.AnalyzeGoPackageLockOrderWithCoverage([]crosslang.GoPackageFile{{RelPath: "a.go", Src: []byte(src.String())}})
			if state != archfacts.Complete || len(got) != 1 || len(got[0].LockOrder) != n {
				t.Fatalf("expected a %d-lock cycle, found %d cycles (%s)", n, len(got), state)
			}
		})
	}
}

func TestLockGraphIncludesLateIndependentCycles(t *testing.T) {
	var src strings.Builder
	src.WriteString("package p\n")
	for i := range 129 {
		fmt.Fprintf(&src, "func f%[1]d(){ a%[1]d.Lock(); b%[1]d.Lock() }\nfunc r%[1]d(){ b%[1]d.Lock(); a%[1]d.Lock() }\n", i)
	}
	got, state := crosslang.AnalyzeGoPackageLockOrderWithCoverage([]crosslang.GoPackageFile{{RelPath: "a.go", Src: []byte(src.String())}})
	if state != archfacts.Complete || len(got) != 129 {
		t.Fatalf("expected 129 independent cycles, got %d (%s)", len(got), state)
	}
}

func TestLockGraphAcyclicFanoutDoesNotTruncate(t *testing.T) {
	var src strings.Builder
	src.WriteString("package p\nfunc ordered(){\n")
	for i := range 32 {
		fmt.Fprintf(&src, "mu%02d.Lock()\n", i)
	}
	src.WriteString("}\n")
	got, state := crosslang.AnalyzeGoPackageLockOrderWithCoverage([]crosslang.GoPackageFile{{RelPath: "a.go", Src: []byte(src.String())}})
	if state != archfacts.Complete || len(got) != 0 {
		t.Fatalf("acyclic graph: %s, %d findings", state, len(got))
	}
}

func TestLockGraphIndirectAcquisitionEvidence(t *testing.T) {
	got := crosslang.AnalyzeGoPackageLockOrder([]crosslang.GoPackageFile{
		{RelPath: "data.go", Src: []byte("package p\nfunc forward(){ a.Lock()\n bridge() }")},
		{RelPath: "bridge.go", Src: []byte("package p\nfunc bridge(){ takeB() }")},
		{RelPath: "helper.go", Src: []byte("package p\nfunc takeB(){\n b.Lock() }")},
		{RelPath: "reverse.go", Src: []byte("package p\nfunc reverse(){ b.Lock(); a.Lock() }")},
	})
	if len(got) != 1 || got[0].GoLockOrderCycle == nil || len(got[0].GoLockOrderCycle.Edges) != 2 {
		t.Fatalf("expected one two-edge cycle, got %+v", got)
	}
	first := got[0].GoLockOrderCycle.Edges[0]
	if len(first.CallChain) != 2 || first.CallChain[0].File != "data.go" || first.CallChain[0].Line != 3 ||
		first.CallChain[1].File != "bridge.go" || first.CallChain[1].Line != 2 ||
		first.Acquisition.File != "helper.go" || first.Acquisition.Line != 3 {
		t.Fatalf("incomplete call path: %+v", first)
	}
}

func TestLockGraphSingleFileTruncation(t *testing.T) {
	var src strings.Builder
	src.WriteString("package p\n")
	for i := range 8 {
		for j := range 8 {
			if i != j {
				fmt.Fprintf(&src, "func f%d_%d(){ mu%d.Lock(); mu%d.Lock() }\n", i, j, i, j)
			}
		}
	}
	signals, state, _, gaps := crosslang.ObserveHighOrderFile(t.Context(), "", "dense.go", []byte(src.String()))
	if state != archfacts.Truncated || len(gaps) == 0 || countSignal(signals, crosslang.SigConcLockOrderInversion) == 0 {
		t.Fatalf("expected partial findings and a coverage gap, got %s, %d gaps, %d signals", state, len(gaps), len(signals))
	}
}

func countSignal(signals []crosslang.HighLevelSignal, sigID string) int {
	n := 0
	for _, s := range signals {
		if s.SignalID == sigID {
			n++
		}
	}
	return n
}

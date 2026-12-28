package deepaudit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestDeepAuditPhase22PackageGraphsDedupAndSnapshotBinding(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write("go.mod", "module example.invalid/phase22\n\ngo 1.26.0\n")

	// 1. Cross-file Go Lock Order Graph cycle across same package.
	write("internal/cache/a.go", `package cache
import "sync"
var muA, muB sync.Mutex
func ReadA() {
	muA.Lock()
	defer muA.Unlock()
	touchB()
}
func touchA() {
	muA.Lock()
	defer muA.Unlock()
}
`)
	write("internal/cache/b.go", `package cache
func WriteB() {
	muB.Lock()
	defer muB.Unlock()
	touchA()
}
func touchB() {
	muB.Lock()
	defer muB.Unlock()
}
`)

	// 2. Independent service-to-model imports do not form a cycle; the api packages do.
	write("internal/orders/service/svc.go", "package service\nimport _ \"example.invalid/phase22/internal/billing/model\"\n")
	write("internal/billing/service/svc.go", "package service\nimport _ \"example.invalid/phase22/internal/orders/model\"\n")
	write("internal/orders/model/m.go", "package model\n")
	write("internal/billing/model/m.go", "package model\n")
	write("internal/orders/api/api.go", "package api\nimport _ \"example.invalid/phase22/internal/billing/api\"\n")
	write("internal/billing/api/api.go", "package api\nimport _ \"example.invalid/phase22/internal/orders/api\"\n")
	write("web/a.ts", "import { b } from './b';\nexport const a = b;\n")
	write("web/b.ts", "import { a } from './a';\nexport const b = a;\n")

	// 3. One overlong + high-CC function (must fold into 1 signal & 1 obligation) + missing circuit breaker.
	var complexSrc strings.Builder
	complexSrc.WriteString("package api\nimport \"net/http\"\nfunc HandleSync(w http.ResponseWriter, r *http.Request, client *http.Client, req *http.Request, x int) int {\n\t_, _ = client.Do(req)\n\tsum := 0\n")
	for i := 0; i < 14; i++ {
		complexSrc.WriteString("\tif x > 0 {\n\t\tsum++\n\t}\n")
	}
	for i := 0; i < 45; i++ {
		complexSrc.WriteString("\tsum += 1\n")
	}
	complexSrc.WriteString("\treturn sum\n}\n")
	write("internal/api/handler.go", complexSrc.String())

	snapPath, err := filepath.Abs(filepath.Join("..", "..", "..", "catalog", "cards-v2.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{
		RepoRoot:     root,
		SnapshotPath: snapPath,
		SkipExternal: true,
	})
	if err != nil {
		t.Fatalf("deepaudit.Run failed: %v", err)
	}
	if rep.SnapshotGeneration != "v2-phase2-g1" {
		t.Fatalf("unexpected snapshot generation: %q", rep.SnapshotGeneration)
	}

	sigCounts := make(map[string]int)
	cycles := make(map[string][]crosslang.HighLevelSignal)
	var handlerComplex []crosslang.HighLevelSignal
	for _, s := range rep.Signals {
		sigCounts[s.SignalID]++
		if s.SignalID == crosslang.SigArchCrossLayerCoupling {
			cycles[s.AdapterKind] = append(cycles[s.AdapterKind], s)
		}
		if s.File == "internal/api/handler.go" && (s.SignalID == crosslang.SigArchHighCyclomaticComplexity || s.SignalID == crosslang.SigArchOverlongFunction) {
			handlerComplex = append(handlerComplex, s)
		}
	}
	if sigCounts[crosslang.SigConcLockOrderInversion] != 1 {
		t.Fatalf("expected 1 cross-file Go lock cycle signal, got %+v", rep.Signals)
	}
	if got := cycles["go"]; len(got) != 1 || len(got[0].GoImportCycle) != 2 ||
		!strings.HasPrefix(got[0].File, "internal/orders/api/") {
		t.Fatalf("expected only the Go api package cycle, not the independent service imports: %+v", got)
	}
	if got := cycles["typescript"]; len(got) != 1 || got[0].File != "web/b.ts" {
		t.Fatalf("expected the TypeScript import cycle: %+v (all coupling: %+v)", got, cycles)
	}
	if sigCounts[crosslang.SigNetMissingCircuitOrBackpressure] != 1 {
		t.Fatalf("expected 1 missing circuit breaker signal on HandleSync, got %+v", rep.Signals)
	}
	if len(handlerComplex) != 1 || handlerComplex[0].SignalID != crosslang.SigArchHighCyclomaticComplexity || len(handlerComplex[0].FoldedSignals) != 1 {
		t.Fatalf("expected HandleSync overlong+high_cc folded into 1 signal, got %+v", handlerComplex)
	}

	// Verify obligations bound to v2-phase2-g1 cards and HandleSync complexity produced only 1 obligation (not 2!).
	handlerCompObs := 0
	hasBreakerOb := false
	for _, ob := range rep.Obligations {
		if ob.File == "internal/api/handler.go" && ob.CardID == "card.refactoring.break_god_object_with_guard_tests" {
			handlerCompObs++
		}
		if ob.SignalID == crosslang.SigNetMissingCircuitOrBackpressure && ob.CardID == "card.resilience.circuit_breaker_state_machine" {
			hasBreakerOb = true
		}
	}
	if handlerCompObs != 1 {
		t.Fatalf("expected 1 folded obligation for HandleSync complexity, got %d (%+v)", handlerCompObs, rep.Obligations)
	}
	if !hasBreakerOb {
		t.Fatalf("expected net_missing_circuit_breaker_or_backpressure bound to card.observability.readiness_and_drain")
	}
}

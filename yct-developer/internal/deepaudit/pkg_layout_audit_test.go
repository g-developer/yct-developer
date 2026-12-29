package deepaudit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
)

func TestDeepAuditSurfacesLayoutHygieneInSignalsIssuesPanoramaAndObligations(t *testing.T) {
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

	write("go.mod", "module example.invalid/layoutaudit\n\ngo 1.26.0\n")
	write("svc/svc/go.mod", "module example.invalid/layoutaudit/svc/svc\n\ngo 1.26.0\n")
	write("svc/svc/entry.go", "package main\nfunc main() {}\n")
	for i := 1; i <= 20; i++ {
		write(fmt.Sprintf("internal/bloated/f%02d.go", i), fmt.Sprintf("package bloated\nfunc F%02d() {}\n", i))
	}
	write("internal/worker/phase7_runner.go", "package worker\nfunc Run() {}\n")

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

	seenSignals := make(map[string]crosslang.HighLevelSignal)
	for _, s := range rep.Signals {
		seenSignals[s.SignalID] = s
	}
	for _, id := range []string{
		crosslang.SigArchPackageFileBloat,
		crosslang.SigArchNestedModuleLayout,
		crosslang.SigArchMilestoneFileDrift,
	} {
		if _, ok := seenSignals[id]; !ok {
			t.Fatalf("expected signal %q in deepaudit report, got %+v", id, rep.Signals)
		}
	}
	if seenSignals[crosslang.SigArchPackageFileBloat].Severity != "advisory" {
		t.Fatalf("expected advisory bloat for 20 files, got %+v", seenSignals[crosslang.SigArchPackageFileBloat])
	}
	if seenSignals[crosslang.SigArchNestedModuleLayout].File != "svc/svc/go.mod" {
		t.Fatalf("unexpected nested module anchor: %+v", seenSignals[crosslang.SigArchNestedModuleLayout])
	}

	seenIssues := make(map[string]bool)
	for _, iss := range rep.HighOrderIssues {
		seenIssues[iss.ID] = true
	}
	if !seenIssues[crosslang.SigArchPackageFileBloat] || !seenIssues[crosslang.SigArchNestedModuleLayout] || !seenIssues[crosslang.SigArchMilestoneFileDrift] {
		t.Fatalf("missing layout hygiene issues in HighOrderIssues: %+v", rep.HighOrderIssues)
	}

	if rep.ArchitecturePanorama == nil {
		t.Fatal("expected ArchitecturePanorama to be populated")
	}
	layoutRowCount := 0
	for _, row := range rep.ArchitecturePanorama.Patterns {
		if row.Key == "maintainability.package_layout" {
			layoutRowCount = row.Count
		}
	}
	if layoutRowCount != 3 {
		t.Fatalf("expected maintainability.package_layout pattern count=3, got %d (%+v)", layoutRowCount, rep.ArchitecturePanorama.Patterns)
	}

	seenObligations := make(map[string]bool)
	for _, ob := range rep.Obligations {
		seenObligations[ob.SignalID] = true
	}
	if !seenObligations[crosslang.SigArchPackageFileBloat] || !seenObligations[crosslang.SigArchNestedModuleLayout] {
		t.Fatalf("expected Track B obligations for bloat and nested module, got %+v", rep.Obligations)
	}
}

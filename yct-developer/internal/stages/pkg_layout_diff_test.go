package stages

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func TestPostFlightLayoutHygieneDiffVsBaseline(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)

	files := map[string]string{
		"go.mod":                   "module example.invalid/layoutdiff\n\ngo 1.26.0\n",
		"internal/legacy/phase2.go": "package legacy\nfunc Existing() {}\n",
	}
	for i := 1; i <= 20; i++ {
		files[fmt.Sprintf("internal/legacy/f%02d.go", i)] = fmt.Sprintf("package legacy\nfunc F%02d() {}\n", i)
	}
	files["internal/legacy/phase2_old.go"] = "package legacy\nfunc Old() {}\n"

	root := initTempGitRepo(t, files)
	ca, ret := newTestClients()

	// 1. Editing an existing file in a pre-existing bloated package and editing an existing
	// milestone file must NOT trigger diff bloat or milestone drift errors.
	if err := os.WriteFile(filepath.Join(root, "internal/legacy/f01.go"), []byte("package legacy\nfunc F01() { _ = 1 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal/legacy/phase2_old.go"), []byte("package legacy\nfunc Old() { _ = 1 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repEdit, err := RunPostFlight(t.Context(), root, PostOptions{
		BaseRef: "HEAD", Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true,
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findRuleIssue(repEdit, crosslang.SigArchPackageFileBloat); found {
		t.Fatalf("editing existing file without growing package file count should not emit bloat: %+v", repEdit.Issues)
	}
	if _, found := findRuleIssue(repEdit, crosslang.SigArchMilestoneFileDrift); found {
		t.Fatalf("editing existing milestone file should not emit milestone drift: %+v", repEdit.Issues)
	}

	// 2. Adding a new .go file to the bloated package + introducing a new milestone file + nested go.mod MUST surface.
	if err := os.WriteFile(filepath.Join(root, "internal/legacy/phase9_new.go"), []byte("package legacy\nfunc New() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "svc/svc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "svc/svc/go.mod"), []byte("module example.invalid/layoutdiff/svc/svc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "svc/svc/main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repAdd, err := RunPostFlight(t.Context(), root, PostOptions{
		BaseRef: "HEAD", Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true,
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if iss, found := findRuleIssue(repAdd, crosslang.SigArchPackageFileBloat); !found || iss.Severity != policy.SeverityAdvisory {
		t.Fatalf("expected advisory %s when adding file to bloated package, got %+v", crosslang.SigArchPackageFileBloat, repAdd.Issues)
	}
	if iss, found := findRuleIssue(repAdd, crosslang.SigArchMilestoneFileDrift); !found || iss.File != "internal/legacy/phase9_new.go" || iss.Severity != policy.SeverityAdvisory {
		t.Fatalf("expected advisory %s for newly introduced milestone file, got %+v", crosslang.SigArchMilestoneFileDrift, repAdd.Issues)
	}
	if iss, found := findRuleIssue(repAdd, crosslang.SigArchNestedModuleLayout); !found || iss.File != "svc/svc/go.mod" || iss.Severity != policy.SeverityBlock {
		t.Fatalf("expected blocking %s under strict PostFlight for svc/svc/go.mod, got %+v", crosslang.SigArchNestedModuleLayout, repAdd.Issues)
	}
}

func TestRootCauseForRuleLayoutHygieneSignals(t *testing.T) {
	cases := []struct {
		id      string
		wantKey string
	}{
		{crosslang.SigArchPackageFileBloat, "package_file_bloat"},
		{crosslang.SigArchNestedModuleLayout, "nested_module_layout"},
		{crosslang.SigArchMilestoneFileDrift, "milestone_file_drift"},
	}
	for _, tc := range cases {
		key, label := RootCauseForRule(tc.id)
		if key != tc.wantKey || label == "" || label == tc.id {
			t.Fatalf("RootCauseForRule(%q) = (%q, %q), want key %q", tc.id, key, label, tc.wantKey)
		}
	}
}

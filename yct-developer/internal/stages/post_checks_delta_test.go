package stages

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func TestCyclomaticComplexityDeltaGatingAndSummary(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()

	makeSrc := func(branches int) string {
		var b strings.Builder
		b.WriteString("package svc\n\nfunc Classify(x int) int {\n")
		for i := 0; i < branches; i++ {
			b.WriteString("\tif x > 0 {\n\t\tx++\n\t}\n")
		}
		b.WriteString("\treturn x\n}\n")
		return b.String()
	}

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":          "module example.com/ccdelta\n\ngo 1.25.0\n",
		"pkg/svc.go":      makeSrc(12),
		"pkg/svc_test.go": "package svc\nimport \"testing\"\nfunc TestClassify(t *testing.T) { if Classify(1) <= 1 { t.Fatal(\"bad\") } }\n",
	})

	// 1. Increase cyclomatic complexity from 13 -> 15 in modified existing function: triggers audit_required & blocks in --strict.
	if err := os.WriteFile(filepath.Join(repo, "pkg/svc.go"), []byte(makeSrc(14)), 0o644); err != nil {
		t.Fatal(err)
	}
	repWorse, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight worse failed: %v", err)
	}
	if repWorse.ExitCode != 2 || repWorse.Counts.AuditRequired == 0 {
		t.Fatalf("expected strict cyclomatic increase to trigger audit_required & exit 2, got status=%s exit=%d counts=%+v issues=%+v",
			repWorse.Status, repWorse.ExitCode, repWorse.Counts, repWorse.Issues)
	}
	foundDelta := false
	for _, iss := range repWorse.Issues {
		if iss.RuleID == policy.RuleFunctionComplexityWarn && iss.ReasonCode == "cyclomatic_complexity_increased" && iss.Severity == policy.SeverityAuditRequired {
			foundDelta = true
		}
	}
	if !foundDelta {
		t.Fatalf("expected cyclomatic_complexity_increased audit_required issue, got %+v", repWorse.Issues)
	}
	if len(repWorse.TopRootCauses) == 0 || len(repWorse.PackageHealth) == 0 {
		t.Fatalf("expected TopRootCauses and PackageHealth populated, got roots=%+v pkg=%+v", repWorse.TopRootCauses, repWorse.PackageHealth)
	}

	// 2. Improve cyclomatic complexity from 15 -> 13 (still >=12 threshold, but improved vs HEAD): must NOT trigger audit_required or block.
	commitCmd := exec.Command("git", "commit", "-am", "worsen")
	commitCmd.Dir = repo
	if out, cErr := commitCmd.CombinedOutput(); cErr != nil {
		t.Fatalf("git commit failed: %v\n%s", cErr, out)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg/svc.go"), []byte(makeSrc(12)), 0o644); err != nil {
		t.Fatal(err)
	}
	repBetter, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight better failed: %v", err)
	}
	if repBetter.ExitCode != 0 || repBetter.Counts.AuditRequired != 0 {
		t.Fatalf("expected cyclomatic improvement not to block or emit audit_required, got status=%s exit=%d counts=%+v issues=%+v",
			repBetter.Status, repBetter.ExitCode, repBetter.Counts, repBetter.Issues)
	}
}

func TestResolutionTestVerificationRejectsStubAndNonPass(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()
	pol := policy.DefaultPolicy()

	// 1. Unit-test verifyRequiredResolutionTestsPassed directly for fail/skip/missing/pass.
	rep := newBaseReport(policy.StagePostFlight, t.TempDir(), "s1", pol, nil)
	if !verifyRequiredResolutionTestsPassed(&rep, pol, []string{"pkg#TestMissing", "pkg#TestFailed", "pkg#TestPassed", "web.test.js"}, true,
		map[string]string{"TestFailed": "fail", "TestPassed": "pass"},
		map[string]string{"pkg#TestFailed": "fail", "pkg#TestPassed": "pass"}) {
		t.Fatal("expected verifyRequiredResolutionTestsPassed to report failure for missing and failed tests")
	}
	if len(rep.Issues) != 2 {
		t.Fatalf("expected 2 drift issues (missing + failed; JS test skipped for go_test), got %+v", rep.Issues)
	}

	// 2. Empty stub test in *_test.go must be rejected even if named in rule_resolutions.
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":     "module example.com/stubtest\n\ngo 1.25.0\n",
		"pkg/svc.go": "package pkg\nfunc Work(x int) int { return x }\n",
		"pkg/svc_test.go": `package pkg
import "testing"
func TestWorkStub(t *testing.T) {
	t.Log("placeholder only")
}
`,
	})
	repPre, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:                     "p-stub",
		Title:                  "Modify Work",
		Keywords:               []string{"Work"},
		TargetFiles:            []string{"pkg/svc.go", "pkg/svc_test.go"},
		TargetSymbols:          []string{"Work"},
		SkipPriorJustification: "leaf helper",
		FlowOutline:            "Return x + 1",
		ErrorContract:          "pure function",
		RuleResolutions: []RuleResolution{
			{RuleID: policy.RuleMissingTestsForChange, Status: "adopt", TargetSymbol: "Work", Invariant: "verify Work output", TestName: "pkg#TestWorkStub"},
		},
	}, PreOptions{SessionID: "s-stub"}, ca, ret)
	if err != nil || repPre.ExitCode != 0 {
		t.Fatalf("expected Pre-Flight approval, err=%v rep=%+v", err, repPre)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg/svc.go"), []byte("package pkg\nfunc Work(x int) int { return x + 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repPost, err := RunPostFlight(ctx, repo, PostOptions{PlanID: "p-stub", SessionID: "s-stub"}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight failed: %v", err)
	}
	if repPost.ExitCode != 2 {
		t.Fatalf("expected empty/log-only stub test to block with exit 2, got %+v", repPost)
	}
}

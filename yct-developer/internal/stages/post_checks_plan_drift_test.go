package stages

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

func TestPostFlightMultiRoundBaseDoesNotFlagPrePlanCommitsAsDrift(t *testing.T) {
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: 1e9}
	ret := retrieval.NewEngine()

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":               "module example.com/multird\n\ngo 1.25.0\n",
		".yct-dev/policy.yaml": "version: 1\nruntime:\n  scope_drift_extra_files: 1\n",
		"h1.go":                "package multird\nfunc H1() int { return 1 }\n",
		"h2.go":                "package multird\nfunc H2() int { return 2 }\n",
		"h3.go":                "package multird\nfunc H3() int { return 3 }\n",
		"r9.go":                "package multird\nfunc R9() int { return 9 }\n",
		"extra1.go":            "package multird\nfunc Extra1() int { return 1 }\n",
		"extra2.go":            "package multird\nfunc Extra2() int { return 2 }\n",
	})
	baseSHA := gitRevParse(t, repo, "HEAD")

	// Historical commits landed on the branch before the current round's Pre-Flight plan.
	writeRepoFiles(t, repo, map[string]string{
		"h1.go": "package multird\nfunc H1() int { return 11 }\n",
		"h2.go": "package multird\nfunc H2() int { return 22 }\n",
		"h3.go": "package multird\nfunc H3() int { return 33 }\n",
	})
	gitCommitAllTest(t, repo, "prior rounds R1-R8")

	// Pre-Flight plan for Round 9 targets only r9.go (recorded HeadCommit is after R1-R8).
	repPre, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:                     "p-multi-r9",
		Title:                  "Round 9 targeted fix",
		Keywords:               []string{"round9"},
		TargetFiles:            []string{"r9.go", "r9_test.go"},
		TargetSymbols:          []string{"R9"},
		SkipPriorJustification: "Scoped R9 fix builds on committed branch history.",
		FlowOutline:            "Update R9 cleanly with unit test.",
		ErrorContract:          "return deterministic int value",
	}, PreOptions{SessionID: "s-multi-r9"}, ca, ret)
	if err != nil || repPre.ExitCode != 0 {
		t.Fatalf("expected approved Pre-Flight plan, err=%v rep=%+v", err, repPre)
	}

	// Round 9 modifies only declared files, then runs Post-Flight against the branch ancestor --base.
	writeRepoFiles(t, repo, map[string]string{
		"r9.go":      "package multird\nfunc R9() int { return 19 }\n",
		"r9_test.go": "package multird\nimport \"testing\"\nfunc TestR9(t *testing.T) { if R9() != 19 { t.Fatal(\"bad\") } }\n",
	})
	gitCommitAllTest(t, repo, "round 9 fix")

	repOK, err := RunPostFlight(ctx, repo, PostOptions{
		PlanID:    "p-multi-r9",
		SessionID: "s-multi-r9",
		BaseRef:   baseSHA,
		SkipExec:  true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight failed: %v", err)
	}
	if iss, found := findRuleIssue(repOK, policy.RulePlanVsCodeDrift); found {
		t.Fatalf("expected historical commits before plan.HeadCommit excluded from plan_vs_code_drift, got %+v", iss)
	}

	// Editing 2 undeclared files after plan.HeadCommit (threshold=1) must still emit plan_vs_code_drift.
	writeRepoFiles(t, repo, map[string]string{
		"extra1.go": "package multird\nfunc Extra1() int { return 11 }\n",
		"extra2.go": "package multird\nfunc Extra2() int { return 22 }\n",
	})
	repDrift, err := RunPostFlight(ctx, repo, PostOptions{
		PlanID:    "p-multi-r9",
		SessionID: "s-multi-r9",
		BaseRef:   baseSHA,
		SkipExec:  true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight drift case failed: %v", err)
	}
	if _, found := findRuleIssue(repDrift, policy.RulePlanVsCodeDrift); !found {
		t.Fatalf("expected plan_vs_code_drift for edits after plan.HeadCommit outside plan, got %+v", repDrift.Issues)
	}
}

func writeRepoFiles(t *testing.T, repo string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func gitCommitAllTest(t *testing.T, repo, msg string) {
	t.Helper()
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", msg}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
}

func gitRevParse(t *testing.T, repo, ref string) string {
	t.Helper()
	_, _, head := analyzer.RepoIdentity(context.Background(), repo)
	if ref == "HEAD" && head != "" {
		return head
	}
	return head
}

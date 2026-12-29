package fsm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
)

func TestTruncatedLockGraphKeepsOpenIssue(t *testing.T) {
	for _, single := range []bool{true, false} {
		t.Run(fmt.Sprintf("single_file=%v", single), func(t *testing.T) {
			root := t.TempDir()
			e := &Engine{opts: EngineOptions{RepoRoot: root}}
			snap := loadPhase2Snapshot(t, phase2RepoRoot(t))
			const reverse = "func reverse(){ z.Lock(); y.Lock() }\n"
			src := "package p\nfunc forward(){ y.Lock(); z.Lock() }\n"
			if single {
				src += reverse
			} else if err := os.WriteFile(filepath.Join(root, "reverse.go"), []byte("package p\n"+reverse), 0600); err != nil {
				t.Fatal(err)
			}
			observe := func(content string) (v3Observation, []crosslang.HighLevelSignal) {
				return newV3Observation(e, evidence.ObserveV3Input{
					File: "forward.go", Src: []byte(content), Snap: snap, Observe: crosslang.AnalyzeGoFile,
				})
			}
			before, raw := observe(src)
			if coverageFor(before, "go-lock-order") != archfacts.Complete || len(before.Issues) != 1 {
				t.Fatalf("incomplete baseline: %v, %d issues", before.Coverage, len(before.Issues))
			}
			issue := before.Issues[0]
			st := &SessionStateV2{RuleInstances: []RuleInstanceV2{{
				EntityType: "L1_card", EntityID: issue.Finding.CardID, ObligationStatus: "open_required",
				ScopeKey: "track_b:" + issue.IssueKey + "@" + issue.Finding.Anchor,
			}}}
			recordV3Evidence(st, "forward.go", nil, before, raw)
			var dense strings.Builder
			dense.WriteString(src)
			for i := range 8 {
				for j := range 8 {
					if i != j {
						fmt.Fprintf(&dense, "func f%d_%d(){ a%d.Lock(); a%d.Lock() }\n", i, j, i, j)
					}
				}
			}
			after, raw := observe(dense.String())
			recordV3Evidence(st, "forward.go", &before, after, raw)
			if coverageFor(after, "go-lock-order") != archfacts.Truncated || st.RuleInstances[0].ObligationStatus != "open_required" {
				t.Fatalf("coverage=%s obligation=%s", coverageFor(after, "go-lock-order"), st.RuleInstances[0].ObligationStatus)
			}
		})
	}
}

func TestDeliveryLockGraphMatchesOnlyChangedHelper(t *testing.T) {
	repo := initTempGitRepo(t)
	write := func(name, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, name), []byte("package p\n"+src+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@example.org"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, out)
		}
	}
	write("data.go", "func forward(){ a.Lock(); bridge() }")
	write("b.go", "func reverse(){ b.Lock(); a.Lock() }")
	write("bridge.go", "func bridge(){ takeB() }")
	write("helper.go", "func takeB(){}")
	git("add", ".")
	git("commit", "-qm", "baseline")
	write("helper.go", "func takeB(){ b.Lock() }")
	git("add", "helper.go")
	e, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t)})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.HandleRawEvent(t.Context(), eventbus.HostGit, "pre-commit", nil)
	if err != nil || res.ExitCode != 2 || !strings.Contains(res.HostOutput.StopAdvisory, "card.concurrency.lock_order_and_scope") {
		t.Fatalf("staged helper must block: %v, exit %d: %s", err, res.ExitCode, res.HostOutput.StopAdvisory)
	}
}

package fsm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/deepaudit"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

func TestOwnershipDeepAuditPostToolUseStopParity(t *testing.T) {
	for _, shared := range []bool{false, true} {
		name := "single"
		if shared {
			name = "shared"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			root := initTempGitRepo(t)
			write := func(rel, src string) {
				t.Helper()
				full := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const target = "internal/alpha/adapter/store.go"
			write(target, "package adapter\nfunc write(){ _ = `UPDATE priv_samplevault.records SET value = 1` }\n")
			write("cmd/tool/main.go", "package main\nconst q = `DELETE FROM priv_samplevault.records`\n")
			if shared {
				write("internal/beta/store.go", "package beta\nconst query = `INSERT INTO priv_samplevault.records VALUES (1)`\n")
			}
			snap := phase2SnapshotPath(t)
			report, err := deepaudit.Run(ctx, deepaudit.Options{RepoRoot: root, SnapshotPath: snap, SkipExternal: true, Modules: []string{"internal/alpha"}})
			if err != nil {
				t.Fatal(err)
			}
			var signals []crosslang.HighLevelSignal
			for _, sig := range report.Signals {
				if sig.SignalID == crosslang.SigArchCrossLayerCoupling {
					signals = append(signals, sig)
				}
			}
			if shared {
				if len(signals) != 1 || signals[0].File != target || signals[0].LineStart != 2 || signals[0].Severity != "audit_required" || signals[0].Confidence != "high" || !strings.Contains(signals[0].Detail, "beta") {
					t.Fatalf("deep audit discarded other writer or wrong site: %+v", signals)
				}
			} else if len(signals) != 0 {
				t.Fatalf("deep audit single writer: %+v", signals)
			}
			eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: snap, StopMode: "enforce", StopModeExplicit: true})
			if err != nil {
				t.Fatal(err)
			}
			sid := "ownership-" + name
			post, err := json.Marshal(map[string]any{"hook_event_name": "PostToolUse", "session_id": sid, "cwd": root, "tool_name": "apply_patch", "tool_input": map[string]any{"command": "*** Begin Patch\n*** Update File: " + target + "\n*** End Patch"}, "tool_response": "ok"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", post); err != nil {
				t.Fatal(err)
			}
			st, found, err := eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
			if err != nil || !found {
				t.Fatalf("S3 missing state: %v", err)
			}
			checkRows := func(stage string, st *SessionStateV2) {
				t.Helper()
				var targetRows []TrackBObligationRow
				for _, row := range st.TrackBObligations(true) {
					if strings.Contains(row.Anchor, target) {
						targetRows = append(targetRows, row)
					}
				}
				if shared {
					if len(targetRows) != 1 || targetRows[0].Severity != "audit_required" || !strings.Contains(targetRows[0].Anchor, ":2") {
						t.Fatalf("%s wrong obligation: %+v", stage, targetRows)
					}
					if len(report.Obligations) != 1 || targetRows[0].Anchor != report.Obligations[0].Anchor || targetRows[0].Severity != report.Obligations[0].Severity {
						t.Fatalf("%s differs from deep audit: %+v %+v", stage, targetRows, report.Obligations)
					}
				} else if len(targetRows) != 0 {
					t.Fatalf("%s single writer obligation: %+v", stage, targetRows)
				}
			}
			checkRows("S3", &st)
			stop, err := json.Marshal(map[string]any{"hook_event_name": "Stop", "session_id": sid, "cwd": root})
			if err != nil {
				t.Fatal(err)
			}
			res, err := eng.HandleRawEvent(ctx, eventbus.HostCodex, "", stop)
			if err != nil {
				t.Fatal(err)
			}
			want := "allow"
			if shared {
				want = "block"
			}
			if res.HostOutput.Decision != want {
				t.Fatalf("Stop %s expected %s: %+v", name, want, res.HostOutput)
			}
			st, found, err = eng.Store().LoadReadOnly(eventbus.HostCodex, sid, eng.RepoHash())
			if err != nil || !found {
				t.Fatal(err)
			}
			checkRows("S5", &st)
		})
	}
}

func TestDeliveryOwnershipUsesStagedTreeBytes(t *testing.T) {
	for _, stagedShared := range []bool{false, true} {
		name := "staged-single"
		if stagedShared {
			name = "staged-shared"
		}
		t.Run(name, func(t *testing.T) {
			root := initTempGitRepo(t)
			write := func(rel, src string) {
				t.Helper()
				full := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("internal/alpha/store.go", "package alpha\nconst query = `UPDATE priv_samplevault.records SET value = 1`\n")
			second := "package beta\n"
			if stagedShared {
				second += "const query = `DELETE FROM priv_samplevault.records`\n"
			}
			write("internal/beta/store.go", second)
			cmd := exec.Command("git", "-C", root, "add", "internal")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("stage fixture: %v %s", err, out)
			}
			// The worktree deliberately supplies the opposite ownership evidence.
			second = "package beta\n"
			if !stagedShared {
				second += "const query = `DELETE FROM priv_samplevault.records`\n"
			}
			write("internal/beta/store.go", second)
			eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t)})
			if err != nil {
				t.Fatal(err)
			}
			res, err := eng.HandleRawEvent(context.Background(), eventbus.HostGit, "pre-commit", nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.StagedTreeSHA == "" || strings.Contains(res.HostOutput.StopAdvisory, "incomplete") {
				t.Fatalf("tree audit did not finish: %+v", res)
			}
			wantSummary := "- Track B audit_required: card.refactoring.narrow_consumer_contracts count=2 severity=audit_required card_id=card.refactoring.narrow_consumer_contracts anchors=internal/alpha/store.go:package alpha:2,internal/beta/store.go:package beta:2"
			gotShared := strings.Contains(res.HostOutput.StopAdvisory, wantSummary)
			if gotShared != stagedShared {
				t.Fatalf("delivery consumed worktree ownership: %s", res.HostOutput.StopAdvisory)
			}
			if !stagedShared && strings.Contains(res.HostOutput.StopAdvisory, "internal/beta/store.go:package beta:2") {
				t.Fatalf("delivery included an unstaged worktree anchor: %s", res.HostOutput.StopAdvisory)
			}
			if stagedShared && !strings.Contains(res.HostOutput.StopAdvisory, "advisory_summary:\n"+wantSummary) {
				t.Fatalf("delivery lost staged target anchor: %s", res.HostOutput.StopAdvisory)
			}
			t.Logf("%s decision=%s staged_tree=%s advisory=%s", name, res.HostOutput.Decision, res.StagedTreeSHA, res.HostOutput.StopAdvisory)
		})
	}
}

func TestDeliveryGeneratesSnapshotFromStagedTree(t *testing.T) {
	root := initTempGitRepo(t)
	snapshot, err := os.ReadFile(phase2SnapshotPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "catalog"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "catalog", "cards-v2.snapshot.json"), snapshot, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "internal", "alpha"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal", "alpha", "store.go"), []byte("package alpha\nconst query = `UPDATE priv_samplevault.records SET value = 1`\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", root, "add", "catalog/cards-v2.snapshot.json", "internal/alpha/store.go")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("stage generated snapshot fixture: %v %s", err, out)
	}
	eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.HandleRawEvent(context.Background(), eventbus.HostGit, "pre-commit", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SnapshotLoaded {
		t.Fatalf("delivery did not generate a snapshot from the staged tree: %+v", res)
	}
	if strings.Contains(res.HostOutput.StopAdvisory, "review incomplete") {
		t.Fatalf("generated snapshot delivery failed: %s", res.HostOutput.StopAdvisory)
	}
}

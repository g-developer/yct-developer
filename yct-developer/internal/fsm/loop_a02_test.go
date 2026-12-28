package fsm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestS1SelectsLinkedCardForKnownStack(t *testing.T) {
	cards := []tokenize.CardV2{
		{CardID: "card.fixture.java", Stack: "java", Status: "active", ShortProjectionText: "JAVA CARD"},
		{CardID: "card.fixture.retired", Stack: "go", Status: "retired", ShortProjectionText: "RETIRED CARD"},
		{CardID: "card.fixture.generic", Stack: "lang_agnostic", Status: "active", ShortProjectionText: "GENERIC CARD"},
		{CardID: "card.fixture.go", Stack: "go", Status: "active", ShortProjectionText: "GO CARD"},
	}
	for _, tc := range []struct {
		name, want string
		repoFiles  []string
		languages  []string
		hasGoCard  bool
	}{
		{"single stack", "GO CARD", []string{"go.mod"}, []string{"any"}, true},
		{"single stack without matching card", "GENERIC CARD", []string{"go.mod"}, []string{"any"}, false},
		{"mixed stack", "GENERIC CARD", []string{"go.mod", "pom.xml"}, []string{"any"}, true},
		{"mixed repo with language-specific playbook", "GENERIC CARD", []string{"go.mod", "pom.xml"}, []string{"go"}, true},
		{"unknown stack", "GENERIC CARD", nil, []string{"go"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			for _, name := range tc.repoFiles {
				if err := os.WriteFile(filepath.Join(repo, name), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			pb := tokenize.PlaybookV2{
				PlaybookID: "pb.fixture.lock_order", SceneTag: "concurrency.lock_order",
				Status: "active", ApplicableLanguages: tc.languages,
				CanonicalShortProjection: "LOCK ORDER PLAYBOOK", CooldownScope: "once_per_session",
				IntentSignals: tokenize.IntentSignalsV2{StrongSignals: []string{"lock order"}},
			}
			for _, card := range cards {
				if tc.hasGoCard || card.Stack != "go" || card.Status == "retired" {
					pb.LinkedCardIDs = append(pb.LinkedCardIDs, card.CardID)
				}
			}
			snap := tokenize.SnapshotV2{
				SchemaVersion: "2.1", GenerationID: "v2-loop-a02",
				L1Cards: cards, L1ScenePlaybooks: []tokenize.PlaybookV2{pb},
			}
			snapPath := filepath.Join(t.TempDir(), "snapshot.json")
			raw, err := json.Marshal(snap)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(snapPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			eng, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: snapPath})
			if err != nil {
				t.Fatal(err)
			}
			sendPrompt := func() ProcessResult {
				t.Helper()
				payload := []byte(`{"hook_event_name":"UserPromptSubmit","session_id":"stack-selection","prompt":"Please review the Go lock order in this service."}`)
				result, err := eng.HandleRawEvent(context.Background(), eventbus.HostClaude, "", payload)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			got := sendPrompt()
			text := strings.Join(got.HostOutput.InjectMessages, "\n")
			if !strings.Contains(text, pb.CanonicalShortProjection) || !strings.Contains(text, tc.want) ||
				strings.Count(text, " CARD") != 1 || got.InjectedTokens < 1 || got.InjectedTokens > tokenize.DefaultBudgetS1 {
				t.Fatalf("expected original playbook and only %q, got %+v", tc.want, got)
			}
			if repeat := sendPrompt(); repeat.InjectedTokens != 0 || len(repeat.HostOutput.InjectMessages) != 0 {
				t.Fatalf("expected existing cooldown: %+v", repeat)
			}
		})
	}
}

func TestDeliveryGoPackageLockOrderUsesFixedTree(t *testing.T) {
	const declarations = "import \"sync\"\nvar a, b sync.Mutex\n"
	const forward = "func forward() { a.Lock(); defer a.Unlock(); b.Lock(); defer b.Unlock() }\n"
	const reverse = "func reverse() { b.Lock(); defer b.Unlock(); a.Lock(); defer a.Unlock() }\n"
	const block = "Track B BLOCK: card.concurrency.lock_order_and_scope @ "
	for _, tc := range []struct {
		name, first, second, secondFile, wantAnchor string
	}{
		{"same package", "package locks\n" + declarations + forward, "package locks\n" + reverse, "b.go", "locks/b.go:reverse:2"},
		{"different package", "package locks\n" + declarations + forward, "package other\n" + declarations + reverse, "b.go", ""},
		{"platform suffixes", "package locks\n" + declarations + forward, "package locks\n" + declarations + reverse, "b_windows.go", ""},
		{"exclusive modern tags", "//go:build service\n\npackage locks\n" + declarations + forward, "//go:build !service\n\npackage locks\n" + declarations + reverse, "b.go", ""},
		{"legacy tag", "package locks\n" + declarations + forward, "// +build !service\n\npackage locks\n" + reverse, "b.go", ""},
		{"test source", "package locks\n" + declarations + forward, "package locks\n" + reverse, "b_test.go", ""},
		{"single file survives package scan", "package locks\n" + declarations + forward + reverse, "package locks\nconst retained = 1\n", "b.go", "locks/a.go:reverse:5"},
		{"single platform file still checked", "package locks\nconst retained = 1\n", "package locks\n" + declarations + forward + reverse, "b_windows.go", "locks/b_windows.go:reverse:5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTempGitRepo(t)
			if err := os.Mkdir(filepath.Join(repo, "locks"), 0700); err != nil {
				t.Fatal(err)
			}
			write := func(name, src string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(repo, "locks", name), []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("a.go", tc.first)
			write(tc.secondFile, tc.second)
			stage := func() {
				t.Helper()
				if out, err := exec.Command("git", "-C", repo, "add", "locks").CombinedOutput(); err != nil {
					t.Fatalf("stage fixture: %v %s", err, out)
				}
			}
			stage()
			eng, err := NewEngine(EngineOptions{RepoRoot: repo, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t)})
			if err != nil {
				t.Fatal(err)
			}
			check := func(wantAnchor string) string {
				t.Helper()
				res, err := eng.HandleRawEvent(context.Background(), eventbus.HostGit, "pre-commit", nil)
				if err != nil {
					t.Fatal(err)
				}
				advisory := res.HostOutput.StopAdvisory
				wantDecision, wantExit, wantCount := "allow", 0, 0
				if wantAnchor != "" {
					wantDecision, wantExit, wantCount = "block", 2, 1
				}
				if res.StagedTreeSHA == "" || strings.Contains(advisory, "review incomplete") ||
					res.ExitCode != wantExit || res.HostOutput.Decision != wantDecision ||
					strings.Count(advisory, block) != wantCount ||
					(wantAnchor != "" && !strings.Contains(advisory, block+wantAnchor+"\n") && !strings.HasSuffix(advisory, block+wantAnchor)) {
					t.Errorf("expected %s with %d lock-order block(s) at %q, got %+v", wantDecision, wantCount, wantAnchor, res)
				}
				return res.StagedTreeSHA
			}
			before := check(tc.wantAnchor)
			if tc.name == "same package" {
				write(tc.secondFile, "package locks\nfunc reverse() {}\n")
				if after := check(tc.wantAnchor); after != before {
					t.Fatal("unstaged repair changed the reviewed tree")
				}
				stage()
				if after := check(""); after == before {
					t.Fatal("staged repair did not change the reviewed tree")
				}
			}
		})
	}
}

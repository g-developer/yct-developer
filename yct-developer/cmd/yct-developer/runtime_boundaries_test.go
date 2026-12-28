package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/hooks"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func TestRuntimeCLIMissingObservationBoundaries(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	for _, kind := range []string{"deleted", "deleted_pair", "directory", "permission_denied", "dangling_symlink", "syntax_error", "ambiguous_move"} {
		t.Run(kind, func(t *testing.T) {
			r := newRuntimeCLI(t, bin)
			r.write("client.go", runtimeRiskGo)
			if kind == "deleted_pair" {
				r.write("other.go", runtimeRiskGo)
			}
			r.git("add", "--all")
			r.git("commit", "--quiet", "-m", "Risk fixture")
			r.claude("PostToolUse", "client.go", nil)
			want := 1
			if kind == "deleted_pair" {
				r.claude("PostToolUse", "other.go", nil)
				want = 2
			}
			if r.load("claude").StopGuard.OpenRequiredCount != want {
				t.Fatal("missing initial obligation")
			}
			if err := os.Remove(filepath.Join(r.repo, "client.go")); err != nil {
				t.Fatal(err)
			}
			if kind == "deleted_pair" {
				if err := os.Remove(filepath.Join(r.repo, "other.go")); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "permission_denied":
				r.write("client.go", runtimeCleanGo)
				if err := os.Chmod(filepath.Join(r.repo, "client.go"), 0000); err != nil {
					t.Fatal(err)
				}
				if _, err := os.ReadFile(filepath.Join(r.repo, "client.go")); !os.IsPermission(err) {
					t.Fatalf("fixture does not exercise permission failure: %v", err)
				}
			case "dangling_symlink":
				if err := os.Symlink("missing-target.go", filepath.Join(r.repo, "client.go")); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(filepath.Join(r.repo, "client.go"), 0700); err != nil {
					t.Fatal(err)
				}
			case "syntax_error":
				r.write("client.go", "package sample\nfunc broken( {")
			case "ambiguous_move":
				r.write("copy_a.go", runtimeRiskGo)
				r.write("copy_b.go", runtimeRiskGo)
			}
			for i := 0; i < 2; i++ {
				out := r.event("claude", "Stop", map[string]any{"session_id": "runtime-claude", "hook_event_name": "Stop"}, 0, "--stop-mode", "enforce")
				st := r.load("claude")
				t.Logf("Stop %d: fingerprints=%+v output=%s git-status=%q", i, st.FileFingerprints, out, r.git("status", "--porcelain=v1"))
				if (kind == "deleted" || kind == "deleted_pair") && i == 1 {
					if st.SyncOpenRequiredCount() != 0 || st.StopGuard.LastStopDecision != "allow" {
						t.Fatalf("confirmed deletion never closes: %+v", st.RuleInstances)
					}
				} else if st.SyncOpenRequiredCount() == 0 {
					t.Fatal("uncertain or first absence closed obligation")
				}
				if kind == "ambiguous_move" {
					found := false
					for _, ri := range st.RuleInstances {
						if strings.HasPrefix(ri.ScopeKey, "client.go::") && ri.ObligationStatus == "open_required" {
							found = true
						}
					}
					if !found {
						t.Fatal("ambiguous move lost original obligation")
					}
				}
			}
		})
	}
	t.Run("failed_read_interrupts_absence_confirmation", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.git("add", "client.go")
		r.git("commit", "--quiet", "-m", "Deletion gap fixture")
		r.claude("PostToolUse", "client.go", nil)
		path := filepath.Join(r.repo, "client.go")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		r.claude("Stop", "", nil)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		r.claude("Stop", "", nil)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		r.claude("Stop", "", nil)
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 {
			t.Fatal("failed read did not interrupt consecutive absence confirmation")
		}
		r.claude("Stop", "", nil)
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 0 {
			t.Fatal("two subsequent confirmed deletions cannot close")
		}
	})
	t.Run("invalid_preedit_is_not_missing_hook", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		r.claude("PostToolUse", "client.go", nil)
		for i := 0; i < 2; i++ {
			r.write("client.go", "package sample\nfunc broken( {")
			r.claude("PreToolUse", "client.go", map[string]any{"tool_use_id": "invalid-before"})
			r.write("client.go", runtimeCleanGo)
			r.claude("PostToolUse", "client.go", map[string]any{"tool_use_id": "invalid-before"})
		}
		st := r.load("claude")
		if st.SyncOpenRequiredCount() != 1 || st.FileFingerprints["client.go"].Sites[0].CleanAbsentCount != 0 {
			t.Fatal("invalid preedit credited unknown removal")
		}
		for i := 0; i < 2; i++ {
			r.claude("Stop", "", nil)
		}
		st = r.load("claude")
		if st.SyncOpenRequiredCount() != 0 {
			t.Fatal("independent Stop review cannot close clean site")
		}
	})
}

func TestRuntimeCLIHookManagerBoundaries(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	t.Run("husky_managed_block_and_status", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.git("config", "core.hooksPath", ".husky/_")
		original := "#!/bin/sh\nprintf 'third-party\\n'\n"
		r.write(".husky/pre-commit", original)
		r.write(".husky/_/pre-commit", "#!/bin/sh\nexec sh .husky/pre-commit\n")
		shim, err := os.ReadFile(filepath.Join(r.repo, ".husky/_/pre-commit"))
		if err != nil {
			t.Fatal(err)
		}
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--json")
		var status hooks.StatusReport
		if err := json.Unmarshal(r.run(nil, 0, "install-hooks", "--root", r.repo, "--status", "--json"), &status); err != nil {
			t.Fatal(err)
		}
		if !status.GitHookEffective || status.GitHookManager != "husky_v9" || status.GitEffectivePreCommit != filepath.Join(r.repo, ".husky/pre-commit") {
			t.Fatalf("wrong effective status: %+v", status)
		}
		body, err := os.ReadFile(status.GitEffectivePreCommit)
		if err != nil || !bytes.HasPrefix(body, []byte(original)) || bytes.Count(body, []byte(hooks.GitManagedBlockStart)) != 1 {
			t.Fatalf("managed block: %s %v", body, err)
		}
		// 从 Git 实际配置的 Husky shim 进入管理块，使用同一 CLI 审暂存区。
		r.env = append(r.env, "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		if err := os.Chmod(filepath.Join(r.repo, ".husky/_/pre-commit"), 0755); err != nil {
			t.Fatal(err)
		}
		approved, err := os.ReadFile(r.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		r.write("catalog/cards-v2.snapshot.json", string(approved))
		r.write("client.go", runtimeRiskGo)
		r.git("add", "client.go", "catalog/cards-v2.snapshot.json")
		cmd := exec.Command("git", "hook", "run", "pre-commit")
		cmd.Dir, cmd.Env = r.repo, r.env
		result, err := cmd.CombinedOutput()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 || !bytes.Contains(result, []byte("required=1")) || !bytes.Contains(result, []byte("third-party")) {
			t.Fatalf("Husky consumer did not enforce: %s %v", result, err)
		}
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--uninstall", "--json")
		body, err = os.ReadFile(status.GitEffectivePreCommit)
		if err != nil || strings.TrimSpace(string(body)) != strings.TrimSpace(original) {
			t.Fatalf("third party lost: %s %v", body, err)
		}
		got, err := os.ReadFile(filepath.Join(r.repo, ".husky/_/pre-commit"))
		if err != nil || !bytes.Equal(got, shim) {
			t.Fatal("Husky shim changed")
		}
	})
	t.Run("lefthook_mixed_owned_file", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.git("config", "core.hooksPath", ".git/hooks")
		r.write("lefthook.yml", "pre-commit:\n  commands: {}\n")
		args := []string{"install-hooks", "--root", r.repo, "--hosts", "git", "--lefthook-local", "--json"}
		r.run(nil, 0, args...)
		owned, err := os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
		if err != nil {
			t.Fatal(err)
		}
		mixed := append(owned, []byte("# user annotation to preserve\n")...)
		r.write("lefthook-local.yml", string(mixed))
		for _, uninstall := range []bool{false, true} {
			invocation := append([]string{}, args...)
			if uninstall {
				invocation = append(invocation, "--uninstall")
			}
			out := r.run(nil, 0, invocation...)
			got, err := os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
			if err != nil || !bytes.Equal(got, mixed) || !bytes.Contains(out, []byte(`"refused"`)) {
				t.Fatalf("mixed file lost: %s %s %v", got, out, err)
			}
		}
		var status hooks.StatusReport
		if err := json.Unmarshal(r.run(nil, 0, "install-hooks", "--root", r.repo, "--status", "--json"), &status); err != nil {
			t.Fatal(err)
		}
		if status.GitHookEffective {
			t.Fatal("substring ownership reported effective")
		}
	})
	for _, body := range []string{"", "# user yct-developer integration\npre-commit:\n  commands:\n    lint:\n      run: echo lint\n", "# foreign configuration\n"} {
		for _, uninstall := range []bool{false, true} {
			t.Run("lefthook_ownership/"+strings.ReplaceAll(body, "\n", "_")+map[bool]string{false: "install", true: "uninstall"}[uninstall], func(t *testing.T) {
				r := newRuntimeCLI(t, bin)
				r.git("config", "core.hooksPath", ".git/hooks")
				r.write("lefthook.yml", "pre-commit:\n  commands: {}\n")
				if body != "" {
					r.write("lefthook-local.yml", body)
				}
				out := r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--json")
				if !bytes.Contains(out, []byte(`"refused"`)) {
					t.Fatalf("default Lefthook not refused: %s", out)
				}
				args := []string{"install-hooks", "--root", r.repo, "--hosts", "git", "--lefthook-local", "--json"}
				if uninstall {
					args = append(args, "--uninstall")
				}
				out = r.run(nil, 0, args...)
				if body != "" {
					got, err := os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
					if err != nil || string(got) != body || !bytes.Contains(out, []byte(`"refused"`)) {
						t.Fatalf("foreign file modified: %s %v result=%s", got, err, out)
					}
				} else if !uninstall {
					first, err := os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
					if err != nil {
						t.Fatal(err)
					}
					r.run(nil, 0, args...)
					got, err := os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
					if err != nil || !bytes.Equal(got, first) {
						t.Fatal("managed reinstall not idempotent")
					}
					r.run(nil, 0, append(args, "--uninstall")...)
					got, err = os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
					if !os.IsNotExist(err) || len(got) != 0 {
						t.Fatalf("managed uninstall did not clear owned file: %s %v", got, err)
					}
					r.run(nil, 0, args...)
					got, err = os.ReadFile(filepath.Join(r.repo, "lefthook-local.yml"))
					if err != nil || !bytes.Equal(got, first) {
						t.Fatal("managed reinstall after uninstall failed")
					}
				}
				if _, err := os.Stat(filepath.Join(r.repo, ".git/hooks/pre-commit")); !os.IsNotExist(err) {
					t.Fatal("wrote ineffective native hook")
				}
			})
		}
	}
}

func TestRuntimeCLIParallelContexts(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	r.write("a.go", runtimeCleanGo)
	r.write("b.go", runtimeCleanGo)
	r.setSnapshotWithPlaybookForBoundary()
	// 两个真实进程先捕获独立写前观测，再并行提交各自的写后事件。
	for _, agent := range []string{"a", "b"} {
		r.claude("PreToolUse", agent+".go", map[string]any{"agent_id": agent, "tool_use_id": agent})
	}
	r.write("a.go", runtimeRiskGo)
	r.write("b.go", runtimeRiskGo)
	var wg sync.WaitGroup
	for _, agent := range []string{"a", "b"} {
		wg.Add(1)
		go func(agent string) {
			defer wg.Done()
			r.claude("PostToolUse", agent+".go", map[string]any{"agent_id": agent, "tool_use_id": agent})
		}(agent)
	}
	wg.Wait()
	paths, err := filepath.Glob(filepath.Join(r.state, "sessions", "claude-*.json"))
	if err != nil || len(paths) != 2 {
		t.Fatalf("contexts: %v %v", paths, err)
	}
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var st fsm.SessionStateV2
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatal(err)
		}
		agent := strings.TrimPrefix(st.ContextID, "runtime-claude:")
		if st.ContextID != "runtime-claude:a" && st.ContextID != "runtime-claude:b" {
			t.Fatalf("wrong context %s", st.ContextID)
		}
		if st.SyncOpenRequiredCount() != 1 || len(st.FileFingerprints) != 1 || st.FileFingerprints[agent+".go"].ParseStatus != "ok" {
			t.Fatalf("cross-context attribution: %+v", st)
		}
		found := false
		for key := range st.CooldownRegistry {
			if strings.Contains(key, "playbook.cache.review") {
				found = true
			}
		}
		if !found {
			t.Fatal("subagent did not receive its own late-bound playbook")
		}
	}
	t.Run("same_file_foreign_removal", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		r.write("client.go", runtimeRiskGo)
		for _, agent := range []string{"a", "b"} {
			r.claude("PostToolUse", "client.go", map[string]any{"agent_id": agent})
		}
		for turn := 0; turn < 2; turn++ {
			r.write("client.go", runtimeRiskGo)
			r.claude("PreToolUse", "client.go", map[string]any{"agent_id": "a", "tool_use_id": "our-edit"})
			r.write("client.go", runtimeCleanGo)
			r.claude("PreToolUse", "client.go", map[string]any{"agent_id": "b", "tool_use_id": "foreign-edit"})
			var wg sync.WaitGroup
			for _, agent := range []string{"a", "b"} {
				wg.Add(1)
				go func(agent string) {
					defer wg.Done()
					call := "our-edit"
					if agent == "b" {
						call = "foreign-edit"
					}
					r.claude("PostToolUse", "client.go", map[string]any{"agent_id": agent, "tool_use_id": call})
				}(agent)
			}
			wg.Wait()
		}
		paths, err := filepath.Glob(filepath.Join(r.state, "sessions", "claude-*.json"))
		if err != nil || len(paths) != 2 {
			t.Fatalf("contexts: %v %v", paths, err)
		}
		for _, path := range paths {
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var st fsm.SessionStateV2
			if err := json.Unmarshal(body, &st); err != nil {
				t.Fatal(err)
			}
			want := 0
			if st.ContextID == "runtime-claude:b" {
				want = 1
			}
			if st.SyncOpenRequiredCount() != want {
				t.Fatalf("foreign resolution credited: context=%s %+v", st.ContextID, st.RuleInstances)
			}
		}
	})
}

func TestRuntimeCLIInstalledHookSnapshotSource(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	for _, tc := range []struct {
		name, host, event string
		explicit          bool
	}{
		{"staged_generation", "git", "pre-commit", false},
		{"committed_generation", "ci", "ci-gate", false},
		{"explicit_generation", "git", "pre-commit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRuntimeCLI(t, bin)
			r.event(tc.host, tc.event, nil, 0)
			r.mutateState(tc.host, func(st *fsm.SessionStateV2) { st.KnowledgeGenerationID = "older-session-generation" })
			const generation = "selected-tree-generation"
			r.setSnapshot(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: generation})
			selected, err := os.ReadFile(r.snapshot)
			if err != nil {
				t.Fatal(err)
			}
			r.write("catalog/cards-v2.snapshot.json", string(selected))
			r.git("add", "catalog/cards-v2.snapshot.json")
			if tc.host == "ci" {
				r.git("commit", "--quiet", "-m", "Selected snapshot fixture")
				r.write("catalog/cards-v2.snapshot.json", `{"schema_version":"2.1","generation_id":"different-staged-generation"}`)
				r.git("add", "catalog/cards-v2.snapshot.json")
			}
			for _, unstaged := range []string{`{"schema_version":"2.1","generation_id":"different-worktree-generation"}`, "invalid unstaged snapshot"} {
				r.write("catalog/cards-v2.snapshot.json", unstaged)
				args := []string{"event", "--host", tc.host, "--event", tc.event, "--root", r.repo, "--state-dir", r.state}
				if tc.explicit {
					args = append(args, "--snapshot", r.snapshot)
				}
				r.run(nil, 0, args...)
				if got := r.load(tc.host).KnowledgeGenerationID; got != generation {
					t.Errorf("persisted generation=%q want=%q", got, generation)
				}
			}
		})
	}
	r := newRuntimeCLI(t, bin)
	r.env = append(r.env, "PATH="+filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	r.git("config", "core.hooksPath", ".project-hooks")
	r.write("client.go", runtimeRiskGo)
	approved, err := os.ReadFile(r.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	r.write("catalog/cards-v2.snapshot.json", string(approved))
	r.git("add", "client.go", "catalog/cards-v2.snapshot.json")
	r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--json")
	commit := func(want int) {
		t.Helper()
		cmd := exec.Command("git", "commit", "--quiet", "-m", "Snapshot source fixture")
		cmd.Dir, cmd.Env = r.repo, r.env
		body, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		t.Logf("installed pre-commit via git commit: exit=%d output=%s", code, body)
		if code != want {
			t.Fatalf("installed hook exit=%d want=%d: %s", code, want, body)
		}
	}
	// 同一个已安装入口、同一个暂存树，只修改未暂存的快照。
	commit(1)
	empty, err := json.Marshal(tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: "empty-worktree"})
	if err != nil {
		t.Fatal(err)
	}
	r.write("catalog/cards-v2.snapshot.json", string(empty))
	commit(1)
	// 显式参数仍由调用者选择；默认 CI 仍应使用提交树的快照。
	r.run(nil, 0, "event", "--host", "git", "--event", "pre-commit", "--root", r.repo, "--state-dir", r.state, "--snapshot", filepath.Join(r.repo, "catalog/cards-v2.snapshot.json"))
	r.write("client.go", runtimeCleanGo)
	r.git("add", "client.go")
	commit(0)
	r.write("client.go", runtimeRiskGo)
	r.git("add", "client.go")
	r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--uninstall", "--json")
	r.git("commit", "--quiet", "-m", "Risk commit fixture")
	r.run(nil, 2, "event", "--host", "ci", "--event", "audit", "--root", r.repo, "--state-dir", r.state)
	t.Run("installed_snapshot_inside_reviewed_repo", func(t *testing.T) {
		r := newRuntimeCLI(t, bin)
		localBin := filepath.Join(r.repo, "bin", "yct-developer")
		if err := os.MkdirAll(filepath.Dir(localBin), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(bin, localBin); err != nil {
			t.Fatal(err)
		}
		r.bin = localBin
		r.env = append(r.env, "PATH="+filepath.Dir(localBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		r.git("config", "core.hooksPath", ".project-hooks")
		r.write("client.go", runtimeRiskGo)
		r.git("add", "client.go")
		r.write("catalog/cards-v2.snapshot.json", string(empty))
		r.run(nil, 0, "install-hooks", "--root", r.repo, "--hosts", "git", "--json")
		cmd := exec.Command("git", "hook", "run", "pre-commit")
		cmd.Dir, cmd.Env = r.repo, r.env
		out, err := cmd.CombinedOutput()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 {
			t.Fatalf("untracked installed snapshot authorized staged risk: %s %v", out, err)
		}
	})
}

func (r *runtimeCLI) setSnapshotWithPlaybookForBoundary() {
	r.t.Helper()
	body, err := os.ReadFile(r.snapshot)
	if err != nil {
		r.t.Fatal(err)
	}
	var snap tokenize.SnapshotV2
	if err := json.Unmarshal(body, &snap); err != nil {
		r.t.Fatal(err)
	}
	playbook := runtimePlaybook()
	playbook.LateBindingHints.PathHints = []string{"**/a.go", "**/b.go"}
	snap.L1ScenePlaybooks = []tokenize.PlaybookV2{playbook}
	r.setSnapshot(snap)
}

func TestRuntimeCLITelemetryAndQueuePrivacy(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	r := newRuntimeCLI(t, bin)
	const prompt = "PRIVATE_PROMPT_SENTINEL_672"
	const stderr = "PRIVATE_STDERR_SENTINEL_831"
	const source = "PRIVATE_SOURCE_SENTINEL_295"
	body, err := os.ReadFile(r.snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var snap tokenize.SnapshotV2
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	snap.L1Cards = append(snap.L1Cards, tokenize.CardV2{CardID: "card.go.race", Status: "active", ApplicableLanguages: []string{"go"}, ShortProjectionText: "Review Go synchronization", Activation: &tokenize.ReactiveActivationV2{TriggerSpecs: []tokenize.TriggerSpecV2{{Kind: "error_pattern", ResponseMode: "nudge_inject", ErrorSignatures: []string{"data_race"}}}}})
	r.setSnapshot(snap)
	r.agy("PreInvocation", map[string]any{"invocationNum": 0, "lastUserInput": prompt})
	r.write("client.go", runtimeRiskGo+"// "+source+"\n")
	r.agy("PostToolUse", map[string]any{"stepIdx": 1, "toolCall": map[string]any{"id": "privacy-edit", "name": "edit_file", "args": map[string]any{"Path": "client.go"}}})
	transcript := filepath.Join(t.TempDir(), "transcript.jsonl")
	row, err := json.Marshal(map[string]any{"step_index": 2, "exit_code": 1, "content": "WARNING: DATA RACE\n" + stderr})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcript, append(row, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	r.agy("PostToolUse", map[string]any{"stepIdx": 2, "transcriptPath": transcript, "toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "go test -race"}}})
	r.write("client.go", "package sample\nfunc broken( { // "+source+"\n")
	r.agy("PostToolUse", map[string]any{"stepIdx": 3, "toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": "client.go"}}})
	st := r.load("agy")
	if len(st.PendingInjections) != 3 {
		t.Fatalf("privacy test did not exercise S3 and S4 queues: %+v", st.PendingInjections)
	}
	queue, err := json.Marshal(st.PendingInjections)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(queue, []byte("MUST_FIX [high_order_analysis_incomplete] client.go")) {
		t.Fatalf("privacy test did not exercise analysis coverage gap: %s", queue)
	}
	telemetry, err := os.ReadFile(filepath.Join(r.state, "telemetry", "events.jsonl"))
	if err != nil || len(telemetry) == 0 {
		t.Fatalf("no telemetry: %v", err)
	}
	for _, data := range [][]byte{queue, telemetry} {
		for _, raw := range []string{prompt, stderr, source, r.repo, transcript} {
			if bytes.Contains(data, []byte(raw)) {
				t.Fatalf("raw input leaked: %s", raw)
			}
		}
	}
	for _, line := range bytes.Split(bytes.TrimSpace(telemetry), []byte("\n")) {
		if !json.Valid(line) || len(line)+1 > fsm.MaxTelemetryRecordBytes {
			t.Fatal("invalid telemetry record")
		}
	}
	out := r.agy("PreInvocation", map[string]any{"invocationNum": 1})
	if !bytes.Contains(out, []byte("missing_deadline_propagation")) || !bytes.Contains(out, []byte("Review Go synchronization")) {
		t.Fatalf("sanitized queue did not deliver both results: %s", out)
	}
	if !bytes.Contains(out, []byte("MUST_FIX [high_order_analysis_incomplete] client.go")) {
		t.Fatalf("sanitized queue did not deliver analysis coverage gap: %s", out)
	}
}

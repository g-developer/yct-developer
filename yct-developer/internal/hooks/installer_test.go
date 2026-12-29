package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMalformedHookConfigRemainsUnchanged(t *testing.T) {
	for _, tc := range []struct{ host, target, content string }{
		{"agy", ".agents/hooks.json", `null`},
		{"claude", ".claude/settings.local.json", `{"hooks":{"Stop":{"hooks":[]}}}`},
		{"codex", ".codex/hooks.json", `{"hooks":{"Stop":null}}`},
		{"codex", ".codex/hooks.json", `{"hooks":{"Stop":[{"hooks":"invalid"}]}}`},
		{"codex", ".codex/hooks.json", `{"hooks":[]}`},
	} {
		t.Run(tc.host+"/"+tc.content, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, tc.target)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			for _, dry := range []bool{true, false} {
				execMode := ExecApply
				if dry {
					execMode = ExecDryRun
				}
				if _, err := Apply(context.Background(), Options{RepoRoot: root, Hosts: []string{tc.host}, Execution: execMode}); err == nil {
					t.Fatalf("accepted malformed hooks, dry run=%v", dry)
				}
				got, err := os.ReadFile(target)
				if err != nil || string(got) != tc.content {
					t.Fatalf("hook configuration changed: %s, %v", got, err)
				}
			}
			entries, err := os.ReadDir(filepath.Dir(target))
			if err != nil || len(entries) != 1 {
				t.Fatalf("unexpected artifacts after malformed input: %v, %v", entries, err)
			}
		})
	}
}

func TestManagedCommandsBindStableSnapshotAndQuotePath(t *testing.T) {
	snapshot := "/tmp/catalog/it's snapshot.json"
	wantSnapshot := "--snapshot '/tmp/catalog/it'\\''s snapshot.json'"
	wantCommands := []string{
		buildAGYManagedEntry(snapshot)["SessionStart"].([]map[string]any)[0]["command"].(string),
		buildClaudeManagedGroup(claudeManagedEvents()[0], snapshot)["hooks"].([]any)[0].(map[string]any)["command"].(string),
		buildCodexManagedGroup(codexManagedEvents()[0], snapshot)["hooks"].([]any)[0].(map[string]any)["command"].(string),
		buildGitManagedBlock(snapshot),
	}
	for _, got := range wantCommands {
		if !strings.Contains(got, wantSnapshot) || strings.Contains(got, "--matcher") {
			t.Fatalf("managed command has wrong snapshot/matcher flags: %s", got)
		}
	}
	if got := buildAGYManagedEntry(snapshot)["PreToolUse"].([]map[string]any)[0]["matcher"].(string); got != AGYEditMatcher {
		t.Fatalf("AGY matcher moved out of JSON group: %q", got)
	}
	if got := buildClaudeManagedGroup(claudeManagedEvents()[2], snapshot)["matcher"].(string); got != ClaudeEditMatcher {
		t.Fatalf("Claude matcher moved out of JSON group: %q", got)
	}
	if got := buildCodexManagedGroup(codexManagedEvents()[2], snapshot)["matcher"].(string); got != CodexEditMatcher {
		t.Fatalf("Codex matcher moved out of JSON group: %q", got)
	}
}

func TestInvalidSnapshotAbortsBeforeHostWrites(t *testing.T) {
	root := t.TempDir()
	_, err := Apply(context.Background(), Options{RepoRoot: root, Hosts: []string{"agy", "claude", "codex", "git"}, SnapshotPath: "missing.json"})
	if err == nil || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("invalid snapshot was accepted: %v", err)
	}
	for _, rel := range []string{".agents/hooks.json", ".claude/settings.local.json", ".codex/hooks.json"} {
		if _, statErr := os.Stat(filepath.Join(root, rel)); !os.IsNotExist(statErr) {
			t.Fatalf("host write occurred after invalid snapshot: %s (%v)", rel, statErr)
		}
	}
}

func isolateGitConfig(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_SYSTEM", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func initIsolatedGitTestRepo(t *testing.T) string {
	t.Helper()
	isolateGitConfig(t)
	root := t.TempDir()
	cmd := exec.Command("git", "init", "--quiet", root)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %s %v", output, err)
	}
	return root
}

func TestManagedJSONExcludesAreExactAndIdempotent(t *testing.T) {
	root := initIsolatedGitTestRepo(t)
	if _, err := Apply(context.Background(), Options{RepoRoot: root, Hosts: []string{"agy"}}); err != nil {
		t.Fatal(err)
	}
	exclude := filepath.Join(root, ".git", "info", "exclude")
	first, err := os.ReadFile(exclude)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{".agents/hooks.json", ".agents/hooks.json*", ".claude/settings.local.json", ".claude/settings.local.json*", ".codex/hooks.json", ".codex/hooks.json*"} {
		if !strings.Contains(string(first), line+"\n") {
			t.Fatalf("missing exclude line %q: %s", line, first)
		}
	}
	if _, err := Apply(context.Background(), Options{RepoRoot: root, Hosts: []string{"agy"}}); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(exclude)
	if !bytes.Equal(first, second) {
		t.Fatalf("exclude update was not idempotent: %q != %q", first, second)
	}
}

func TestHookBackupMetadataFailureDoesNotReplaceConfig(t *testing.T) {
	dir := t.TempDir()
	// Darwin and Linux allow 255 bytes per filename. The backup fits, its metadata does not.
	target := filepath.Join(dir, strings.Repeat("a", 225))
	original := []byte("original\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := writeWithDriftLockAndBackup(target, true, original, sha256Hex(original), []byte("replacement\n"), nil)
	if !errors.Is(err, syscall.ENAMETOOLONG) || !strings.Contains(err.Error(), ".meta.json") {
		t.Fatalf("unexpected backup error: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("original changed after backup metadata failure: %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("backup or temporary file leaked: %v, %v", entries, err)
	}
}

func TestLefthookManagedRemovalPreservesConcurrentDrift(t *testing.T) {
	root := initIsolatedGitTestRepo(t)
	if err := os.WriteFile(filepath.Join(root, "lefthook.yml"), []byte("pre-commit: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "lefthook-local.yml")
	if err := os.WriteFile(target, []byte(lefthookLocalContent), 0600); err != nil {
		t.Fatal(err)
	}
	foreign := []byte(lefthookLocalContent + "# concurrent user hook\n")
	_, err := Apply(context.Background(), Options{RepoRoot: root, Hosts: []string{"git"}, Mode: ModeUninstall, Trust: TrustPolicy{AllowLefthookLocal: true}, BeforeWriteHook: func(path string) {
		if path != target {
			t.Fatalf("wrong target: %s", path)
		}
		if err := os.WriteFile(path, foreign, 0600); err != nil {
			t.Fatal(err)
		}
	}})
	if !errors.Is(err, ErrConcurrentDrift) {
		t.Fatalf("uninstall missed drift: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != string(foreign) {
		t.Fatalf("concurrent config lost: %s %v", got, err)
	}
}

func TestInstallHooksAbortsOnConcurrentDrift(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, ".agents", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("{\"third_party\": {\"enabled\": true}}\n")
	_, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"agy"}, BeforeWriteHook: func(path string) {
		if path != target {
			t.Fatalf("unexpected target %s", path)
		}
		if err := os.WriteFile(path, foreign, 0600); err != nil {
			t.Fatal(err)
		}
	}})
	if !errors.Is(err, ErrConcurrentDrift) {
		t.Fatalf("drift error=%v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != string(foreign) {
		t.Fatalf("external edit overwritten: %s %v", got, err)
	}
}

func TestInstallHooksHonorsWriterLock(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, ".agents", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	before := []byte("{}\n")
	if err := os.WriteFile(target, before, 0600); err != nil {
		t.Fatal(err)
	}
	lockPath := WriterLockPath(target)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		f.Close()
		_ = os.Remove(lockPath)
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_, err = Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"agy"}})
	if err == nil {
		t.Fatal("installer wrote through an active writer lock")
	}
	got, readErr := os.ReadFile(target)
	if readErr != nil || string(got) != string(before) {
		t.Fatalf("locked file changed: %s %v", got, readErr)
	}
}

func TestInstallHooksGlobalBlockedBeforePilotGate(t *testing.T) {
	_, err := Apply(context.Background(), Options{RepoRoot: t.TempDir(), Scope: "global", Hosts: []string{"agy"}})
	if !errors.Is(err, ErrGlobalScopeBlocked) {
		t.Fatalf("global allowed: %v", err)
	}
}

func TestProjectRestorePreservesScopeAndOriginalConfig(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, ".agents", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	original := []byte("{\"third_party\": {\"enabled\": true}}\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	results, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"agy"}})
	if err != nil || len(results) != 1 || results[0].BackupPath == "" {
		t.Fatalf("install: %+v %v", results, err)
	}
	backup := results[0].BackupPath
	_, err = Apply(context.Background(), Options{RepoRoot: root, Scope: "global", RestorePath: backup})
	if !errors.Is(err, ErrGlobalScopeBlocked) {
		t.Fatalf("restore ran before global scope check: %v", err)
	}
	_, err = Apply(context.Background(), Options{RepoRoot: root, Scope: "project", RestorePath: backup})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != string(original) {
		t.Fatalf("valid restore damaged original config: %s %v", got, err)
	}
}

func TestCodexInstallAppendOnlyPreservesThirdPartyTrustKeysAndMigratesLock(t *testing.T) {
	root := t.TempDir()
	codexDir := filepath.Join(root, ".codex")
	target := filepath.Join(codexDir, "hooks.json")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Pre-existing third-party hook (simulating persona-node at positional key :0:0).
	preExisting := `{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "persona-node codex-hook --event UserPromptSubmit",
            "timeout": 5
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "persona-node codex-hook --event Stop",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
`
	if err := os.WriteFile(target, []byte(preExisting), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run must not mutate target or leave any .yct-lock in project dirs.
	dryRes, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}, Execution: ExecDryRun})
	if err != nil || len(dryRes) != 1 || dryRes[0].Action != "dry_run" {
		t.Fatalf("codex dry-run failed: %+v err=%v", dryRes, err)
	}
	afterDry, _ := os.ReadFile(target)
	if string(afterDry) != preExisting {
		t.Fatalf("dry-run modified .codex/hooks.json")
	}

	// 2. Real install must APPEND strictly at tail, keeping persona-node at group index 0 (:0:0)!
	res, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}})
	if err != nil || len(res) != 1 || res[0].Action != "installed" {
		t.Fatalf("codex install failed: %+v err=%v", res, err)
	}
	if res[0].BackupPath == "" {
		t.Fatalf("expected backup path on pre-existing .codex/hooks.json")
	}

	// Verify zero .yct-lock file inside .codex/, .claude/, .agents/!
	for _, sub := range []string{".codex", ".claude", ".agents"} {
		matches, _ := filepath.Glob(filepath.Join(root, sub, "*.yct-lock"))
		if len(matches) > 0 {
			t.Fatalf("found stray .yct-lock inside project directory %s: %v", sub, matches)
		}
	}
	if strings.HasPrefix(WriterLockPath(target), root) {
		t.Fatalf("WriterLockPath must reside outside project repo: %s", WriterLockPath(target))
	}

	rawInstalled, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawInstalled), "--dangerously-bypass-hook-trust") {
		t.Fatalf("installer MUST NEVER inject --dangerously-bypass-hook-trust")
	}
	var doc map[string]any
	if err := json.Unmarshal(rawInstalled, &doc); err != nil {
		t.Fatal(err)
	}
	hooksObj := doc["hooks"].(map[string]any)
	for _, ev := range []string{"UserPromptSubmit", "Stop"} {
		groups := hooksObj[ev].([]any)
		if len(groups) != 2 {
			t.Fatalf("expected 2 groups (third-party :0 + managed :1) for %s, got %d", ev, len(groups))
		}
		// Group 0 MUST remain persona-node unchanged!
		g0 := groups[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
		if !strings.Contains(g0["command"].(string), "persona-node codex-hook") {
			t.Fatalf("Spike S-2 VIOLATION: group 0 shifted for %s: %+v", ev, g0)
		}
		// Group 1 MUST be yct-developer managed!
		g1 := groups[1].(map[string]any)["hooks"].([]any)[0].(map[string]any)
		if !strings.Contains(g1["command"].(string), ManagedMarker) {
			t.Fatalf("expected managed handler at tail index 1 for %s: %+v", ev, g1)
		}
	}
	for _, ev := range []string{"SessionStart", "PreToolUse", "PostToolUse"} {
		groups, ok := hooksObj[ev].([]any)
		if !ok || len(groups) != 1 {
			t.Fatalf("expected managed group for %s, got %v", ev, hooksObj[ev])
		}
	}

	// 3. Re-install must be idempotent (still exactly 2 groups on UserPromptSubmit/Stop, :0 untouched).
	res2, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}})
	if err != nil || len(res2) != 1 || res2[0].Action != "installed" {
		t.Fatalf("idempotent codex reinstall failed: %+v err=%v", res2, err)
	}
	rawReinstalled, _ := os.ReadFile(target)
	var doc2 map[string]any
	_ = json.Unmarshal(rawReinstalled, &doc2)
	if len(doc2["hooks"].(map[string]any)["UserPromptSubmit"].([]any)) != 2 {
		t.Fatalf("reinstall duplicated groups: %s", rawReinstalled)
	}

	// 4. Status reports codex_installed=true and honest native-vs-wrap note.
	stRep, err := Status(context.Background(), Options{RepoRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	if !stRep.CodexInstalled || stRep.CodexConfigPath != target || !stRep.CodexContract.Phase2AdapterEnabled || !strings.Contains(stRep.CodexNativeHookNote, "wrap codex") {
		t.Fatalf("unexpected codex status report: %+v", stRep)
	}

	// 5. Uninstall removes ONLY tail managed groups while preserving persona-node at :0:0!
	unRes, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}, Mode: ModeUninstall})
	if err != nil || len(unRes) != 1 || unRes[0].Action != "uninstalled" {
		t.Fatalf("codex uninstall failed: %+v err=%v", unRes, err)
	}
	rawAfterUninstall, _ := os.ReadFile(target)
	if strings.Contains(string(rawAfterUninstall), ManagedMarker) {
		t.Fatalf("managed markers remained after uninstall: %s", rawAfterUninstall)
	}
	var doc3 map[string]any
	_ = json.Unmarshal(rawAfterUninstall, &doc3)
	g0After := doc3["hooks"].(map[string]any)["UserPromptSubmit"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	if !strings.Contains(g0After["command"].(string), "persona-node codex-hook") {
		t.Fatalf("uninstall corrupted persona-node at :0:0: %+v", g0After)
	}

	// 6. Trust-shift protection: if a third-party group appears AFTER a managed group,
	//    both install and uninstall MUST refuse with ErrCodexTrustShiftRisk!
	riskyDoc := `{
  "hooks": {
    "UserPromptSubmit": [
      {"hooks": [{"type": "command", "command": "yct-developer event --host codex --event UserPromptSubmit --managed-by yct-developer", "timeout": 5}]},
      {"hooks": [{"type": "command", "command": "third-party-after-managed", "timeout": 5}]}
    ]
  }
}
`
	if err := os.WriteFile(target, []byte(riskyDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}, Mode: ModeUninstall}); !errors.Is(err, ErrCodexTrustShiftRisk) {
		t.Fatalf("expected ErrCodexTrustShiftRisk on risky uninstall, got %v", err)
	}
	if _, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"codex"}}); !errors.Is(err, ErrCodexTrustShiftRisk) {
		t.Fatalf("expected ErrCodexTrustShiftRisk on risky install, got %v", err)
	}
}

func TestInstallHooksLeavesNoYctLockInsideProjectDirs(t *testing.T) {
	root := t.TempDir()
	_, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{"agy", "claude", "codex"}})
	if err != nil {
		t.Fatalf("install agy,claude,codex failed: %v", err)
	}
	err = filepath.Walk(root, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.HasSuffix(info.Name(), ".yct-lock") {
			t.Errorf("stray .yct-lock left inside workspace: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInstallHooksStrictIdempotencyNoRewriteNoExtraBackup(t *testing.T) {
	root := t.TempDir()

	// Seed pre-existing configs with third-party entries for all three hosts so first install creates 1 backup + 1 meta.
	seeds := []struct {
		host    string
		relPath string
		content string
	}{
		{
			host:    "codex",
			relPath: filepath.Join(".codex", "hooks.json"),
			content: `{"hooks":{"UserPromptSubmit":[{"hooks":[{"type":"command","command":"third-party-codex","timeout":5}]}]}}` + "\n",
		},
		{
			host:    "claude",
			relPath: filepath.Join(".claude", "settings.local.json"),
			content: `{"env":{"KEEP_ME":"1"},"hooks":{"Stop":[{"hooks":[{"type":"command","command":"third-party-claude"}]}]}}` + "\n",
		},
		{
			host:    "agy",
			relPath: filepath.Join(".agents", "hooks.json"),
			content: `{"third_party":{"enabled":true}}` + "\n",
		},
	}

	countArtifacts := func(dir string) (baks int, metas int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if strings.Contains(name, ".yct-bak.") && strings.HasSuffix(name, ".meta.json") {
				metas++
			} else if strings.Contains(name, ".yct-bak.") {
				baks++
			}
		}
		return baks, metas
	}

	for _, tc := range seeds {
		t.Run(tc.host, func(t *testing.T) {
			target := filepath.Join(root, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			// First install: writes target and creates exactly 1 backup + 1 meta.
			res1, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{tc.host}})
			if err != nil || len(res1) != 1 || res1[0].Action != "installed" || res1[0].BackupPath == "" {
				t.Fatalf("%s first install failed: %+v err=%v", tc.host, res1, err)
			}
			baks1, metas1 := countArtifacts(filepath.Dir(target))
			if baks1 != 1 || metas1 != 1 {
				t.Fatalf("%s expected 1 backup + 1 meta after first install, got baks=%d metas=%d", tc.host, baks1, metas1)
			}

			info1, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			st1, ok := info1.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatalf("expected *syscall.Stat_t")
			}
			bytes1, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}

			// Wait briefly so any unintended rewrite would advance mtime.
			time.Sleep(15 * time.Millisecond)

			// Second install: strictly idempotent — zero rewrite, identical inode/mtime/bytes, zero extra backups/metas.
			res2, err := Apply(context.Background(), Options{RepoRoot: root, Scope: "project", Hosts: []string{tc.host}})
			if err != nil || len(res2) != 1 {
				t.Fatalf("%s second install failed: %+v err=%v", tc.host, res2, err)
			}
			if res2[0].Action != "installed" || res2[0].Detail != "already up to date (unchanged)" || res2[0].BackupPath != "" {
				t.Fatalf("%s unexpected second install result: %+v", tc.host, res2[0])
			}

			info2, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			st2, ok := info2.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatalf("expected *syscall.Stat_t")
			}
			bytes2, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if st2.Ino != st1.Ino {
				t.Fatalf("%s repeat install changed inode: %d -> %d", tc.host, st1.Ino, st2.Ino)
			}
			if !info2.ModTime().Equal(info1.ModTime()) {
				t.Fatalf("%s repeat install changed mtime: %v -> %v", tc.host, info1.ModTime(), info2.ModTime())
			}
			if !bytes.Equal(bytes2, bytes1) {
				t.Fatalf("%s repeat install changed bytes", tc.host)
			}
			baks2, metas2 := countArtifacts(filepath.Dir(target))
			if baks2 != baks1 || metas2 != metas1 {
				t.Fatalf("%s repeat install created extra backup/meta files: baks %d->%d, metas %d->%d", tc.host, baks1, baks2, metas1, metas2)
			}
		})
	}
}

func TestUninstallOriginalJSONRoundTrip(t *testing.T) {
	isolateGitConfig(t)
	for _, host := range []string{"codex", "claude", "agy"} {
		for _, pretty := range []bool{false, true} {
			name := host + "/compact"
			if pretty {
				name = host + "/pretty"
			}
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				target := filepath.Join(root, ".agents", "hooks.json")
				if host == "claude" {
					target = filepath.Join(root, ".claude", "settings.local.json")
				}
				if host == "codex" {
					target = filepath.Join(root, ".codex", "hooks.json")
				}
				original := []byte(`{"large":900719925474099312345,"custom":[],"hooks":{"Foreign":[],"PostToolUse":[{"matcher":"third","hooks":[],"extra":{}},{"matcher":"third","hooks":[{"type":"command","command":"echo third"}]}]}}`)
				if pretty {
					var doc map[string]any
					if err := decodeHookObject(original, &doc); err != nil {
						t.Fatal(err)
					}
					var err error
					original, err = marshalPrettyJSON(doc)
					if err != nil {
						t.Fatal(err)
					}
				}
				if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, original, 0600); err != nil {
					t.Fatal(err)
				}
				apply := func(uninstall, dry bool) (HostActionResult, error) {
					mode := ModeInstall
					if uninstall {
						mode = ModeUninstall
					}
					execMode := ExecApply
					if dry {
						execMode = ExecDryRun
					}
					opts := Options{RepoRoot: root, Mode: mode, Execution: execMode}
					switch host {
					case "agy":
						return applyAGYWithContext(context.Background(), opts)
					case "claude":
						return applyClaude(context.Background(), opts)
					default:
						return applyCodex(context.Background(), opts)
					}
				}
				if _, err := apply(false, false); err != nil {
					t.Fatal(err)
				}
				installed, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(target)
				if err != nil {
					t.Fatal(err)
				}
				list, err := os.ReadDir(filepath.Dir(target))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := apply(false, false); err != nil {
					t.Fatal(err)
				}
				again, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				after, err := os.Stat(target)
				if err != nil {
					t.Fatal(err)
				}
				afterList, err := os.ReadDir(filepath.Dir(target))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(installed, again) || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) || len(list) != len(afterList) {
					t.Fatal("second install changed bytes, inode, mtime or inventory")
				}
				for i := range list {
					if list[i].Name() != afterList[i].Name() {
						t.Fatal("second install changed inventory")
					}
				}
				if _, err := apply(true, true); err != nil {
					t.Fatal(err)
				}
				dry, err := os.ReadFile(target)
				if err != nil || !bytes.Equal(dry, installed) {
					t.Fatal("dry-run changed target")
				}
				if _, err := apply(true, false); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, original) || sha256Hex(got) != sha256Hex(original) {
					t.Fatalf("round trip mismatch:\n%s\nwant:\n%s", got, original)
				}
				matches, err := filepath.Glob(filepath.Join(filepath.Dir(target), "*.yct-lock"))
				if err != nil || len(matches) != 0 {
					t.Fatalf("project lock residue: %v %v", matches, err)
				}
			})
		}
	}
}

func TestUninstallEditedJSONPreservesThirdParty(t *testing.T) {
	for _, host := range []string{"codex", "claude", "agy"} {
		t.Run(host, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, ".agents", "hooks.json")
			if host == "codex" {
				target = filepath.Join(root, ".codex", "hooks.json")
			}
			if host == "claude" {
				target = filepath.Join(root, ".claude", "settings.local.json")
			}
			apply := func(uninstall bool) error {
				mode := ModeInstall
				if uninstall {
					mode = ModeUninstall
				}
				opts := Options{RepoRoot: root, Mode: mode}
				var err error
				switch host {
				case "agy":
					_, err = applyAGYWithContext(context.Background(), opts)
				case "claude":
					_, err = applyClaude(context.Background(), opts)
				case "codex":
					_, err = applyCodex(context.Background(), opts)
				}
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte(`{"keep":"original"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := apply(false); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := decodeHookObject(raw, &doc); err != nil {
				t.Fatal(err)
			}
			doc["keep"] = "edited"
			doc["large"] = json.Number("900719925474099312345")
			groups := []any{map[string]any{"hooks": []any{}, "extra": "first"}, map[string]any{"hooks": []any{map[string]any{"command": "echo third"}}, "extra": "second"}}
			hooksObj, ok := doc["hooks"].(map[string]any)
			if !ok {
				hooksObj = map[string]any{}
				doc["hooks"] = hooksObj
			}
			hooksObj["Foreign"] = groups
			raw, err = marshalPrettyJSON(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := apply(true); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			var after map[string]any
			if err := decodeHookObject(got, &after); err != nil {
				t.Fatal(err)
			}
			if after["keep"] != "edited" || after["large"] != json.Number("900719925474099312345") {
				t.Fatalf("manual edits overwritten: %s", got)
			}
			afterHooks := after["hooks"].(map[string]any)
			expected, err := marshalPrettyJSON(groups)
			if err != nil {
				t.Fatal(err)
			}
			actual, err := marshalPrettyJSON(afterHooks["Foreign"])
			if err != nil {
				t.Fatal(err)
			}
			agyManaged, err := isManagedAGYEntry(after[AGYManagedKey])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(expected, actual) || claudeConfigHasManagedHandlers(after) || codexConfigHasManagedHandlers(after) || agyManaged {
				t.Fatalf("third party order/empty values or pruning: %s", got)
			}
		})
	}
}

func TestUninstallBackupSixGates(t *testing.T) {
	for _, failure := range []string{"valid", "post hash", "pre hash", "target", "backup", "semantic", "invalid object", "managed", "symlink meta", "symlink backup", "outside target"} {
		t.Run(failure, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, "hooks.json")
			before := []byte(`{"installed":true}`)
			backupRaw := []byte(`{"keep":9007199254740993}`)
			var pruned map[string]any
			if err := decodeHookObject(backupRaw, &pruned); err != nil {
				t.Fatal(err)
			}
			backup := target + ".yct-bak.20260101T010203.004Z"
			meta := BackupMeta{TargetPath: target, BackupPath: backup, PreInstallSHA256: sha256Hex(backupRaw), PostInstallSHA256: sha256Hex(before)}
			switch failure {
			case "post hash":
				meta.PostInstallSHA256 = ""
			case "pre hash":
				meta.PreInstallSHA256 = "wrong"
			case "target":
				meta.TargetPath = filepath.Join(t.TempDir(), "hooks.json")
			case "backup":
				meta.BackupPath = filepath.Join(t.TempDir(), "backup")
			case "semantic":
				pruned["keep"] = json.Number("2")
			case "invalid object":
				backupRaw = []byte("null")
				meta.PreInstallSHA256 = sha256Hex(backupRaw)
			case "managed":
				pruned[AGYManagedKey] = buildAGYManagedEntry()
				var err error
				backupRaw, err = marshalPrettyJSON(pruned)
				if err != nil {
					t.Fatal(err)
				}
				meta.PreInstallSHA256 = sha256Hex(backupRaw)
			}
			if err := os.WriteFile(target, before, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(backup, backupRaw, 0600); err != nil {
				t.Fatal(err)
			}
			metaRaw, err := json.Marshal(meta)
			if err != nil {
				t.Fatal(err)
			}
			if failure == "symlink meta" || failure == "symlink backup" {
				outside := filepath.Join(t.TempDir(), "entry")
				if failure == "symlink meta" {
					if err := os.WriteFile(outside, metaRaw, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, backup+".meta.json"); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Rename(backup, outside); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, backup); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(backup+".meta.json", metaRaw, 0600); err != nil {
						t.Fatal(err)
					}
				}
			} else if err := os.WriteFile(backup+".meta.json", metaRaw, 0600); err != nil {
				t.Fatal(err)
			}
			allowedRoot := root
			if failure == "outside target" {
				allowedRoot = t.TempDir()
			}
			got, err := uninstallJSONBytes(allowedRoot, target, sha256Hex(before), pruned, "agy")
			if err != nil {
				t.Fatal(err)
			}
			want := backupRaw
			if failure != "valid" {
				want, err = marshalPrettyJSON(pruned)
				if err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("gate %s: %s want %s", failure, got, want)
			}
		})
	}
}

func TestUninstallBackupLatestAndHostGuards(t *testing.T) {
	for _, host := range []string{"agy", "claude", "codex"} {
		t.Run(host, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, "hooks.json")
			before := []byte(`{"installed":true}`)
			if err := os.WriteFile(target, before, 0600); err != nil {
				t.Fatal(err)
			}
			save := func(stamp string, raw []byte) {
				t.Helper()
				backup := target + ".yct-bak." + stamp
				meta := BackupMeta{TargetPath: target, BackupPath: backup, PreInstallSHA256: sha256Hex(raw), PostInstallSHA256: sha256Hex(before)}
				if err := os.WriteFile(backup, raw, 0600); err != nil {
					t.Fatal(err)
				}
				metaRaw, err := json.Marshal(meta)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(backup+".meta.json", metaRaw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			old, latest := []byte("{\"keep\":[]}\n"), []byte("{ \"keep\": [] }\n")
			save("20260101T000000.000Z", old)
			save("20260102T000000.000Z", latest)
			var doc map[string]any
			if err := decodeHookObject(latest, &doc); err != nil {
				t.Fatal(err)
			}
			got, err := uninstallJSONBytes(root, target, sha256Hex(before), doc, host)
			if err != nil || !bytes.Equal(got, latest) {
				t.Fatalf("newest valid backup not selected: %s %v", got, err)
			}
			// 空容器和 null 不能通过深等门禁。
			doc["keep"] = nil
			got, err = uninstallJSONBytes(root, target, sha256Hex(before), doc, host)
			if err != nil || bytes.Equal(got, latest) || !bytes.Contains(got, []byte("null")) {
				t.Fatalf("empty container gate relaxed: %s %v", got, err)
			}
			switch host {
			case "agy":
				doc = map[string]any{AGYManagedKey: buildAGYManagedEntry()}
			case "claude":
				doc = map[string]any{"hooks": map[string]any{"PostToolUse": []any{buildClaudeManagedGroup(claudeManagedEvents()[3])}}}
			case "codex":
				doc = map[string]any{"hooks": map[string]any{"PostToolUse": []any{buildCodexManagedGroup(codexManagedEvents()[3])}}}
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			// 两边均解码，确保深等成立，仅由宿主管理条目门禁拒绝。
			if err := decodeHookObject(raw, &doc); err != nil {
				t.Fatal(err)
			}
			save("20260103T000000.000Z", raw)
			got, err = uninstallJSONBytes(root, target, sha256Hex(before), doc, host)
			want, marshalErr := marshalPrettyJSON(doc)
			if err != nil || marshalErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("managed backup accepted: %s %v", got, err)
			}
		})
	}
}

func TestCreateHookBackupSameMillisecondMonotonic(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, ".codex", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := []byte(`{"hooks":{}}` + "\n")
	next := []byte(`{"hooks":{"PreToolUse":[]}}` + "\n")
	seen := make(map[string]bool)
	var prev string
	for i := 0; i < 10; i++ {
		bak, meta, err := createHookBackupWithMeta(driftLockWriteRequest{
			target:         target,
			existed:        true,
			origBytes:      orig,
			beforeSHA:      sha256Hex(orig),
			newBytes:       next,
			mode:           0o600,
			backupOriginal: true,
		})
		if err != nil {
			t.Fatalf("backup %d failed: %v", i, err)
		}
		if bak == "" || meta == "" || seen[bak] {
			t.Fatalf("backup %d not unique: bak=%q meta=%q", i, bak, meta)
		}
		if prev != "" && bak <= prev {
			t.Fatalf("backup %d not monotonically ordered: %q <= %q", i, bak, prev)
		}
		stamp := strings.TrimPrefix(filepath.Base(bak), filepath.Base(target)+".yct-bak.")
		if _, err := time.Parse("20060102T150405.000Z", stamp); err != nil {
			t.Fatalf("backup %d timestamp %q invalid: %v", i, stamp, err)
		}
		seen[bak] = true
		prev = bak
	}
}

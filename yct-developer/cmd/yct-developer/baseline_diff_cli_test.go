package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/stages"
)

func initCLIGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := t.TempDir()
	for rel, src := range files {
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitRun := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	gitRun("init")
	gitRun("add", ".")
	gitRun("commit", "-m", "baseline")
	return repo
}

func TestCLIHookSQLOutOfHunkAndPostFailOnNewOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("YCT_DEV_STATE_DIR", t.TempDir())
	bin := buildCLIBinary(t, captureGoCacheEnv(t))

	baseSQL := strings.Join([]string{
		"CREATE TABLE orders (id INT PRIMARY KEY, user_id INT, ext_id TEXT, note TEXT);",
		"CREATE INDEX idx_orders_uid ON orders(user_id);",
		"CREATE UNIQUE INDEX idx_orders_ext ON orders(ext_id);",
		"INSERT INTO orders(id, user_id, ext_id, note) VALUES (1, 10, 'e1', 'ok')",
		"ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note;",
		"",
		"CREATE OR REPLACE FUNCTION fn_1() RETURNS INT AS $$ BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;",
		"CREATE OR REPLACE FUNCTION fn_2() RETURNS INT AS $$ BEGIN RETURN 2; END; $$ LANGUAGE plpgsql;",
		"CREATE OR REPLACE FUNCTION fn_3() RETURNS INT AS $$ BEGIN RETURN 3; END; $$ LANGUAGE plpgsql;",
		"CREATE OR REPLACE FUNCTION fn_4() RETURNS INT AS $$ BEGIN RETURN 4; END; $$ LANGUAGE plpgsql;",
		"CREATE OR REPLACE FUNCTION fn_5() RETURNS INT AS $$ BEGIN RETURN 5; END; $$ LANGUAGE plpgsql;",
		"CREATE OR REPLACE FUNCTION fn_6() RETURNS INT AS $$ BEGIN RETURN 6; END; $$ LANGUAGE plpgsql;",
	}, "\n") + "\n"

	repo := initCLIGitRepo(t, map[string]string{
		"go.mod": "module example.com/clibasediff\n\ngo 1.25.0\n",
		"legacy/debt.go": `package legacy
import (
	"errors"
	"net/http"
)
func fail() error { return errors.New("boom") }
func Run() {
	_ = fail()
	_, _ = http.Get("https://example.com")
}
`,
		"legacy/debt_test.go":      "package legacy\nimport \"testing\"\nfunc TestRun(t *testing.T) {}\n",
		"migrations/001_funcs.sql": baseSQL,
		"app/ok.go":                "package app\nfunc Add(a, b int) int { return a + b }\n",
		"app/ok_test.go":           "package app\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n",
	})

	cleanEnv := append(os.Environ(), "CI=", "GITHUB_ACTIONS=", "GITLAB_CI=", "HOME="+t.TempDir(), "YCT_DEV_STATE_DIR="+t.TempDir())

	runCmd := func(stdin string, args ...string) (int, []byte, []byte) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Env = cleanEnv
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, []byte(stdout.String()), []byte(stderr.String())
	}

	// (i) hook editing 6 SQL functions with 3 pre-existing out-of-hunk index/upsert violations -> exit 0, zero blocks leaked.
	editedSQL := baseSQL
	for _, oldRet := range []struct{ old, repl string }{
		{"RETURN 1;", "RETURN 11;"},
		{"RETURN 2;", "RETURN 12;"},
		{"RETURN 3;", "RETURN 13;"},
		{"RETURN 4;", "RETURN 14;"},
		{"RETURN 5;", "RETURN 15;"},
		{"RETURN 6;", "RETURN 16;"},
	} {
		editedSQL = strings.Replace(editedSQL, oldRet.old, oldRet.repl, 1)
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Write",
		"tool_input": map[string]any{
			"file_path": "migrations/001_funcs.sql",
			"content":   editedSQL,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hookCode, hookOut, hookErr := runCmd(string(payloadBytes), "hook", "--root", repo, "--file", "migrations/001_funcs.sql", "--json")
	if hookCode != 0 || strings.Contains(string(hookErr), "BLOCK ") {
		t.Fatalf("expected hook exit 0 with zero BLOCK output, got code=%d stderr=%s stdout=%s", hookCode, hookErr, hookOut)
	}
	var hookRep stages.GateReport
	if err := json.Unmarshal(hookOut, &hookRep); err != nil {
		t.Fatalf("parse hook json: %v\n%s", err, hookOut)
	}
	if hookRep.Counts.Block != 0 {
		t.Fatalf("expected 0 blocks in hook report, got %+v", hookRep.Counts)
	}

	// (iii-a) Legacy `post --audit --strict` without `--fail-on-new-only` still exits 2.
	legacyCode, _, _ := runCmd("", "post", "--root", repo, "--audit", "--strict", "--skip-exec", "--json")
	if legacyCode != 2 {
		t.Fatalf("expected legacy `post --audit --strict` to exit 2, got %d", legacyCode)
	}

	// (iii-b) Clean edit + `post --audit --strict --fail-on-new-only` reports baseline debt and exits 0.
	if err := os.WriteFile(filepath.Join(repo, "app/ok.go"), []byte("package app\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passCode, passOut, passErr := runCmd("", "post", "--root", repo, "--audit", "--strict", "--fail-on-new-only", "--skip-exec", "--json")
	if passCode != 0 {
		t.Fatalf("expected `post --audit --strict --fail-on-new-only` with 0 diff issues to exit 0, got code=%d stderr=%s stdout=%s", passCode, passErr, passOut)
	}
	var passRep stages.GateReport
	if err := json.Unmarshal(passOut, &passRep); err != nil {
		t.Fatalf("parse pass json: %v\n%s", err, passOut)
	}
	if passRep.BaselineCounts == nil || passRep.BaselineCounts.Total < 4 || passRep.AddedCounts == nil || passRep.AddedCounts.Total != 0 {
		t.Fatalf("expected baseline_counts>=4 and added_counts==0, got baseline=%+v added=%+v", passRep.BaselineCounts, passRep.AddedCounts)
	}

	// Also verify `review --audit --strict --fail-on-new-only` exits 0 on the same clean diff.
	revPassCode, revPassOut, revPassErr := runCmd("", "review", "--root", repo, "--audit", "--strict", "--fail-on-new-only", "--json")
	if revPassCode != 0 {
		t.Fatalf("expected `review --audit --strict --fail-on-new-only` to exit 0, got code=%d stderr=%s stdout=%s", revPassCode, revPassErr, revPassOut)
	}

	// (iii-c) Adding a regression in diff makes both `post` and `review` exit 2 with added_counts > 0.
	if err := os.WriteFile(filepath.Join(repo, "app/ok.go"), []byte("package app\nimport \"net/http\"\nfunc Fetch() (*http.Response, error) { return http.Get(\"https://example.com\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regCode, regOut, _ := runCmd("", "post", "--root", repo, "--audit", "--strict", "--fail-on-new-only", "--skip-exec", "--json")
	if regCode != 2 {
		t.Fatalf("expected `post --audit --strict --fail-on-new-only` with regression to exit 2, got code=%d stdout=%s", regCode, regOut)
	}
	var regRep stages.GateReport
	if err := json.Unmarshal(regOut, &regRep); err != nil {
		t.Fatalf("parse regression json: %v\n%s", err, regOut)
	}
	if regRep.BaselineCounts == nil || regRep.BaselineCounts.Total < 4 || regRep.AddedCounts == nil || regRep.AddedCounts.Total == 0 {
		t.Fatalf("expected baseline>=4 and added>=1 on regression, got baseline=%+v added=%+v", regRep.BaselineCounts, regRep.AddedCounts)
	}

	revRegCode, _, _ := runCmd("", "review", "--root", repo, "--audit", "--strict", "--fail-on-new-only", "--json")
	if revRegCode != 2 {
		t.Fatalf("expected `review --audit --strict --fail-on-new-only` with regression to exit 2, got code=%d", revRegCode)
	}
}

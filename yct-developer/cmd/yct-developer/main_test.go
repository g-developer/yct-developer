package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var sharedCLIBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "yct-cli-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdir temp for CLI test binary: %v\n", err)
		os.Exit(1)
	}
	bin := filepath.Join(dir, "yct-developer")
	cmd := exec.Command("go", "build", "-p=2", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "GOMAXPROCS=2")
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintf(os.Stderr, "build yct-developer failed: %v\n%s", err, string(out))
		os.Exit(1)
	}
	sharedCLIBin = bin
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func captureGoCacheEnv(t *testing.T) []string {
	t.Helper()
	var extra []string
	for _, key := range []string{"GOMODCACHE", "GOCACHE", "GOPATH"} {
		if val := strings.TrimSpace(os.Getenv(key)); val != "" {
			extra = append(extra, key+"="+val)
			continue
		}
		out, err := exec.Command("go", "env", key).Output()
		if err == nil {
			if val := strings.TrimSpace(string(out)); val != "" {
				extra = append(extra, key+"="+val)
			}
		}
	}
	return extra
}

func buildCLIBinary(t *testing.T, _ []string) string {
	t.Helper()
	if sharedCLIBin == "" {
		t.Fatal("shared CLI binary not built")
	}
	return sharedCLIBin
}

func TestCLIEndToEndCommands(t *testing.T) {
	// Capture host Go module/build cache paths BEFORE overriding HOME so offline/isolated runs never
	// attempt network module downloads or leave read-only pkg/mod trees inside t.TempDir()!
	cacheEnv := captureGoCacheEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := buildCLIBinary(t, cacheEnv)

	// 1. version
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "yct-developer ") || !strings.Contains(string(out), "top_k=10") {
		t.Fatalf("version failed: err=%v out=%s", err, string(out))
	}

	// 2. init + policy validate in isolated temp repo
	repo := t.TempDir()
	if out, err := exec.Command(bin, "init", "--root", repo).CombinedOutput(); err != nil {
		t.Fatalf("init failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(bin, "policy", "validate", "--root", repo).CombinedOutput(); err != nil {
		t.Fatalf("policy validate failed: %v\n%s", err, string(out))
	}

	// 3. hook with partial Edit old_string/new_string reconstructs post-edit syntax error -> exit 2
	target := filepath.Join(repo, "main.go")
	if err := os.WriteFile(target, []byte("package main\nfunc ok() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hookCmd := exec.Command(bin, "hook", "--root", repo, "--session", "cli-test", "--json")
	hookCmd.Stdin = strings.NewReader(`{"session_id":"cli-test","tool_name":"Edit","tool_input":{"file_path":"main.go","old_string":"func ok() int { return 1 }","new_string":"func broken( {"}}`)
	var hookBuf bytes.Buffer
	hookCmd.Stdout = &hookBuf
	hookCmd.Stderr = &hookBuf
	err = hookCmd.Run()
	if err == nil || !strings.Contains(hookBuf.String(), "parse_or_io_error") {
		t.Fatalf("expected hook Edit simulation to block broken code, err=%v out=%s", err, hookBuf.String())
	}

	// 4. post with nonexistent --base -> exit 2
	_ = exec.Command("git", "-C", repo, "init").Run()
	postCmd := exec.Command(bin, "post", "--root", repo, "--base", "bad_ref_xyz", "--skip-exec", "--json")
	outPost, postErr := postCmd.CombinedOutput()
	if postErr == nil || !strings.Contains(string(outPost), "git_scope_error") {
		t.Fatalf("expected post bad --base to emit git_scope_error, err=%v out=%s", postErr, string(outPost))
	}

	// 5. hook fail-closed coverage: empty Write, MultiEdit syntax break, Bash mutation, malformed JSON + stderr reason
	for _, tc := range []struct {
		name  string
		stdin string
		want  string
	}{
		{"empty_write", `{"tool_name":"Write","tool_input":{"file_path":"empty.go","content":""}}`, "blocked"},
		{"multiedit_syntax", `{"tool_name":"MultiEdit","tool_input":{"file_path":"main.go","edits":[{"old_string":"return 1","new_string":"return ("}]}}`, "parse_or_io_error"},
		{"unmatched_edit", `{"tool_name":"Edit","tool_input":{"file_path":"main.go","old_string":"DOES_NOT_EXIST","new_string":"x"}}`, "parse_or_io_error"},
		{"bash_mutation", `{"tool_name":"Bash","tool_input":{"command":"cat > main.go <<EOF\nbroken\nEOF"}}`, "hook"},
		{"malformed_json", `{"tool_name":`, "failed"},
	} {
		hc := exec.Command(bin, "hook", "--root", repo, "--session", "cli-fc")
		hc.Stdin = strings.NewReader(tc.stdin)
		var outBuf, errBuf bytes.Buffer
		hc.Stdout = &outBuf
		hc.Stderr = &errBuf
		hErr := hc.Run()
		if hErr == nil {
			t.Fatalf("%s: expected non-zero exit code on fail-closed hook, stdout=%s stderr=%s", tc.name, outBuf.String(), errBuf.String())
		}
		if errBuf.Len() == 0 && !strings.Contains(strings.ToLower(outBuf.String()+errBuf.String()), tc.want) {
			t.Fatalf("%s: expected stderr reason containing %q, stdout=%q stderr=%q", tc.name, tc.want, outBuf.String(), errBuf.String())
		}
	}

	// 6. Codex CLI bypass hardening checks:
	// 6a. `pre` without --plan -> exit 2
	preNoPlan := exec.Command(bin, "pre", "--root", repo, "--json")
	var preErr error
	if out, err := preNoPlan.CombinedOutput(); err == nil {
		t.Fatalf("expected pre without --plan to exit non-zero, out=%s", string(out))
	} else if preErr = err; preNoPlan.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected pre without --plan exit code 2, got %d (%v)", preNoPlan.ProcessState.ExitCode(), preErr)
	}

	// 6b. `--file` basename collision mismatch (`other.go` vs `internal/a/other.go`) -> exit 2
	_ = os.MkdirAll(filepath.Join(repo, "internal", "a"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "internal", "a", "other.go"), []byte("package a\nfunc F() {}\n"), 0o644)
	collideCmd := exec.Command(bin, "hook", "--root", repo, "--file", "other.go")
	collideCmd.Stdin = strings.NewReader(`{"tool_name":"Write","tool_input":{"file_path":"internal/a/other.go","content":"package a\nfunc F() {}\n"}}`)
	if out, err := collideCmd.CombinedOutput(); err == nil || collideCmd.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected basename mismatch on --file to exit 2, err=%v code=%d out=%s", err, collideCmd.ProcessState.ExitCode(), string(out))
	}

	// 6c. Nested sh -c bash file writer -> exit 2
	shCmd := exec.Command(bin, "hook", "--root", repo)
	shCmd.Stdin = strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"sh -c 'printf ok > foo.go'"}}`)
	if out, err := shCmd.CombinedOutput(); err == nil || shCmd.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected nested sh -c writer to exit 2, err=%v code=%d out=%s", err, shCmd.ProcessState.ExitCode(), string(out))
	}

	// 6d. PostToolUse Write with SQL string concat -> exit 2 (must not self-baseline against written disk file)
	badSQLFile := filepath.Join(repo, "bad_sql.go")
	badSQLSrc := "package main\nimport (\"context\"; \"database/sql\")\nfunc q(ctx context.Context, db *sql.DB, id string) { _, _ = db.QueryContext(ctx, \"SELECT x FROM t WHERE id=\" + id) }\n"
	_ = os.WriteFile(badSQLFile, []byte(badSQLSrc), 0o644)
	_ = exec.Command("git", "-C", repo, "config", "user.email", "t@example.com").Run()
	_ = exec.Command("git", "-C", repo, "config", "user.name", "T").Run()
	_ = exec.Command("git", "-C", repo, "add", "main.go").Run()
	_ = exec.Command("git", "-C", repo, "commit", "-m", "init").Run()
	postToolCmd := exec.Command(bin, "hook", "--root", repo)
	postToolPayload := `{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"bad_sql.go","content":"package main\nimport (\"context\"; \"database/sql\")\nfunc q(ctx context.Context, db *sql.DB, id string) { _, _ = db.QueryContext(ctx, \"SELECT x FROM t WHERE id=\" + id) }\n"}}`
	postToolCmd.Stdin = strings.NewReader(postToolPayload)
	if out, err := postToolCmd.CombinedOutput(); err == nil || postToolCmd.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected PostToolUse SQL concat to exit 2 instead of self-baselining, err=%v code=%d out=%s", err, postToolCmd.ProcessState.ExitCode(), string(out))
	}

	// 7. v2 CLI report transparency: minified JS counted in top-of-report skipped_files without blocking,
	//    and diff-introduced waiver escalates to exit 2 under CI=true auto-strict mode.
	_ = os.MkdirAll(filepath.Join(repo, "web", "static"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "web", "static", "chart.min.js"), []byte(`export default (function(e,t){var f=new Function("return 1");e.innerHTML=t+f();})`), 0o644)
	_ = os.Remove(badSQLFile)
	postMinCmd := exec.Command(bin, "post", "--root", repo, "--skip-exec")
	postMinCmd.Env = append(os.Environ(), "CI=", "GITHUB_ACTIONS=", "GITLAB_CI=")
	outMin, errMin := postMinCmd.CombinedOutput()
	if errMin != nil {
		t.Fatalf("expected minified JS post to pass with exit 0, err=%v out=%s", errMin, string(outMin))
	}
	if !strings.Contains(string(outMin), "skipped_files=1") || !strings.Contains(string(outMin), "minified_or_bundle=1") {
		t.Fatalf("expected report header to display skipped_files=1 (minified_or_bundle=1), got:\n%s", string(outMin))
	}

	// Introducing `// yct:allow` in diff -> exit 0 locally (audit_required), exit 2 under CI=true (block_needs_evidence)!
	_ = os.WriteFile(target, []byte("package main\n// yct:allow http_client_no_timeout reason=legacy\nfunc ok() int { return 1 }\n"), 0o644)
	postLocal := exec.Command(bin, "post", "--root", repo, "--skip-exec")
	postLocal.Env = append(os.Environ(), "CI=", "GITHUB_ACTIONS=", "GITLAB_CI=")
	outLocal, errLocal := postLocal.CombinedOutput()
	if errLocal != nil || !strings.Contains(string(outLocal), "waiver_introduced=1") || !strings.Contains(string(outLocal), "audit_required") {
		t.Fatalf("expected local diff waiver to report audit_required & waiver_introduced=1 with exit 0, err=%v out=%s", errLocal, string(outLocal))
	}
	postCI := exec.Command(bin, "post", "--root", repo, "--skip-exec")
	postCI.Env = append(os.Environ(), "CI=true", "GITHUB_ACTIONS=", "GITLAB_CI=")
	outCI, errCI := postCI.CombinedOutput()
	if errCI == nil || postCI.ProcessState.ExitCode() != 2 || !strings.Contains(string(outCI), "block_needs_evidence") {
		t.Fatalf("expected CI=true auto-strict to escalate unresolved audit_required to block_needs_evidence (exit 2), err=%v code=%d out=%s",
			errCI, postCI.ProcessState.ExitCode(), string(outCI))
	}
}

func TestCLISubcommandHelpVersionEmptyPolicySourcesAndPlanLatestFailClosed(t *testing.T) {
	t.Setenv("YCT_DEV_STATE_DIR", t.TempDir())
	bin := filepath.Join(t.TempDir(), "yct-developer")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// 1. Version must NOT be hardcoded "0.1.0-staged".
	verOut, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("version failed: %v\n%s", err, string(verOut))
	}
	if strings.Contains(string(verOut), "0.1.0-staged") || !strings.Contains(string(verOut), "yct-developer ") {
		t.Fatalf("unexpected version output: %q", string(verOut))
	}

	// 2. All subcommands --help must exit 0.
	for _, sub := range []string{"init", "policy", "pre", "hook", "post", "review", "doctor"} {
		cmd := exec.Command(bin, sub, "--help")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("expected `%s --help` exit 0, got err=%v code=%d out=%s", sub, err, cmd.ProcessState.ExitCode(), string(out))
		}
	}

	// 3. doctor --json with no external policy files must serialize policy_sources as [] (not null).
	repo := t.TempDir()
	docCmd := exec.Command(bin, "doctor", "--root", repo, "--json")
	docCmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "YCT_DEV_STATE_DIR="+t.TempDir())
	docOut, err := docCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("doctor --json failed: %v\n%s", err, string(docOut))
	}
	if strings.Contains(string(docOut), `"policy_sources": null`) || !strings.Contains(string(docOut), `"policy_sources": []`) {
		t.Fatalf("expected empty policy_sources serialized as [], got:\n%s", string(docOut))
	}

	// 4. post --plan latest without a saved plan MUST Fail-Closed (exit 2), while omitted --plan passes in balanced mode.
	gitRun := func(args ...string) {
		c := exec.Command("git", append([]string{"-C", repo}, args...)...)
		c.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	gitRun("init")
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/p1a3cli\n\ngo 1.25\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package main\nfunc OK() int { return 1 }\n"), 0o644)
	gitRun("add", ".")
	gitRun("commit", "-m", "init")

	stateDir := t.TempDir()
	cleanEnv := append(os.Environ(), "CI=", "GITHUB_ACTIONS=", "GITLAB_CI=", "HOME="+t.TempDir(), "YCT_DEV_STATE_DIR="+stateDir)

	postLatest := exec.Command(bin, "post", "--root", repo, "--plan", "latest", "--skip-exec", "--json")
	postLatest.Env = cleanEnv
	outLatest, errLatest := postLatest.CombinedOutput()
	if errLatest == nil || postLatest.ProcessState.ExitCode() != 2 {
		t.Fatalf("expected `post --plan latest` missing plan to fail closed with exit 2, err=%v code=%d out=%s",
			errLatest, postLatest.ProcessState.ExitCode(), string(outLatest))
	}
	if !strings.Contains(string(outLatest), `"policy_sources": []`) {
		t.Fatalf("expected post report empty policy_sources serialized as [], got:\n%s", string(outLatest))
	}

	postOmitted := exec.Command(bin, "post", "--root", repo, "--skip-exec", "--json")
	postOmitted.Env = cleanEnv
	outOmitted, errOmitted := postOmitted.CombinedOutput()
	if errOmitted != nil || postOmitted.ProcessState.ExitCode() != 0 {
		t.Fatalf("expected `post` (omitted --plan, local balanced) to exit 0, err=%v code=%d out=%s",
			errOmitted, postOmitted.ProcessState.ExitCode(), string(outOmitted))
	}

	// 5. review --json without Pre-Flight plan must skip plan_conformance and catch diff issues.
	_ = os.WriteFile(filepath.Join(repo, "bad.go"), []byte("package main\nimport \"net/http\"\nfunc Fetch() (*http.Response, error) { return http.Get(\"https://example.com\") }\n"), 0o644)
	revCmd := exec.Command(bin, "review", "--root", repo, "--base", "HEAD", "--query", "http timeout", "--json")
	revCmd.Env = cleanEnv
	outRev, _ := revCmd.CombinedOutput()
	if !strings.Contains(string(outRev), `"plan_conformance"`) || !strings.Contains(string(outRev), `"skipped"`) {
		t.Fatalf("expected review mode to mark plan_conformance skipped, got:\n%s", string(outRev))
	}
	if !strings.Contains(string(outRev), `http_client_no_timeout`) {
		t.Fatalf("expected review mode to catch http_client_no_timeout, got:\n%s", string(outRev))
	}
}

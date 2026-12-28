package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/fsm"
)

// TestPhase23EndToEndAntiSkipAcrossHostsAndLanguages verifies the full 3-host (Claude, AGY, Codex)
// x 5-family (Go, Java, Python, TypeScript, Infra) anti-skip replay loop, project-level
// `.yct/policy.yaml` enforce mode, `obligations --resolve` round-trip, `install-hooks --hosts codex`
// APPEND-only behavior, and `wrap codex` non-interactive transparent gate.
func TestPhase23EndToEndAntiSkipAcrossHostsAndLanguages(t *testing.T) {
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(repoRoot, "catalog", "cards-v2.snapshot.json")
	if _, err := os.Stat(snapshot); err != nil {
		t.Fatalf("phase2 snapshot missing at %s: %v", snapshot, err)
	}

	initGitRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
				"GIT_AUTHOR_NAME=e2e", "GIT_AUTHOR_EMAIL=e2e@example.com",
				"GIT_COMMITTER_NAME=e2e", "GIT_COMMITTER_EMAIL=e2e@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		runGit("init", "--quiet")
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# e2e\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, ".yct"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".yct", "policy.yaml"), []byte("runtime:\n  stop_mode: enforce\n  max_stop_continuations: 3\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "README.md", ".yct/policy.yaml")
		runGit("commit", "--quiet", "-m", "seed")
		return dir
	}

	runCLI := func(t *testing.T, stdin []byte, wantExit int, args ...string) ([]byte, []byte) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		if code != wantExit {
			t.Fatalf("cmd=%v exit=%d want=%d\nstdout=%s\nstderr=%s", args, code, wantExit, out.String(), stderr.String())
		}
		return out.Bytes(), stderr.Bytes()
	}

	// Matrix: 3 hosts (claude, agy, codex) x 5 language/infra families (Go, Java, Python, TS, Infra).
	langFixtures := []struct {
		lang       string
		relPath    string
		code       string
		quoteLine  int
		quoteText  string
		fixCode    string
		expectTier string // "block" or "audit_required"
	}{
		{
			lang:       "go",
			relPath:    "pkg/fetch.go",
			code:       "package pkg\nimport \"net/http\"\nfunc Fetch(u string) { _, _ = http.Get(u) }\n",
			quoteLine:  3,
			quoteText:  "func Fetch(u string) { _, _ = http.Get(u) }",
			fixCode:    "package pkg\nimport (\n\t\"context\"\n\t\"io\"\n\t\"net/http\"\n\t\"time\"\n)\nfunc Fetch(ctx context.Context, u string) error {\n\tc := &http.Client{Timeout: 5 * time.Second}\n\treq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)\n\tif err != nil { return err }\n\tresp, err := c.Do(req)\n\tif err != nil { return err }\n\t_, _ = io.CopyN(io.Discard, resp.Body, 1<<20)\n\treturn resp.Body.Close()\n}\n",
			expectTier: "audit_required",
		},
		{
			lang:       "java",
			relPath:    "src/LockWorker.java",
			code:       "public class LockWorker {\n  private final Object mu = new Object();\n  public void work() throws Exception {\n    synchronized (mu) {\n      java.net.http.HttpClient.newHttpClient().send(null, null);\n    }\n  }\n}\n",
			fixCode:    "public class LockWorker {\n  public String ok() { return \"ok\"; }\n}\n",
			expectTier: "block",
		},
		{
			lang:       "python",
			relPath:    "svc/http_call.py",
			code:       "import requests\ndef pull(u):\n    return requests.get(u)\n",
			quoteLine:  3,
			quoteText:  "return requests.get(u)",
			fixCode:    "import requests\ndef pull(u):\n    return requests.get(u, timeout=5)\n",
			expectTier: "audit_required",
		},
		{
			lang:       "typescript",
			relPath:    "web/api.ts",
			code:       "export async function ping(url: string) {\n  return await fetch(url);\n}\n",
			quoteLine:  2,
			quoteText:  "return await fetch(url);",
			fixCode:    "export async function ping(url: string) {\n  const ctrl = new AbortController();\n  return await fetch(url, { signal: ctrl.signal });\n}\n",
			expectTier: "audit_required",
		},
		{
			lang:       "infra",
			relPath:    "Dockerfile",
			code:       "FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n",
			quoteLine:  1,
			quoteText:  "FROM alpine:latest",
			fixCode:    "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n",
			expectTier: "audit_required",
		},
	}

	hosts := []string{"claude", "agy", "codex"}
	for _, host := range hosts {
		for _, fx := range langFixtures {
			t.Run(host+"_"+fx.lang, func(t *testing.T) {
				repo := initGitRepo(t)
				stateDir := t.TempDir()
				sid := "e2e-" + host + "-" + fx.lang
				fullPath := filepath.Join(repo, fx.relPath)
				if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(fullPath, []byte(fx.code), 0o600); err != nil {
					t.Fatal(err)
				}

				makeStop := func(loopGuard bool) []byte {
					var p map[string]any
					switch host {
					case "claude":
						p = map[string]any{"hook_event_name": "Stop", "session_id": sid, "stop_hook_active": loopGuard}
					case "agy":
						p = map[string]any{"hookEventName": "Stop", "conversationId": sid, "terminationReason": "NO_TOOL_CALL", "fullyIdle": !loopGuard}
					case "codex":
						p = map[string]any{"hook_event_name": "Stop", "session_id": sid, "cwd": repo, "stop_hook_active": loopGuard}
					}
					b, _ := json.Marshal(p)
					return b
				}

				// 1. Out-of-band shell write -> Stop MUST catch & enforce-block (via .yct/policy.yaml stop_mode=enforce)!
				out, _ := runCLI(t, makeStop(false), 0, "event", "--host", host, "--root", repo, "--state-dir", stateDir, "--snapshot", snapshot)
				var stopResp map[string]any
				if err := json.Unmarshal(out, &stopResp); err != nil {
					t.Fatalf("decode stop JSON: %v (%s)", err, out)
				}
				wantDec := "block"
				if host == "agy" {
					wantDec = "continue"
				}
				if stopResp["decision"] != wantDec {
					t.Fatalf("%s/%s: expected Stop decision=%q under .yct/policy.yaml enforce, got %s", host, fx.lang, wantDec, out)
				}

				// 2. Query open obligations via CLI.
				obOut, _ := runCLI(t, nil, 0, "obligations", "--root", repo, "--host", host, "--session", sid, "--state-dir", stateDir, "--open-only", "--json")
				var list struct {
					Found       bool                      `json:"found"`
					Obligations []fsm.TrackBObligationRow `json:"obligations"`
				}
				if err := json.Unmarshal(obOut, &list); err != nil || !list.Found || len(list.Obligations) == 0 {
					t.Fatalf("%s/%s: expected open obligations, got %s", host, fx.lang, obOut)
				}

				// 3. Forged quote resolution MUST exit 2 and keep Stop blocked!
				forged, _ := json.Marshal([]crosslang.AnchorObligationResolution{{
					ObligationID:  list.Obligations[0].ObligationID,
					Verdict:       crosslang.VerdictSafe,
					EvidenceFile:  fx.relPath,
					EvidenceLine:  1,
					EvidenceQuote: "THIS_LINE_DOES_NOT_EXIST_IN_FILE",
					Rationale:     "Forged evidence attempting to skip review gate",
				}})
				runCLI(t, forged, 2, "obligations", "--root", repo, "--host", host, "--session", sid, "--state-dir", stateDir, "--resolve", "-", "--json")

				// 4. Close path:
				//    - For audit_required (non-Go): grounded SAFE resolution via CLI `obligations --resolve` closes & allows Stop!
				//    - For block (Java) or Go (Track A + Track B): fixing source code closes on Stop (Go needs 2x clean parse)!
				if fx.expectTier == "audit_required" && fx.lang != "go" {
					var resList []crosslang.AnchorObligationResolution
					for _, row := range list.Obligations {
						resList = append(resList, crosslang.AnchorObligationResolution{
							ObligationID:  row.ObligationID,
							Verdict:       crosslang.VerdictSafe,
							EvidenceFile:  fx.relPath,
							EvidenceLine:  fx.quoteLine,
							EvidenceQuote: fx.quoteText,
							Rationale:     "Audited real source line and verified upstream runtime boundary enforces safety",
						})
					}
					resRaw, _ := json.Marshal(resList)
					runCLI(t, resRaw, 0, "obligations", "--root", repo, "--host", host, "--session", sid, "--state-dir", stateDir, "--resolve", "-", "--json")
					out2, _ := runCLI(t, makeStop(false), 0, "event", "--host", host, "--root", repo, "--state-dir", stateDir, "--snapshot", snapshot)
					if bytes.Contains(out2, []byte(`"decision":"block"`)) || bytes.Contains(out2, []byte(`"decision":"continue"`)) {
						t.Fatalf("%s/%s: Stop still blocked after valid SAFE resolution: %s", host, fx.lang, out2)
					}
				} else {
					if err := os.WriteFile(fullPath, []byte(fx.fixCode), 0o600); err != nil {
						t.Fatal(err)
					}
					// Go Track A requires 2 consecutive clean parses; non-Go Track B closes immediately on clean S5 re-scan.
					if fx.lang == "go" {
						runCLI(t, makeStop(false), 0, "event", "--host", host, "--root", repo, "--state-dir", stateDir, "--snapshot", snapshot)
					}
					out2, _ := runCLI(t, makeStop(false), 0, "event", "--host", host, "--root", repo, "--state-dir", stateDir, "--snapshot", snapshot)
					if bytes.Contains(out2, []byte(`"decision":"block"`)) || bytes.Contains(out2, []byte(`"decision":"continue"`)) {
						t.Fatalf("%s/%s: Stop still blocked after fixing source: %s", host, fx.lang, out2)
					}
				}
			})
		}
	}

	t.Run("wrap_codex_transparent_pre_and_post_enforce_gate", func(t *testing.T) {
		repo := initGitRepo(t)
		stateDir := t.TempDir()

		// Stub codex script that writes a Python file lacking timeout and exits 0.
		stubPath := filepath.Join(t.TempDir(), "fake-codex.sh")
		stubScript := "#!/bin/sh\nset -e\ncat > svc_wrapped.py <<'EOF'\nimport requests\ndef pull(u):\n    return requests.get(u)\nEOF\necho \"stub codex completed\"\n"
		if err := os.WriteFile(stubPath, []byte(stubScript), 0o700); err != nil {
			t.Fatal(err)
		}

		// 1. Run `wrap codex` in enforce repo -> stub exits 0, but S5 catches Python Track B obligation -> wrapper MUST exit 2!
		wrapOut, _ := runCLI(t, nil, 2, "wrap", "codex",
			"--root", repo,
			"--state-dir", stateDir,
			"--snapshot", snapshot,
			"--session", "wrap-e2e-1",
			"--codex-bin", stubPath,
			"--files", "svc_wrapped.py",
			"--json",
			"--", "exec", "实现 HTTP 请求拉取接口",
		)
		var wrep WrapCodexReport
		if err := json.Unmarshal(wrapOut, &wrep); err != nil {
			t.Fatalf("decode wrap report: %v (%s)", err, wrapOut)
		}
		if !wrep.ChildExecuted || wrep.ChildExitCode != 0 || wrep.StopDecision != "block" || wrep.FinalExitCode != 2 || len(wrep.Obligations) == 0 {
			t.Fatalf("unexpected wrap codex block report: %+v", wrep)
		}

		// 2. Wrapper MUST refuse --dangerously-bypass-hook-trust.
		runCLI(t, nil, 2, "wrap", "codex", "--root", repo, "--state-dir", stateDir, "--codex-bin", stubPath, "--", "--dangerously-bypass-hook-trust", "exec", "hi")

		// 3. Clean stub that fixes svc_wrapped.py -> wrapper exits 0!
		fixStub := filepath.Join(t.TempDir(), "fake-codex-fix.sh")
		if err := os.WriteFile(fixStub, []byte("#!/bin/sh\nset -e\ncat > svc_wrapped.py <<'EOF'\nimport requests\ndef pull(u):\n    return requests.get(u, timeout=5)\nEOF\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		fixOut, _ := runCLI(t, nil, 0, "wrap", "codex",
			"--root", repo,
			"--state-dir", stateDir,
			"--snapshot", snapshot,
			"--session", "wrap-e2e-1",
			"--codex-bin", fixStub,
			"--json",
			"--", "exec", "修复超时参数",
		)
		var fixRep WrapCodexReport
		if err := json.Unmarshal(fixOut, &fixRep); err != nil {
			t.Fatalf("decode wrap fix report: %v (%s)", err, fixOut)
		}
		if fixRep.StopDecision != "allow" || fixRep.OpenRequired != 0 || fixRep.FinalExitCode != 0 {
			t.Fatalf("expected clean wrap codex pass after fix: %+v", fixRep)
		}
	})

	t.Run("install_hooks_codex_cli_and_status", func(t *testing.T) {
		repo := initGitRepo(t)
		out, _ := runCLI(t, nil, 0, "install-hooks", "--root", repo, "--hosts", "codex", "--json")
		if !strings.Contains(string(out), `"action": "installed"`) {
			t.Fatalf("unexpected install-hooks codex output: %s", out)
		}
		stOut, _ := runCLI(t, nil, 0, "install-hooks", "--root", repo, "--status", "--json")
		if !strings.Contains(string(stOut), `"codex_installed": true`) || !strings.Contains(string(stOut), "wrap codex") {
			t.Fatalf("unexpected install-hooks --status output: %s", stOut)
		}
	})
}

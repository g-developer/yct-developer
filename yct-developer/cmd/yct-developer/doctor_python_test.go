package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/g-developer/yct-developer/yct-developer/v2/cmd/yct-developer/doctor"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/hooks"
)

func doctorFixture(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0700); err != nil {
		t.Fatal(err)
	}
}

func doctorSkill(t *testing.T, root, script string) {
	t.Helper()
	doctorFixture(t, filepath.Join(root, "SKILL.md"), "---\nname: yct-developer\n---\n")
	doctorFixture(t, filepath.Join(root, "scripts", "plan_code_with_skill.py"), "")
	doctorFixture(t, filepath.Join(root, "scripts", "runtime_task_checklist.py"), script)
}

const readyCatalogScript = `import json, os, sys
topics = "style project_layout error_handling logging testing dependency_management api_design comments security_basics performance resilience interface_usage package_design concurrency database data_precision object_design".split()
result = dict(skill="yct-developer", language="go", task="implementation", status="ready",
              required_topics=topics, missing_required_topics=[], asset_count=len(topics),
              assets=[dict(topic=t) for t in topics], rule_count=1, rules=[dict(rule_id="test#1")])
print(json.dumps(result))
`

// 只替换 uv 的环境选择，脚本、JSON、退出码和子进程都由真实 Python 执行。
func doctorUVFixture(t *testing.T, bin string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("catalog requires POSIX fcntl")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires Python 3.11+")
	}
	path := filepath.Join(bin, "uv")
	doctorFixture(t, path, `#!/bin/sh
if [ "$1" = run ]; then
    while [ "$#" -gt 0 ] && [ "$1" != python ]; do shift; done
    shift
fi
exec "`+py+`" "$@"
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return path
}

func TestDoctorCatalogProtocol(t *testing.T) {
	root := filepath.Join(t.TempDir(), "带 空格")
	doctorUVFixture(t, t.TempDir())
	t.Setenv("YCT_TEST_SECRET", "secret")
	t.Setenv("PYTHONPATH", root)
	for _, tc := range []struct{ name, script, status, detail string }{
		{"ready", readyCatalogScript + `assert "--no-index" in sys.argv and sys.flags.utf8_mode
assert not {"PYTHONPATH", "PYTHONHOME", "YCT_TEST_SECRET"} & os.environ.keys()
`, "ready", ""},
		{"empty", "", "broken", ""},
		{"malformed", "print('help')", "broken", ""},
		{"language", strings.Replace(readyCatalogScript, `language="go"`, `language="java"`, 1), "broken", ""},
		{"task", strings.Replace(readyCatalogScript, "implementation", "review", 1), "broken", ""},
		{"skill", strings.Replace(readyCatalogScript, "yct-developer", "wrong", 1), "broken", ""},
		{"missing_topic", strings.Replace(readyCatalogScript, " database ", " ", 1), "broken", ""},
		{"missing_assets", strings.Replace(readyCatalogScript, "for t in topics", "for t in topics[1:]", 1), "broken", ""},
		{"failed", strings.Replace(readyCatalogScript, `status="ready"`, `status="failed"`, 1), "broken", ""},
		{"rule_count", strings.Replace(readyCatalogScript, "rule_count=1", "rule_count=0", 1), "broken", ""},
		{"stdout_limit", "print('x' * 3000000)", "broken", "exceed"},
		{"stderr_limit", "import sys; print('中' * 20000 + '关键异常',file=sys.stderr); sys.exit(7)", "broken", "exit status 7"},
		{"stderr", "import sys; print('noise'); print('错误' * 180,file=sys.stderr); sys.exit(9)", "broken", "exit status 9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doctorSkill(t, root, tc.script)
			got := doctor.PythonCatalog(t.Context(), root, "")
			if tc.name == "stderr_limit" && (!strings.Contains(got.Detail, "关键异常") || !strings.Contains(got.Detail, "exceed")) {
				t.Errorf("lost stderr tail: %s", got.Detail)
			}
			if got.Status != tc.status || !strings.Contains(got.Detail, tc.detail) || !utf8.ValidString(got.Detail) || len(got.Detail) > 1500 || strings.Contains(got.Detail, "noise") {
				t.Fatalf("unexpected catalog %s: %.400s", got.Status, got.Detail)
			}
		})
	}
}

func TestDoctorCatalogPaths(t *testing.T) {
	doctorUVFixture(t, t.TempDir())
	base := t.TempDir()
	t.Chdir(base)
	root := filepath.Join(base, "技能 root")
	doctorSkill(t, root, readyCatalogScript)
	doctorFixture(t, filepath.Join(root, ".venv/bin/python"), "#!/bin/sh\nexit 19\n")
	if err := os.Symlink(root, "link"); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"./技能 root", "link"} {
		resolved, err := hooks.CheckedSkillSource(dir)
		if err != nil || !filepath.IsAbs(resolved) {
			t.Errorf("source %s: %q %v", dir, resolved, err)
		}
		if check := doctor.PythonCatalog(t.Context(), dir, ""); check.Status != "ready" {
			t.Errorf("%s: %+v", dir, check)
		}
	}
	script := filepath.Join(root, "scripts/runtime_task_checklist.py")
	outside := filepath.Join(base, "other.py")
	if err := os.Rename(script, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, script); err != nil {
		t.Fatal(err)
	}
	if got := doctor.PythonCatalog(t.Context(), root, ""); got.Status != "blocked" {
		t.Fatalf("script escape: %+v", got)
	}
}

func TestDoctorCatalogDeadline(t *testing.T) {
	doctorUVFixture(t, t.TempDir())
	root := t.TempDir()
	doctorSkill(t, root, `import subprocess,sys,time
subprocess.Popen([sys.executable,"-c","import time; time.sleep(4)"])
print("waiting", file=sys.stderr, flush=True)
time.sleep(4)
`)
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := doctor.PythonCatalog(ctx, root, "")
	if time.Since(start) > 2*time.Second || !strings.Contains(got.Detail, context.DeadlineExceeded.Error()) {
		t.Errorf("timeout: %+v elapsed %s", got, time.Since(start))
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if got := doctor.PythonCatalog(stopped, root, ""); !strings.Contains(got.Detail, context.Canceled.Error()) {
		t.Errorf("cancellation: %+v", got)
	}
}

func TestDoctorCatalogCLI(t *testing.T) {
	tools := t.TempDir()
	uv := doctorUVFixture(t, tools)
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	home, root := t.TempDir(), filepath.Join(t.TempDir(), "project ' 空间")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(home, ".gemini/antigravity-cli/skills/yct-developer")
	doctorSkill(t, source, readyCatalogScript)
	marker := filepath.Join(root, "ran")
	doctorFixture(t, filepath.Join(source, ".venv/bin/python"), "#!/bin/sh\n: > \""+marker+"\"\nexit 1\n")
	t.Setenv("HOME", home)
	t.Setenv("PATH", tools)
	run := func(t *testing.T, want int, status string, args ...string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"doctor", "--root", root, "--json"}, args...)...)
		data, err := cmd.Output()
		var exit *exec.ExitError
		code := 0
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Catalog  doctor.Check `json:"python_catalog"`
			Warnings []string    `json:"warnings"`
		}
		if err := json.Unmarshal(data, &report); err != nil || code != want || report.Catalog.Status != status {
			t.Fatalf("exit=%d, catalog=%+v, parse=%v", code, report.Catalog, err)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Error("executed skill .venv")
		}
		if strings.Contains(strings.Join(report.Warnings, " "), "<yct-developer-dir>") {
			t.Error("unsafe redirection in repair hint")
		}
	}
	t.Run("optional", func(t *testing.T) { run(t, 0, "unverified") })
	t.Run("explicit_source", func(t *testing.T) { run(t, 0, "unverified", "--skill-source", source) })
	t.Run("preview", func(t *testing.T) { run(t, 0, "unverified", "--fix", "--dry-run", "--skill-source", source) })
	t.Run("trusted", func(t *testing.T) { run(t, 0, "ready", "--check-python-catalog", "--skill-source", source) })
	t.Run("no_source", func(t *testing.T) { run(t, 2, "blocked", "--check-python-catalog") })
	doctorSkill(t, source, "print('bad')")
	t.Run("invalid", func(t *testing.T) { run(t, 2, "broken", "--check-python-catalog", "--skill-source", source) })
	if err := os.Remove(uv); err != nil {
		t.Fatal(err)
	}
	t.Run("no_uv", func(t *testing.T) { run(t, 2, "missing", "--check-python-catalog", "--skill-source", source) })
	t.Run("missing_source", func(t *testing.T) { run(t, 2, "blocked", "--skill-source", filepath.Join(home, "bad")) })
}

func TestDoctorCatalogByHost(t *testing.T) {
	tools := t.TempDir()
	doctorUVFixture(t, tools)
	t.Setenv("PATH", tools)
	root := t.TempDir()
	trusted := filepath.Join(root, "trusted")
	other := filepath.Join(root, "other")
	link := filepath.Join(root, "link")
	doctorSkill(t, trusted, readyCatalogScript+"open('calls','a').write('1')\n")
	doctorSkill(t, other, "open('ran','w').close()")
	if err := os.Symlink(trusted, link); err != nil {
		t.Fatal(err)
	}
	hosts := map[string]hooks.HostReadiness{
		"claude": {SkillPath: other, SkillStatus: "ready"},
		"codex":  {SkillPath: trusted, SkillStatus: "ready"},
		"agy":    {SkillPath: link, SkillStatus: "ready"},
	}
	selected, byHost := doctor.Catalogs(t.Context(), link, true, hosts)
	calls, err := os.ReadFile(filepath.Join(trusted, "calls"))
	if err != nil || string(calls) != "1" || selected.Status != "ready" || byHost["codex"].Status != "ready" || byHost["agy"].Status != "ready" || byHost["claude"].Status != "unverified" {
		t.Fatalf("calls=%q, err=%v, selected=%+v hosts=%+v", calls, err, selected, byHost)
	}
	if _, err := os.Stat(filepath.Join(other, "ran")); !os.IsNotExist(err) {
		t.Error("executed untrusted project skill")
	}
}

func TestDoctorCatalogFixCLI(t *testing.T) {
	home := t.TempDir()
	tools := filepath.Join(home, "bin")
	uv := doctorUVFixture(t, tools)
	bin := buildCLIBinary(t, captureGoCacheEnv(t))
	if err := os.MkdirAll(filepath.Join(home, ".gemini/antigravity-cli"), 0700); err != nil {
		t.Fatal(err)
	}
	doctorFixture(t, doctor.StablePath(home), `{"schema_version":"2.1","generation_id":"test"}`)
	// 不调用系统安装器，隔离与测试无关的工具和宿主。
	for _, name := range []string{"python3", "ruff", "staticcheck", "golangci-lint", "hadolint", "codegraph", "yct-ca", "java", "javac"} {
		doctorFixture(t, filepath.Join(tools, name), "#!/bin/sh\necho tool 21.0.1\n")
	}
	doctorFixture(t, filepath.Join(tools, "brew"), "#!/bin/sh\nexit 99\n")
	doctorFixture(t, filepath.Join(tools, "node"), "#!/bin/sh\necho v22.0.0\n")
	doctorFixture(t, filepath.Join(tools, "git"), `#!/bin/sh
if [ "$1" = --version ]; then echo git; exit 0; fi
echo 'fatal: not a git repository (or any of the parent directories): .git' >&2
exit 128
`)
	doctorFixture(t, filepath.Join(tools, "go"), `#!/bin/sh
if [ "$1" = version ]; then echo 'go version go1.26.0 darwin/arm64'; else echo 'compile version go1.26.0'; fi
`)
	t.Setenv("HOME", home)
	t.Setenv("JAVA_HOME", home)
	t.Setenv("PATH", tools)
	for _, tc := range []struct {
		name, script, check string
		code                int
		link                bool
	}{
		{"preview", readyCatalogScript, "unverified", 0, false},
		{"missing", readyCatalogScript, "missing", 2, false},
		{"broken", "print('bad')", "broken", 2, false},
		{"blocked", "", "blocked", 2, false},
		{"ready", readyCatalogScript, "ready", 0, true},
		{"failed_readback", "from pathlib import Path\nif Path('first').exists(): raise SystemExit(1)\nPath('first').touch()\n" + readyCatalogScript, "broken", 2, false},
		{"redirected_source", `from pathlib import Path
root = Path.cwd()
root.rename(root.with_name("old"))
root.symlink_to(root.with_name("other"))
` + readyCatalogScript, "blocked", 2, false},
		{"replaced_link", `from pathlib import Path
target = Path(TARGET_PATH)
if target.is_symlink():
    target.unlink()
    target.write_text("user file")
    raise SystemExit(1)
` + readyCatalogScript, "broken", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			base := t.TempDir()
			source := filepath.Join(base, "trusted")
			target := filepath.Join(root, ".agents/skills/yct-developer")
			path, err := json.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			doctorSkill(t, source, strings.ReplaceAll(tc.script, "TARGET_PATH", string(path)))
			if tc.name == "redirected_source" {
				doctorSkill(t, filepath.Join(base, "other"), "open('ran', 'w').close()\n"+readyCatalogScript)
			}
			args := []string{"doctor", "--root", root, "--json", "--fix", "--check-python-catalog", "--skill-source", source}
			if tc.name == "preview" {
				args = append(args, "--dry-run")
			}
			if tc.name == "missing" {
				if err := os.Rename(uv, uv+".disabled"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Rename(uv+".disabled", uv); err != nil {
						t.Error(err)
					}
				})
			}
			if tc.name == "blocked" {
				if err := os.Remove(filepath.Join(source, "scripts", "runtime_task_checklist.py")); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(bin, args...)
			data, err := cmd.Output()
			if _, err := os.Stat(filepath.Join(base, "other", "ran")); !os.IsNotExist(err) {
				t.Fatal("readback executed a redirected skill")
			}
			var report struct {
				Catalog   doctor.Check    `json:"python_catalog"`
				Actions   []doctor.Action `json:"repair_plan"`
				Readiness struct {
					Catalogs map[string]doctor.Check `json:"python_catalog_by_host"`
				} `json:"readiness"`
			}
			if jsonErr := json.Unmarshal(data, &report); jsonErr != nil {
				t.Fatalf("%v: %v", jsonErr, err)
			}
			if cmd.ProcessState.ExitCode() != tc.code || report.Catalog.Status != tc.check {
				t.Fatalf("exit %v, got %+v actions=%+v", err, report.Catalog, report.Actions)
			}
			if tc.name == "replaced_link" {
				data, err := os.ReadFile(target)
				if err != nil || string(data) != "user file" || report.Readiness.Catalogs["agy"].Status != "blocked" {
					t.Fatalf("changed target was not preserved: %q, %v, %v", data, err, report.Readiness.Catalogs)
				}
				for _, a := range report.Actions {
					if a.Kind == "skill" && a.Target == target && a.Status == "failed" && strings.Contains(a.Detail, "preserved") {
						return
					}
				}
				t.Fatal("missing notice of preserved target")
			}
			_, linkErr := os.Lstat(target)
			if tc.link && (linkErr != nil || report.Readiness.Catalogs["agy"].Status != tc.check) || !tc.link && !os.IsNotExist(linkErr) {
				t.Fatalf("target %v, catalog=%v", linkErr, report.Readiness.Catalogs)
			}
			if tc.name == "failed_readback" {
				if report.Readiness.Catalogs["agy"].Status != "missing" {
					t.Fatal("stale host status after rollback")
				}
				for _, a := range report.Actions {
					if a.Kind == "skill" && a.Target == target && a.Status == "failed" {
						return
					}
				}
				t.Fatal("failed runtime readback was not reported on the skill action")
			}
		})
	}
}

func TestDoctorCatalogRejectsOldInterpreter(t *testing.T) {
	uv := doctorUVFixture(t, t.TempDir())
	root := t.TempDir()
	doctorSkill(t, root, readyCatalogScript)
	doctorFixture(t, uv, `#!/bin/sh
printf '["/bin/python", "3.10.13"]\n'
exit 1
`)
	if check := doctor.PythonCatalog(t.Context(), root, ""); check.Status != "blocked" || !strings.Contains(check.Detail, "3.11") {
		t.Fatalf("expected unsupported interpreter, got %+v", check)
	}
}

func TestDoctorCatalogRejectsSkillLocalLauncher(t *testing.T) {
	root := t.TempDir()
	doctorSkill(t, root, readyCatalogScript)
	uv := doctorUVFixture(t, filepath.Join(root, ".venv/bin"))
	t.Setenv("PATH", filepath.Dir(uv))
	check, _ := doctor.Catalogs(t.Context(), root, true, nil)
	if check.Status != "blocked" {
		t.Fatalf("trusted a skill-local launcher: %+v", check)
	}
}

func TestDoctorInstallerAllowsBoundedProgress(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture")
	}
	out, err := doctor.Command(t.Context(), t.TempDir(), time.Second, []string{"/bin/sh", "-c", "printf '%40000s' x"})
	if err != nil || len(out) > 32768 {
		t.Fatalf("bounded installer output length=%d, error=%v", len(out), err)
	}
}

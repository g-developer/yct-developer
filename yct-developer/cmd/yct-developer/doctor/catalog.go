package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/hooks"
)

// 安装结构不能证明代码可信。普通诊断和预览只解析路径，不启动来源中的代码。
func inspectCatalog(source string) Check {
	root, err := hooks.CheckedSkillSource(source)
	if err != nil {
		status := "blocked"
		if source == "" {
			status = "missing"
		}
		return Check{Status: status, Path: source, Detail: err.Error()}
	}
	script := filepath.Join(root, "scripts", "runtime_task_checklist.py")
	real, err := filepath.EvalSymlinks(script)
	if err != nil || real != script {
		return Check{Status: "blocked", Path: script, Detail: "runtime checklist missing or redirected outside its expected path"}
	}
	if info, err := os.Stat(script); err != nil || !info.Mode().IsRegular() {
		return Check{Status: "blocked", Path: script, Detail: "expected a regular checklist script"}
	}
	if runtime.GOOS == "windows" {
		return Check{Status: "unsupported", Path: script, Detail: "catalog locking requires POSIX fcntl"}
	}
	return Check{Status: "unverified", Path: script, Detail: "structure only; use --check-python-catalog with a trusted --skill-source to run the checklist"}
}

// 仅运行用户明确选择的来源。使用 uv 的隔离解释器，避免加载项目 .venv、site 和 PYTHONPATH。
const doctorPythonEntry = `import json, os, runpy, sys
print(json.dumps([os.path.realpath(sys._base_executable), sys.version.split()[0]]), flush=True)
if sys.version_info < (3, 11):
    sys.exit("Python >=3.11 required")
sys.argv.pop(0)
sys.path.insert(0, os.path.dirname(sys.argv[0]))
runpy.run_path(sys.argv[0], run_name="__main__")
`

// PythonCatalog verifies a trusted skill source's runtime checklist via isolated uv Python.
func PythonCatalog(ctx context.Context, skillSource, expectedScript string) Check {
	if strings.TrimSpace(skillSource) == "" {
		return Check{Status: "blocked", Detail: "--check-python-catalog requires a trusted --skill-source"}
	}
	check := inspectCatalog(skillSource)
	if check.Status != "unverified" {
		return check
	}
	if expectedScript != "" && check.Path != expectedScript {
		return Check{Status: "blocked", Path: expectedScript, Detail: "skill source changed after catalog verification"}
	}
	root := filepath.Dir(filepath.Dir(check.Path))
	launcher, failStatus, failDetail := resolveCatalogLauncher(root)
	if failStatus != "" {
		check.Status, check.Detail = failStatus, failDetail
		return check
	}
	argv := []string{launcher, "run", "--offline", "--no-cache", "--no-python-downloads", "--no-config", "--no-env-file", "--no-project", "--isolated", "--python", ">=3.11",
		"python", "-I", "-B", "-S", "-X", "utf8", "-c", doctorPythonEntry, check.Path,
		"--language", "go", "--task", "implementation", "--query", "doctor", "--format", "json", "--no-index"}
	out, err := runDoctorCommand(ctx, root, 8*time.Second, argv, buildCatalogCommandEnv(root), 1<<20)
	if out.truncated {
		err = errors.Join(err, errors.New("output exceeded limit (stdout 1 MiB, stderr 32 KiB)"))
	}
	return evaluateCatalogOutput(check, out, err)
}

func resolveCatalogLauncher(root string) (string, string, string) {
	uv, err := exec.LookPath("uv")
	if err != nil && !errors.Is(err, exec.ErrNotFound) {
		return "", "blocked", err.Error()
	}
	if err != nil {
		return "", "missing", "uv is required for the catalog probe"
	}
	launcher, err := filepath.EvalSymlinks(uv)
	if err != nil || !filepath.IsAbs(launcher) || strings.HasPrefix(launcher, root+string(filepath.Separator)) {
		return "", "blocked", "select an absolute uv executable outside the skill source"
	}
	return launcher, "", ""
}

func buildCatalogCommandEnv(root string) []string {
	var dirs []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		real, err := filepath.EvalSymlinks(dir)
		if err == nil && filepath.IsAbs(real) && real != root && !strings.HasPrefix(real, root+string(filepath.Separator)) {
			dirs = append(dirs, real)
		}
	}
	env := []string{"PATH=" + strings.Join(dirs, string(filepath.ListSeparator)), "HOME=" + os.Getenv("HOME"), "LANG=C.UTF-8"}
	if temp := os.Getenv("TMPDIR"); temp != "" {
		env = append(env, "TMPDIR="+temp)
	}
	return env
}

func evaluateCatalogOutput(check Check, out doctorResult, err error) Check {
	header, payload, ok := bytes.Cut(out.stdout, []byte("\n"))
	started, blocked := parseCatalogPythonVersion(&check, header, ok, err)
	if blocked {
		return check
	}
	check.Status = "broken"
	if err != nil {
		if !started {
			check.Status = "blocked"
		}
		check.Detail = err.Error()
		if msg := []rune(out.stderr); len(msg) > 0 {
			check.Detail += ": " + string(msg[max(0, len(msg)-280):])
		}
		return check
	}
	if !started {
		check.Detail = "missing Python runtime identity"
		return check
	}
	if err := validateCatalogChecklist(payload); err != nil {
		check.Detail = err.Error()
		return check
	}
	check.Status, check.Detail = "ready", "local Go implementation checklist passed (--no-index)"
	return check
}

func parseCatalogPythonVersion(check *Check, header []byte, ok bool, runErr error) (started, blocked bool) {
	var identity []string
	started = ok && json.Unmarshal(header, &identity) == nil && len(identity) == 2 && filepath.IsAbs(identity[0])
	if !started {
		return false, false
	}
	check.Interpreter, check.Version = identity[0], identity[1]
	var major, minor int
	if _, parseErr := fmt.Sscanf(check.Version, "%d.%d", &major, &minor); parseErr != nil || major < 3 || (major == 3 && minor < 11) {
		check.Status = "blocked"
		check.Detail = "Python >=3.11 required"
		if runErr != nil {
			check.Detail += ": " + runErr.Error()
		}
		return true, true
	}
	return true, false
}

type catalogChecklistResult struct {
	Skill, Language, Task, Status string
	Required                      []string                 `json:"required_topics"`
	Missing                       []string                 `json:"missing_required_topics"`
	AssetCount                    int                      `json:"asset_count"`
	RuleCount                     int                      `json:"rule_count"`
	Assets                        []struct{ Topic string } `json:"assets"`
	Rules                         []struct {
		ID string `json:"rule_id"`
	} `json:"rules"`
}

func validateCatalogChecklist(payload []byte) error {
	var result catalogChecklistResult
	if err := json.Unmarshal(payload, &result); err != nil {
		return fmt.Errorf("invalid checklist JSON: %w", err)
	}
	if result.Skill != "yct-developer" || result.Language != "go" || result.Task != "implementation" || result.Status != "ready" {
		return fmt.Errorf("expected a ready yct-developer Go implementation checklist")
	}
	if err := validateCatalogCounts(result); err != nil {
		return err
	}
	return validateCatalogTopics(result)
}

func validateCatalogCounts(result catalogChecklistResult) error {
	if result.Missing == nil || len(result.Missing) > 0 || result.AssetCount != len(result.Assets) || result.RuleCount != len(result.Rules) || result.RuleCount < 1 {
		return fmt.Errorf("incomplete checklist or inconsistent asset/rule counts")
	}
	for _, rule := range result.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return fmt.Errorf("checklist rule without rule_id")
		}
	}
	return nil
}

func validateCatalogTopics(result catalogChecklistResult) error {
	topics := make(map[string]bool, len(result.Assets))
	for _, asset := range result.Assets {
		topics[asset.Topic] = true
	}
	for _, topic := range strings.Fields("style project_layout error_handling logging testing dependency_management api_design comments security_basics performance resilience interface_usage package_design concurrency database data_precision object_design") {
		if !topics[topic] || !slices.Contains(result.Required, topic) {
			return fmt.Errorf("missing Go implementation topic %s", topic)
		}
	}
	for _, topic := range result.Required {
		if !topics[topic] {
			return fmt.Errorf("missing required asset for %s", topic)
		}
	}
	return nil
}

// Catalogs inspects and optionally executes the Python catalog probe across detected hosts.
func Catalogs(ctx context.Context, source string, execute bool, hosts map[string]hooks.HostReadiness) (Check, map[string]Check) {
	var selected Check
	if execute {
		selected = PythonCatalog(ctx, source, "")
	} else if source != "" {
		selected = inspectCatalog(source)
	}
	return bindDoctorCatalogs(selected, hosts)
}

func bindDoctorCatalogs(selected Check, hosts map[string]hooks.HostReadiness) (Check, map[string]Check) {
	auto := selected.Status == ""
	byHost := make(map[string]Check, 5)
	byRoot := map[string]Check{}
	if filepath.Base(selected.Path) == "runtime_task_checklist.py" {
		byRoot[filepath.Dir(filepath.Dir(selected.Path))] = selected
	}
	for _, host := range []string{"codex", "claude", "agy", "trae", "trae-cn"} {
		h := hosts[host]
		if h.SkillPath == "" || h.Status == "not_installed" {
			continue
		}
		check := resolveHostCatalogCheck(h, byRoot)
		byHost[host] = check
		if h.SkillStatus != "needed" && auto && (selected.Status == "" || check.Status == "blocked") {
			selected = check
		}
	}
	if selected.Status == "" {
		selected = inspectCatalog("")
	}
	return selected, byHost
}

func resolveHostCatalogCheck(h hooks.HostReadiness, byRoot map[string]Check) Check {
	if h.SkillStatus == "needed" {
		return Check{Status: "missing", Path: h.SkillPath, Detail: "host skill not installed"}
	}
	root, err := hooks.CheckedSkillSource(h.SkillPath)
	if err != nil {
		return Check{Status: "blocked", Path: h.SkillPath, Detail: err.Error()}
	}
	if _, ok := byRoot[root]; !ok {
		byRoot[root] = inspectCatalog(root)
	}
	return byRoot[root]
}

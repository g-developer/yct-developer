package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/hooks"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/yctca"
)

// Check represents the readiness status of a single doctor probe target.
type Check struct {
	Status        string   `json:"status"`
	Path          string   `json:"path,omitempty"`
	Version       string   `json:"version,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	PATHPath      string   `json:"path_selected_by_env,omitempty"`
	ShadowedPaths []string `json:"shadowed_paths,omitempty"`
	GenerationID  string   `json:"generation_id,omitempty"`
	Interpreter   string   `json:"interpreter,omitempty"`
}

type doctorOutput struct {
	data     []byte
	limit    int
	keepTail bool
	exceeded bool
}

func (b *doctorOutput) Write(p []byte) (int, error) {
	n := len(p)
	if left := b.limit - len(b.data); n > left {
		b.exceeded = true
		switch {
		case !b.keepTail:
			p = p[:left]
		case n >= b.limit:
			b.data = b.data[:0]
			p = p[n-b.limit:]
		default:
			// 异常信息通常在 stderr 末尾，只保留最后一个窗口。
			kept := copy(b.data, b.data[n-left:])
			b.data = b.data[:kept]
		}
	}
	b.data = append(b.data, p...)
	return n, nil
}

type doctorResult struct {
	stdout    []byte
	stderr    string
	truncated bool
}

func runDoctorCommand(ctx context.Context, root string, timeout time.Duration, argv, env []string, limit int) (doctorResult, error) {
	if len(argv) == 0 {
		return doctorResult{}, fmt.Errorf("empty command")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = root, env, 500*time.Millisecond
	cleanup := doctorProcessGroup(cmd)
	stdout, stderr := doctorOutput{limit: limit}, doctorOutput{limit: 32768, keepTail: true}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		cleanup()
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return doctorResult{stdout.data, strings.TrimSpace(strings.ToValidUTF8(string(stderr.data), "")), stdout.exceeded || stderr.exceeded}, err
}

// Command executes a bounded external command for doctor probing.
func Command(ctx context.Context, root string, timeout time.Duration, argv []string) (string, error) {
	env := append(os.Environ(), "GOTOOLCHAIN=local", "GOTELEMETRY=off", "HOMEBREW_NO_AUTO_UPDATE=1")
	out, err := runDoctorCommand(ctx, root, timeout, argv, env, 32768)
	return strings.TrimSpace(string(out.stdout) + "\n" + out.stderr), err
}

type toolProbeSpec struct {
	fallbackPath func() string
	versionArgs  []string
	verifyProbe  func(ctx context.Context, root, path, versionOut string, r *Check)
}

var toolProbeSpecs = map[string]toolProbeSpec{
	"go": {
		versionArgs: []string{"version"},
		verifyProbe: verifyGoCompilerProbe,
	},
	"yct-ca": {
		fallbackPath: func() string { return yctca.NewClient().YctCABin },
		versionArgs:  []string{"version"},
	},
	"staticcheck": {
		versionArgs: []string{"-version"},
	},
	"python3": {
		versionArgs: []string{"-I", "-B", "-c", "import ast,sys; ast.parse('x = 1'); print(sys.version.split()[0])"},
	},
}

func verifyGoCompilerProbe(ctx context.Context, root, path, out string, r *Check) {
	compiler, compileErr := Command(ctx, root, 2*time.Second, []string{path, "tool", "compile", "-V"})
	r.Detail = fmt.Sprintf("driver: %s; compiler: %s", out, compiler)
	if compileErr != nil {
		r.Status = "unusable"
		r.Detail += "; compiler probe failed: " + compileErr.Error()
		return
	}
	versionPattern := `(go[0-9]+\.[0-9]+(?:\.[0-9]+|(?:beta|rc)[0-9]+)?)`
	driverVersion := regexp.MustCompile(`^go version ` + versionPattern + ` \S+/\S+$`).FindStringSubmatch(out)
	compilerVersion := regexp.MustCompile(`^compile version ` + versionPattern + `$`).FindStringSubmatch(compiler)
	if driverVersion == nil || compilerVersion == nil {
		r.Status = "unverified"
		r.Detail += "; unrecognized Go driver or standard compiler version"
	} else if driverVersion[1] != compilerVersion[1] {
		r.Status = "compiler_mismatch"
		r.Detail += "; Go driver and compiler versions differ; check GOROOT/PATH"
	}
}

func doctorTool(ctx context.Context, root, name string) Check {
	r := Check{Status: "missing"}
	spec := toolProbeSpecs[name]
	path, err := exec.LookPath(name)
	if err != nil && spec.fallbackPath != nil {
		path = spec.fallbackPath()
		path, err = exec.LookPath(path)
	}
	if err != nil {
		r.Detail = "executable not found"
		return r
	}
	r.Path = path
	args := spec.versionArgs
	if len(args) == 0 {
		args = []string{"--version"}
	}
	out, err := Command(ctx, root, 2*time.Second, append([]string{path}, args...))
	r.Version = out
	r.Status = "ready"
	if err != nil {
		r.Status = "unusable"
		r.Detail = err.Error()
		return r
	}
	if spec.verifyProbe != nil {
		spec.verifyProbe(ctx, root, path, out, &r)
	}
	return r
}

var matrixToolNames = []string{"go", "git", "python3", "staticcheck", "golangci-lint", "ruff", "hadolint", "yct-ca", "codegraph"}

func doctorMatrix(ctx context.Context, root string) map[string]Check {
	m := make(map[string]Check, len(matrixToolNames)+3)
	for _, name := range matrixToolNames {
		m[name] = doctorTool(ctx, root, name)
	}
	populateMatrixRuntimes(ctx, m)
	annotateMatrixShadowing(m)
	return m
}

func populateMatrixRuntimes(ctx context.Context, m map[string]Check) {
	n := crosslang.ResolveNode(ctx)
	nodeCheck := Check{Status: "ready", Path: n.Path, Version: n.Version, Detail: n.Detail}
	if n.Path == "" {
		nodeCheck.Status = "unusable"
	}
	m["node"] = nodeCheck

	j := crosslang.ResolveJDK(ctx)
	jdkStatus := "ready"
	if j.Path == "" {
		jdkStatus = "unusable"
	}
	m["java"] = Check{Status: jdkStatus, Path: j.Path, Version: j.Version, Detail: j.Detail}
	m["javac"] = Check{Status: jdkStatus, Path: j.Compiler, Version: j.Version, Detail: j.Detail}
}

func annotateMatrixShadowing(m map[string]Check) {
	for _, name := range []string{"node", "java", "javac", "yct-ca"} {
		v := m[name]
		if p, e := exec.LookPath(name); e == nil && v.Path != "" && p != v.Path {
			v.PATHPath = p
			v.Detail = v.Detail + "; PATH shadowing: consumer selects " + v.Path
		}
		m[name] = v
	}
	pathDirs := filepath.SplitList(os.Getenv("PATH"))
	for name, v := range m {
		v.ShadowedPaths = collectShadowedPaths(name, v.Path, pathDirs)
		m[name] = v
	}
}

func collectShadowedPaths(name, selectedPath string, pathDirs []string) []string {
	var shadowed []string
	seen := map[string]bool{}
	selected, selErr := filepath.EvalSymlinks(selectedPath)
	if selErr != nil {
		selected = filepath.Clean(selectedPath)
	}
	for _, dir := range pathDirs {
		if dir == "" {
			continue
		}
		p, e := exec.LookPath(filepath.Join(dir, name))
		if e != nil {
			continue
		}
		canonical, e := filepath.EvalSymlinks(p)
		if e == nil && canonical != selected && !seen[canonical] {
			shadowed = append(shadowed, p)
			seen[canonical] = true
		}
	}
	return shadowed
}

func doctorSnapshot(path string) Check {
	r := Check{Path: path, Status: "missing"}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		r.Detail = "stable snapshot missing"
		return r
	}
	if err != nil {
		r.Status = "blocked"
		r.Detail = err.Error()
		return r
	}
	if !info.Mode().IsRegular() {
		r.Status = "blocked"
		r.Detail = "snapshot is not a regular file"
		return r
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		r.Status = "blocked"
		r.Detail = err.Error()
		return r
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil {
		r.Status = "invalid"
		r.Detail = err.Error()
		return r
	}
	r.Status = "ready"
	r.Version = snap.GenerationID
	r.GenerationID = snap.GenerationID
	r.Detail = "runtime decoder accepted; schema=" + snap.SchemaVersion
	return r
}

var doctorServiceClient = &http.Client{
	Timeout:       1200 * time.Millisecond,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

func doctorService(ctx context.Context, url string) string {
	ctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err.Error()
	}
	resp, err := doctorServiceClient.Do(req)
	if err != nil {
		return "offline: " + err.Error()
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	return fmt.Sprintf("http-%d", resp.StatusCode)
}

const doctorNoIndex = "absent(no applicable .codegraph or .serena index/config; scan skipped)"

func doctorWarnings(root string, coverage *yctca.CoverageSummary, matrix map[string]Check, hosts map[string]hooks.HostReadiness, pyCat Check) []string {
	var warns []string
	if pyCat.Status != "ready" {
		warns = append(warns, fmt.Sprintf("python_catalog=%s: %s", pyCat.Status, pyCat.Detail))
	}
	quoted := "'" + strings.ReplaceAll(root, "'", "'\\''") + "'"
	for _, host := range []string{"codex", "claude", "agy", "trae", "trae-cn"} {
		if h, ok := hosts[host]; ok && h.Status != "not_installed" && h.SkillStatus == "needed" {
			warns = append(warns, "host "+host+" skill link missing ("+h.SkillPath+"); preview with yct-developer doctor --root "+quoted+" --fix --dry-run --check-python-catalog --skill-source /absolute/trusted/yct-developer")
		}
	}
	if coverage == nil {
		warns = append(warns, "index_coverage="+doctorNoIndex+"; run yct-ca init/sync if cross-repo caller analysis is needed")
	} else if !coverage.CodeGraphReady {
		warns = append(warns, fmt.Sprintf("index_coverage=%s (%s)", coverage.StructuralRoute, coverage.Warning))
	}
	for _, tool := range []string{"golangci-lint", "staticcheck"} {
		if c, ok := matrix[tool]; ok && c.Status != "ready" {
			warns = append(warns, "optional analyzer "+tool+"="+c.Status)
		}
	}
	return warns
}

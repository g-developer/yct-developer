package deepaudit

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/runner"
)

func orchestrateExternalAnalyzers(
	ctx context.Context,
	absRoot string,
	goModDirs map[string]bool,
	filesByLang map[string][]string,
	opts Options,
) []runner.ExternalToolResult {
	results := make([]runner.ExternalToolResult, 0, 1+2*len(goModDirs)+2)
	if len(filesByLang["go"]) > 0 {
		modDirs := sortedGoModDirs(goModDirs)
		results = append(results, runGoVetForModules(ctx, absRoot, modDirs, opts))
		for _, md := range modDirs {
			results = append(results, runOptionalLineAnalyzer(ctx, absRoot, "staticcheck", []string{"./..."}, md, opts, false))
			results = append(results, runOptionalLineAnalyzer(ctx, absRoot, "golangci-lint", []string{"run", "--out-format=line-number", "./..."}, md, opts, false))
		}
	}
	if pyFiles := filesByLang["python"]; len(pyFiles) > 0 {
		args := append([]string{"check", "--output-format=concise"}, capSlice(pyFiles, 200)...)
		results = append(results, runOptionalLineAnalyzer(ctx, absRoot, "ruff", args, ".", opts, false))
	}
	if dockerFiles := filesByLang["dockerfile"]; len(dockerFiles) > 0 {
		args := append([]string{"--format", "tty", "--no-color"}, capSlice(dockerFiles, 50)...)
		results = append(results, runOptionalLineAnalyzer(ctx, absRoot, "hadolint", args, ".", opts, false))
	}
	return results
}

func sortedGoModDirs(goModDirs map[string]bool) []string {
	modDirs := make([]string, 0, len(goModDirs))
	for d := range goModDirs {
		modDirs = append(modDirs, d)
	}
	sort.Strings(modDirs)
	if len(modDirs) == 0 {
		return []string{"."}
	}
	return modDirs
}

func runGoVetForModules(ctx context.Context, absRoot string, modDirs []string, opts Options) runner.ExternalToolResult {
	if early, handled := checkGoVetAvailability(opts); handled {
		return early
	}
	merged := runner.ExternalToolResult{Tool: "go_vet", Status: runner.ToolStatusCompleted}
	var cmds, details []string
	for _, md := range modDirs {
		workDir := resolveWorkDir(absRoot, md)
		if _, err := os.Stat(filepath.Join(workDir, "go.mod")); err != nil {
			continue
		}
		sub := runSingleGoVetModule(ctx, absRoot, workDir, opts.ExternalTimeout)
		cmds = append(cmds, "(cd "+md+" && go vet ./...)")
		merged.DurationMS += sub.DurationMS
		merged.Findings = append(merged.Findings, sub.Findings...)
		if sub.Status == runner.ToolStatusTimedOut {
			merged.Status = runner.ToolStatusTimedOut
			details = append(details, md+": timed out")
		} else if sub.Status == runner.ToolStatusToolError && merged.Status != runner.ToolStatusTimedOut {
			merged.Status = runner.ToolStatusToolError
			details = append(details, md+": "+truncateInline(sub.Detail, 160))
		}
	}
	finalizeGoVetMerged(&merged, cmds, details)
	runner.ClassifyExternalToolResult(&merged)
	return merged
}

func checkGoVetAvailability(opts Options) (runner.ExternalToolResult, bool) {
	if opts.SkipExternal {
		r := runner.ExternalToolResult{Tool: "go_vet", Status: runner.ToolStatusNotRun, Detail: "skipped by --no-external"}
		runner.ClassifyExternalToolResult(&r)
		return r, true
	}
	if _, err := exec.LookPath("go"); err != nil {
		r := runner.ExternalToolResult{Tool: "go_vet", Status: runner.ToolStatusNotRun, Detail: "go binary not found in PATH"}
		runner.ClassifyExternalToolResult(&r)
		return r, true
	}
	return runner.ExternalToolResult{}, false
}

func runSingleGoVetModule(ctx context.Context, absRoot, workDir string, timeout time.Duration) runner.ExternalToolResult {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t0 := time.Now()
	cmd := exec.CommandContext(tctx, "go", "vet", "./...")
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	step := runner.StepResult{
		Name:       "go_vet",
		Command:    "go vet ./...",
		Passed:     err == nil,
		TimedOut:   tctx.Err() == context.DeadlineExceeded,
		DurationMS: time.Since(t0).Milliseconds(),
		Output:     strings.TrimSpace(string(out)),
	}
	return runner.BuildGoVetToolResult(step, workDir, absRoot, nil, true, false)
}

func finalizeGoVetMerged(merged *runner.ExternalToolResult, cmds, details []string) {
	if len(cmds) == 0 {
		merged.Status = runner.ToolStatusNotRun
		merged.Detail = "no go.mod found in scanned Go shards"
		return
	}
	merged.Command = strings.Join(cmds, "; ")
	if len(details) > 0 {
		merged.Detail = strings.Join(details, "; ")
		return
	}
	merged.Detail = fmt.Sprintf("%d diagnostics across %d module(s)", len(merged.Findings), len(cmds))
}

var genericDiagLineRe = regexp.MustCompile(`^([^:\s]+):(\d+)(?::\d+)?:\s*(?:\[?([A-Z][A-Z0-9_-]{1,12})\]?\s*)?(.+)$`)
var hadolintDiagLineRe = regexp.MustCompile(`^(.+):(\d+)\s+([A-Z][A-Z0-9_-]+)\s+(?:error|warning|info|style):\s*(.+)$`)

func runOptionalLineAnalyzer(ctx context.Context, absRoot, toolBin string, args []string, relWorkDir string, opts Options, required bool) runner.ExternalToolResult {
	res := runner.ExternalToolResult{
		Tool:     toolBin,
		Required: required,
		Command:  strings.TrimSpace(toolBin + " " + strings.Join(args, " ")),
	}
	if checkOptionalAnalyzerPreflight(&res, toolBin, opts) {
		runner.ClassifyExternalToolResult(&res)
		return res
	}
	workDir := resolveWorkDir(absRoot, relWorkDir)
	tctx, cancel := context.WithTimeout(ctx, opts.ExternalTimeout)
	defer cancel()
	t0 := time.Now()
	if toolBin == "golangci-lint" {
		var ok bool
		args, ok = resolveGolangciArgs(tctx, workDir, t0, &res)
		if !ok {
			runner.ClassifyExternalToolResult(&res)
			return res
		}
	}
	executeOptionalAnalyzerCmd(tctx, optionalAnalyzerRun{
		absRoot: absRoot, workDir: workDir, toolBin: toolBin, args: args, opts: opts, started: t0,
	}, &res)
	runner.ClassifyExternalToolResult(&res)
	return res
}

func checkOptionalAnalyzerPreflight(res *runner.ExternalToolResult, toolBin string, opts Options) bool {
	if opts.SkipExternal {
		res.Status = runner.ToolStatusNotRun
		res.Detail = "skipped by --no-external"
		return true
	}
	if _, err := exec.LookPath(toolBin); err != nil {
		res.Status = runner.ToolStatusNotRun
		res.Detail = toolBin + " binary not found in PATH"
		return true
	}
	return false
}

func resolveWorkDir(absRoot, rel string) string {
	if rel != "" && rel != "." {
		return filepath.Join(absRoot, filepath.FromSlash(rel))
	}
	return absRoot
}

func resolveGolangciArgs(tctx context.Context, workDir string, t0 time.Time, res *runner.ExternalToolResult) ([]string, bool) {
	help := exec.CommandContext(tctx, "golangci-lint", "run", "--help")
	help.Dir = workDir
	out, err := help.CombinedOutput()
	if err != nil {
		res.Status = runner.ToolStatusToolError
		if tctx.Err() == context.DeadlineExceeded {
			res.Status = runner.ToolStatusTimedOut
		}
		res.Detail = fmt.Sprintf("golangci-lint run --help: %v: %s", err, truncateInline(string(out), 200))
		res.Command = "golangci-lint run --help"
		res.DurationMS = time.Since(t0).Milliseconds()
		return nil, false
	}
	helpStr := string(out)
	if strings.Contains(helpStr, "--output.text.path") {
		args := []string{"run", "--output.text.path=stdout", "--output.text.colors=false", "--output.text.print-issued-lines=false", "--path-mode=abs", "./..."}
		res.Command = "golangci-lint " + strings.Join(args, " ")
		return args, true
	}
	if strings.Contains(helpStr, "--out-format") {
		args := []string{"run", "--out-format=line-number", "./..."}
		res.Command = "golangci-lint " + strings.Join(args, " ")
		return args, true
	}
	res.Status = runner.ToolStatusToolError
	res.Detail = "golangci-lint run --help: no supported text output option"
	res.Command = "golangci-lint run --help"
	res.DurationMS = time.Since(t0).Milliseconds()
	return nil, false
}

type optionalAnalyzerRun struct {
	absRoot string
	workDir string
	toolBin string
	args    []string
	opts    Options
	started time.Time
}

func executeOptionalAnalyzerCmd(
	tctx context.Context,
	run optionalAnalyzerRun,
	res *runner.ExternalToolResult,
) {
	cmd := exec.CommandContext(tctx, run.toolBin, run.args...)
	cmd.Dir = run.workDir
	out, err := cmd.CombinedOutput()
	res.DurationMS = time.Since(run.started).Milliseconds()
	outStr := strings.TrimSpace(string(out))

	if tctx.Err() == context.DeadlineExceeded {
		res.Status = runner.ToolStatusTimedOut
		res.Detail = fmt.Sprintf("exceeded %s timeout", run.opts.ExternalTimeout)
		return
	}
	if err == nil && run.toolBin != "hadolint" {
		res.Status = runner.ToolStatusCompleted
		res.Detail = "0 diagnostics"
		return
	}
	if errMsg := parseOptionalAnalyzerLines(run.absRoot, run.toolBin, outStr, res); errMsg != "" {
		res.Status = runner.ToolStatusToolError
		res.Detail = errMsg
		return
	}
	if len(res.Findings) == 0 && err != nil {
		res.Status = runner.ToolStatusToolError
		res.Detail = truncateInline(outStr, 200)
		return
	}
	res.Status = runner.ToolStatusCompleted
	res.Detail = fmt.Sprintf("%d diagnostics", len(res.Findings))
}

func parseOptionalAnalyzerLines(absRoot, toolBin, outStr string, res *runner.ExternalToolResult) string {
	for _, rawLine := range strings.Split(strings.ReplaceAll(outStr, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		m := matchAnalyzerDiagLine(toolBin, line)
		if m == nil {
			continue
		}
		lineNo, parseErr := strconv.Atoi(m[2])
		if parseErr != nil {
			return toolBin + " diagnostic line number: " + parseErr.Error()
		}
		file := normalizeDiagFile(absRoot, m[1])
		code := m[3]
		if code == "" {
			code = toolBin
		}
		res.Findings = append(res.Findings, runner.ExternalToolFinding{
			Tool:    toolBin,
			Code:    code,
			File:    file,
			Line:    lineNo,
			Message: strings.TrimSpace(m[4]),
			InDiff:  true,
		})
	}
	return ""
}

func matchAnalyzerDiagLine(toolBin, line string) []string {
	if toolBin == "hadolint" {
		if native := hadolintDiagLineRe.FindStringSubmatch(line); native != nil {
			return native
		}
	}
	return genericDiagLineRe.FindStringSubmatch(line)
}

func normalizeDiagFile(absRoot, file string) string {
	if filepath.IsAbs(file) {
		if rel, err := filepath.Rel(absRoot, file); err == nil {
			file = rel
		}
	}
	return filepath.ToSlash(file)
}

func capSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return in[:max]
}

func truncateInline(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

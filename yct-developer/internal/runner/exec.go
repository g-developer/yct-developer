package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// StepResult captures the outcome of a single throttled build/vet/test/race/bench run.
type StepResult struct {
	Name            string            `json:"name"`
	Command         string            `json:"command"`
	Passed          bool              `json:"passed"`
	Skipped         bool              `json:"skipped,omitempty"`
	SkipReason      string            `json:"skip_reason,omitempty"`
	TimedOut        bool              `json:"timed_out,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	Output          string            `json:"output,omitempty"`
	TestOutcomes    map[string]string `json:"test_outcomes,omitempty"`    // pass | skip | fail per test function (worst-case aggregated)
	PackageOutcomes map[string]string `json:"package_outcomes,omitempty"` // pass | skip | fail keyed by package#test
}

// RunGoSuite executes build, vet, targeted test, optional targeted -race on concurrent pkgs,
// and optional -bench under strict GOMAXPROCS/nice/-p/-cpu limits.
func RunGoSuite(
	ctx context.Context,
	goRoot string,
	packages []string,
	concurrentPackages []string,
	runBench bool,
	lim policy.ExecutionLimits,
) []StepResult {
	var results []StepResult
	if len(packages) == 0 {
		return []StepResult{{
			Name:       "go_suite",
			Skipped:    true,
			Passed:     true,
			SkipReason: "no changed Go packages",
		}}
	}
	if _, err := os.Stat(filepath.Join(goRoot, "go.mod")); err != nil {
		return []StepResult{{
			Name:       "go_suite",
			Skipped:    true,
			Passed:     true,
			SkipReason: "no go.mod in Go root: " + goRoot,
		}}
	}

	goLim := lim.LanguageLimit("go")
	if !goLim.Enabled {
		return []StepResult{{
			Name:       "go_suite",
			Skipped:    true,
			Passed:     true,
			SkipReason: "go execution disabled in execution_limits.languages.go",
		}}
	}

	stepTimeout := stepTimeoutDuration(lim)
	// v2 RuleBuildAndVet upgrade (§4.1.2): compile BOTH production and test files across all packages
	// using `go test -run=^$` paired with `go vet` instead of `go build` (which skips *_test.go files).
	compileArgs := append([]string{"test", "-run=^$", fmt.Sprintf("-p=%d", goLim.BuildParallel), fmt.Sprintf("-timeout=%ds", int(stepTimeout.Seconds()))}, packages...)
	buildStep := runThrottledGo(ctx, "go_build", goRoot, lim.Nice, stepTimeout, goLim, compileArgs...)
	results = append(results, buildStep)
	if !buildStep.Passed {
		return results
	}

	vetArgs := append([]string{"vet", fmt.Sprintf("-p=%d", goLim.BuildParallel)}, packages...)
	results = append(results, runThrottledGo(ctx, "go_vet", goRoot, lim.Nice, stepTimeout, goLim, vetArgs...))

	testArgs := append([]string{"test", "-count=1", "-json", fmt.Sprintf("-p=%d", goLim.BuildParallel), fmt.Sprintf("-cpu=%d", goLim.TestCPU), fmt.Sprintf("-timeout=%ds", int(stepTimeout.Seconds()))}, packages...)
	testStep := runThrottledGo(ctx, "go_test", goRoot, lim.Nice, stepTimeout, goLim, testArgs...)
	results = append(results, testStep)

	if len(concurrentPackages) > 0 {
		raceArgs := append([]string{"test", "-count=1", "-race", fmt.Sprintf("-p=%d", goLim.BuildParallel), fmt.Sprintf("-cpu=%d", goLim.TestCPU), fmt.Sprintf("-timeout=%ds", int(stepTimeout.Seconds()))}, concurrentPackages...)
		results = append(results, runThrottledGo(ctx, "go_test_race", goRoot, lim.Nice, stepTimeout, goLim, raceArgs...))
	} else {
		results = append(results, StepResult{
			Name:       "go_test_race",
			Passed:     true,
			Skipped:    true,
			SkipReason: "changed packages touched no concurrency primitives",
		})
	}

	if runBench {
		benchArgs := append([]string{"test", "-run=^$", "-bench=.", "-benchmem", "-benchtime=100ms", fmt.Sprintf("-p=%d", goLim.BuildParallel), fmt.Sprintf("-cpu=%d", goLim.TestCPU), fmt.Sprintf("-timeout=%ds", int(stepTimeout.Seconds()))}, packages...)
		results = append(results, runThrottledGo(ctx, "go_bench", goRoot, lim.Nice, stepTimeout, goLim, benchArgs...))
	}

	return results
}

var throttledPrefixFormatters = map[string]func(l policy.LanguageExecutionLimit, niceVal, maxJobs int) string{
	"go": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("GOMAXPROCS=%d nice -n %d go ... -p=%d -cpu=%d", l.MaxProcs, niceVal, l.BuildParallel, l.TestCPU)
	},
	"c": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("CMAKE_BUILD_PARALLEL_LEVEL=%d nice -n %d cmake --build ... -j%d / ctest -j%d", l.Jobs, niceVal, l.Jobs, l.Jobs)
	},
	"cpp": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("CMAKE_BUILD_PARALLEL_LEVEL=%d nice -n %d cmake --build ... -j%d / ctest -j%d", l.Jobs, niceVal, l.Jobs, l.Jobs)
	},
	"java": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("MAVEN_OPTS=-Xmx%dm GRADLE_OPTS=-Xmx%dm nice -n %d mvn -T %d / gradle --max-workers=%d", l.MaxHeapMB, l.MaxHeapMB, niceVal, l.MaxWorkers, l.MaxWorkers)
	},
	"python": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("nice -n %d pytest -n %d", niceVal, l.MaxWorkers)
	},
	"frontend": func(l policy.LanguageExecutionLimit, niceVal, _ int) string {
		return fmt.Sprintf("UV_THREADPOOL_SIZE=%d NODE_OPTIONS=--max-old-space-size=%d nice -n %d vitest --maxWorkers=%d", l.UVThreadpoolSize, l.NodeMaxOldSpaceMB, niceVal, l.MaxWorkers)
	},
}

// ThrottledPrefixForLanguage formats the configured env/parallel prefix for C/C++/Java/Frontend runners.
func ThrottledPrefixForLanguage(lang string, lim policy.ExecutionLimits) string {
	key := strings.ToLower(strings.TrimSpace(lang))
	if fn, ok := throttledPrefixFormatters[key]; ok {
		return fn(lim.LanguageLimit(lang), lim.Nice, lim.MaxParallelJobs)
	}
	return fmt.Sprintf("nice -n %d (max_parallel_jobs=%d)", lim.Nice, lim.MaxParallelJobs)
}

func buildThrottledLangEnv(lang string, l policy.LanguageExecutionLimit) []string {
	baseEnv := os.Environ()
	env := make([]string, 0, len(baseEnv)+len(l.Env)+4)
	env = append(env, baseEnv...)
	for k, v := range l.Env {
		env = append(env, k+"="+v)
	}
	// Apply safety resource limits LAST so overlays cannot raise host caps.
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "go":
		env = append(env, fmt.Sprintf("GOMAXPROCS=%d", l.MaxProcs))
	case "c", "cpp":
		if l.Jobs > 0 {
			env = append(env, fmt.Sprintf("CMAKE_BUILD_PARALLEL_LEVEL=%d", l.Jobs))
		}
	case "java":
		if l.MaxHeapMB > 0 {
			heap := fmt.Sprintf("-Xmx%dm", l.MaxHeapMB)
			env = append(env, "MAVEN_OPTS="+heap, "GRADLE_OPTS="+heap)
		}
	case "frontend":
		if l.UVThreadpoolSize > 0 {
			env = append(env, fmt.Sprintf("UV_THREADPOOL_SIZE=%d", l.UVThreadpoolSize))
		}
		if l.NodeMaxOldSpaceMB > 0 {
			env = append(env, fmt.Sprintf("NODE_OPTIONS=--max-old-space-size=%d", l.NodeMaxOldSpaceMB))
		}
	}
	return env
}

func buildNiceExecCmd(ctx context.Context, niceVal int, bin string, args []string) (*exec.Cmd, string) {
	cmdDisplay := fmt.Sprintf("%s %s", bin, strings.Join(args, " "))
	if niceBin, niceErr := exec.LookPath("nice"); niceErr == nil && niceVal > 0 {
		fullArgs := make([]string, 0, 2+len(args))
		fullArgs = append(fullArgs, "-n", strconv.Itoa(niceVal), bin)
		fullArgs = append(fullArgs, args...)
		return exec.CommandContext(ctx, niceBin, fullArgs...), fmt.Sprintf("nice -n %d %s", niceVal, cmdDisplay)
	}
	return exec.CommandContext(ctx, bin, args...), cmdDisplay
}

// RunThrottledLangCommand executes an arbitrary build/test command (c/cpp/java/python/frontend)
// wrapped with configured nice, CPU/worker limits, and memory caps.
func RunThrottledLangCommand(
	ctx context.Context,
	name string,
	dir string,
	lang string,
	lim policy.ExecutionLimits,
	bin string,
	args ...string,
) StepResult {
	l := lim.LanguageLimit(lang)
	if !l.Enabled {
		return StepResult{
			Name:       name,
			Passed:     true,
			Skipped:    true,
			SkipReason: lang + " execution disabled in execution_limits.languages",
		}
	}

	stepTimeout := stepTimeoutDuration(lim)
	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()

	start := time.Now()
	cmd, cmdDisplay := buildNiceExecCmd(stepCtx, lim.Nice, bin, args)
	cmd.Dir = dir
	cmd.Env = buildThrottledLangEnv(lang, l)

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	timedOut := errors.Is(stepCtx.Err(), context.DeadlineExceeded)
	out := strings.TrimSpace(buf.String())
	if timedOut && out == "" {
		out = fmt.Sprintf("%s timed out after %s", name, stepTimeout)
	}
	out = truncateFailureAware(out, 4000, err != nil)
	return StepResult{
		Name:       name,
		Command:    cmdDisplay,
		Passed:     err == nil,
		TimedOut:   timedOut,
		DurationMS: time.Since(start).Milliseconds(),
		Output:     out,
	}
}

// FindGoModuleRoot walks upwards from a directory or file path to find the nearest go.mod directory.
func FindGoModuleRoot(startPath, repoRoot string) string {
	cur := startPath
	info, err := os.Stat(cur)
	if err == nil && !info.IsDir() {
		cur = filepath.Dir(cur)
	}
	absRepo, absErr := filepath.Abs(repoRoot)
	if absErr != nil {
		absRepo = repoRoot
	}
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			return cur
		}
		if cur == absRepo || cur == "/" || cur == "." {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err == nil {
		return repoRoot
	}
	return ""
}

func runThrottledGo(ctx context.Context, name, dir string, niceVal int, stepTimeout time.Duration, goLim policy.LanguageExecutionLimit, goArgs ...string) StepResult {
	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()

	start := time.Now()
	niceBin, niceErr := exec.LookPath("nice")
	var cmd *exec.Cmd
	var cmdDisplay string

	baseEnv := os.Environ()
	env := make([]string, 0, len(baseEnv)+len(goLim.Env)+1)
	env = append(env, baseEnv...)
	for k, v := range goLim.Env {
		env = append(env, k+"="+v)
	}
	// Apply Go parallelism safety limits last so env/overlay cannot bypass GOMAXPROCS cap.
	env = append(env, fmt.Sprintf("GOMAXPROCS=%d", goLim.MaxProcs))

	if niceErr == nil && niceVal > 0 {
		fullArgs := append([]string{"-n", fmt.Sprintf("%d", niceVal), "go"}, goArgs...)
		cmd = exec.CommandContext(stepCtx, niceBin, fullArgs...)
		cmdDisplay = fmt.Sprintf("GOMAXPROCS=%d nice -n %d go %s", goLim.MaxProcs, niceVal, strings.Join(goArgs, " "))
	} else {
		cmd = exec.CommandContext(stepCtx, "go", goArgs...)
		cmdDisplay = fmt.Sprintf("GOMAXPROCS=%d go %s", goLim.MaxProcs, strings.Join(goArgs, " "))
	}
	cmd.Dir = dir
	cmd.Env = env

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	timedOut := errors.Is(stepCtx.Err(), context.DeadlineExceeded)
	rawOut := strings.TrimSpace(buf.String())

	var testOutcomes, pkgOutcomes map[string]string
	out := rawOut
	if name == "go_test" && rawOut != "" {
		testOutcomes, pkgOutcomes, out = parseGoTestJSONOutputDetailed(rawOut)
	}
	if timedOut && out == "" {
		out = fmt.Sprintf("%s timed out after %s", name, stepTimeout)
	}
	out = truncateFailureAware(out, 4000, err != nil)

	return StepResult{
		Name:            name,
		Command:         cmdDisplay,
		Passed:          err == nil,
		TimedOut:        timedOut,
		DurationMS:      time.Since(start).Milliseconds(),
		Output:          out,
		TestOutcomes:    testOutcomes,
		PackageOutcomes: pkgOutcomes,
	}
}

func stepTimeoutDuration(lim policy.ExecutionLimits) time.Duration {
	if lim.StepTimeoutS > 0 {
		return time.Duration(lim.StepTimeoutS) * time.Second
	}
	return 120 * time.Second
}

func truncateHeadTail(s string, headBytes, tailBytes int) string {
	if len(s) <= headBytes+tailBytes {
		return s
	}
	h := headBytes
	for h > 0 && !utf8.RuneStart(s[h]) {
		h--
	}
	tStart := len(s) - tailBytes
	if tStart < h {
		tStart = h
	}
	for tStart < len(s) && !utf8.RuneStart(s[tStart]) {
		tStart++
	}
	return s[:h] + "\n...(middle truncated)...\n" + s[tStart:]
}

func truncateUTF8Prefix(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		if maxBytes <= 0 {
			return ""
		}
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// truncateFailureAware preserves failure diagnostics (--- FAIL:, FAIL summaries, panic stacks,
// race warnings, pytest/vitest failure blocks) instead of blind head/tail slicing that drops middle failures.
func truncateFailureAware(s string, maxBytes int, failed bool) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if !failed {
		head := maxBytes / 4
		return truncateHeadTail(s, head, maxBytes-head)
	}
	lines := strings.Split(s, "\n")
	keep, hitFailure := collectFailureKeepMask(lines)
	if !hitFailure {
		head := maxBytes / 4
		return truncateHeadTail(s, head, maxBytes-head)
	}
	extracted := renderKeptFailureLines(lines, keep)
	if len(extracted) <= maxBytes {
		return extracted
	}
	return prioritizeFailureOutput(extracted, maxBytes)
}

func collectFailureKeepMask(lines []string) ([]bool, bool) {
	keep := make([]bool, len(lines))
	markRange := func(lo, hi int) {
		lo = max(lo, 0)
		hi = min(hi, len(lines)-1)
		for idx := lo; idx <= hi; idx++ {
			keep[idx] = true
		}
	}
	hitFailure := false
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if isPanicOrRaceLine(line) {
			hitFailure = true
			markRange(i-2, i+40)
		} else if isTestFailHeaderLine(line) {
			hitFailure = true
			markRange(i-8, i+16)
		} else if isFailSummaryLine(trim) {
			hitFailure = true
			markRange(i-2, i+6)
		}
	}
	return keep, hitFailure
}

func isPanicOrRaceLine(line string) bool {
	return strings.Contains(line, "panic:") || strings.Contains(line, "fatal error:") ||
		strings.Contains(line, "WARNING: DATA RACE") ||
		strings.Contains(line, "Traceback (most recent call last):")
}

func isTestFailHeaderLine(line string) bool {
	return strings.Contains(line, "--- FAIL:") || strings.Contains(line, "=== FAIL")
}

func isFailSummaryLine(trim string) bool {
	return strings.HasPrefix(trim, "FAIL\t") || strings.HasPrefix(trim, "FAIL ") || trim == "FAIL" ||
		strings.HasPrefix(trim, "FAILED ") || strings.HasPrefix(trim, "AssertionError") ||
		strings.HasPrefix(trim, "FAILURES")
}

func renderKeptFailureLines(lines []string, keep []bool) string {
	var out strings.Builder
	inGap := false
	for i, line := range lines {
		if !keep[i] {
			inGap = true
			continue
		}
		if inGap && out.Len() > 0 {
			out.WriteString("\n...(passing output omitted)...\n")
		}
		inGap = false
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(line)
	}
	return strings.TrimSpace(out.String())
}

func prioritizeFailureOutput(extracted string, maxBytes int) string {
	// If failure blocks alone exceed maxBytes, prioritize high-signal summary/header/panic lines first.
	var priority strings.Builder
	var secondary strings.Builder
	for _, line := range strings.Split(extracted, "\n") {
		trim := strings.TrimSpace(line)
		if isTestFailHeaderLine(line) || isPanicOrRaceLine(line) || isFailSummaryLine(trim) {
			priority.WriteString(line)
			priority.WriteByte('\n')
		} else {
			secondary.WriteString(line)
			secondary.WriteByte('\n')
		}
	}
	pStr := strings.TrimSpace(priority.String())
	if len(pStr) >= maxBytes {
		return truncateUTF8Prefix(pStr, maxBytes-24) + "\n...(failures truncated)"
	}
	rem := maxBytes - len(pStr) - len("\n...(failure details truncated)...\n")
	if rem > 64 && secondary.Len() > 0 {
		sStr := strings.TrimSpace(secondary.String())
		if len(sStr) > rem {
			sStr = truncateUTF8Prefix(sStr, rem) + "\n...(failure details truncated)..."
		}
		return pStr + "\n" + sStr
	}
	return pStr
}

package runner

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func parseGoTestJSONOutput(raw string) (map[string]string, string) {
	outcomes, _, rendered := parseGoTestJSONOutputDetailed(raw)
	return outcomes, rendered
}

func worseOutcome(cur, next string) string {
	rank := func(s string) int {
		switch s {
		case "fail":
			return 3
		case "skip":
			return 2
		case "pass":
			return 1
		default:
			return 0
		}
	}
	if rank(next) > rank(cur) {
		return next
	}
	return cur
}

type goTestEventState struct {
	outcomes    map[string]string
	pkgOutcomes map[string]string
	failedTests map[string]bool
	failedPkgs  map[string]bool
}

func recordGoTestOutcome(outcome string) func(state *goTestEventState, pkg, test string) {
	return func(state *goTestEventState, pkg, test string) {
		if test == "" {
			return
		}
		state.outcomes[test] = worseOutcome(state.outcomes[test], outcome)
		if pkg != "" {
			key := pkg + "#" + test
			state.pkgOutcomes[key] = worseOutcome(state.pkgOutcomes[key], outcome)
		}
	}
}

var eventActionHandlers = map[string]func(state *goTestEventState, pkg, test string){
	"pass": recordGoTestOutcome("pass"),
	"skip": recordGoTestOutcome("skip"),
	"fail": func(state *goTestEventState, pkg, test string) {
		if test != "" {
			recordGoTestOutcome("fail")(state, pkg, test)
			state.failedTests[pkg+"#"+test] = true
		}
		if pkg != "" {
			state.failedPkgs[pkg] = true
		}
	},
}

type goTestLogCollector struct {
	testLogs     map[string]*strings.Builder
	testOrder    []string
	pkgFailLogs  map[string]*strings.Builder
	pkgFailOrder []string
}

func (c *goTestLogCollector) record(pkg, test, output string) {
	if test != "" {
		key := pkg + "#" + test
		b, ok := c.testLogs[key]
		if !ok {
			b = new(strings.Builder)
			c.testLogs[key] = b
			c.testOrder = append(c.testOrder, key)
		}
		if output != "" {
			b.WriteString(output)
		}
		return
	}
	if output != "" && pkg != "" {
		b, ok := c.pkgFailLogs[pkg]
		if !ok {
			b = new(strings.Builder)
			c.pkgFailLogs[pkg] = b
			c.pkgFailOrder = append(c.pkgFailOrder, pkg)
		}
		b.WriteString(output)
	}
}

func (c *goTestLogCollector) renderFailures(state goTestEventState) string {
	if len(state.failedTests) == 0 && len(state.failedPkgs) == 0 {
		return ""
	}
	var failOnly strings.Builder
	for _, k := range c.testOrder {
		if state.failedTests[k] && c.testLogs[k].Len() > 0 {
			failOnly.WriteString(c.testLogs[k].String())
		}
	}
	for _, pkg := range c.pkgFailOrder {
		if state.failedPkgs[pkg] && c.pkgFailLogs[pkg].Len() > 0 {
			failOnly.WriteString(c.pkgFailLogs[pkg].String())
		}
	}
	return strings.TrimSpace(failOnly.String())
}

func parseGoTestJSONOutputDetailed(raw string) (map[string]string, map[string]string, string) {
	state := goTestEventState{
		outcomes:    make(map[string]string),
		pkgOutcomes: make(map[string]string),
		failedTests: make(map[string]bool),
		failedPkgs:  make(map[string]bool),
	}
	logs := goTestLogCollector{
		testLogs:    make(map[string]*strings.Builder),
		pkgFailLogs: make(map[string]*strings.Builder),
	}
	var rendered strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		parseGoTestJSONLine(line, &state, &logs, &rendered)
	}
	outcomes, pkgOutcomes := state.outcomes, state.pkgOutcomes
	if len(outcomes) == 0 {
		outcomes = nil
	}
	if len(pkgOutcomes) == 0 {
		pkgOutcomes = nil
	}
	if failRendered := logs.renderFailures(state); failRendered != "" {
		return outcomes, pkgOutcomes, failRendered
	}
	return outcomes, pkgOutcomes, strings.TrimSpace(rendered.String())
}

func parseGoTestJSONLine(rawLine string, state *goTestEventState, logs *goTestLogCollector, rendered *strings.Builder) {
	line := strings.TrimSpace(rawLine)
	if line == "" {
		return
	}
	var ev struct {
		Package string `json:"Package"`
		Action  string `json:"Action"`
		Test    string `json:"Test"`
		Output  string `json:"Output"`
	}
	if json.Unmarshal([]byte(line), &ev) != nil {
		rendered.WriteString(line)
		rendered.WriteByte('\n')
		return
	}
	logs.record(ev.Package, ev.Test, ev.Output)
	if handler, ok := eventActionHandlers[ev.Action]; ok {
		handler(state, ev.Package, ev.Test)
	}
	if ev.Output != "" {
		rendered.WriteString(ev.Output)
	}
}

// RunNonGoSuites runs available throttled frontend (vitest), Python (pytest), Java (maven/gradle), or C/C++ (ctest) suites
// when changed files include those ecosystems and test manifests exist.
func RunNonGoSuites(ctx context.Context, absRoot string, changedFiles []string, lim policy.ExecutionLimits) []StepResult {
	hasTS, hasPy, hasCPP, hasJava := detectNonGoEcosystems(changedFiles)
	var results []StepResult
	if hasTS {
		if st, ok := runFrontendSuite(ctx, absRoot, lim); ok {
			results = append(results, st)
		}
	}
	if hasPy {
		if st, ok := runPythonSuite(ctx, absRoot, changedFiles, lim); ok {
			results = append(results, st)
		}
	}
	if hasJava {
		if st, ok := runJavaSuite(ctx, absRoot, lim); ok {
			results = append(results, st)
		}
	}
	if hasCPP {
		if st, ok := runCPPSuite(ctx, absRoot, lim); ok {
			results = append(results, st)
		}
	}
	return results
}

func detectNonGoEcosystems(changedFiles []string) (hasTS, hasPy, hasCPP, hasJava bool) {
	for _, f := range changedFiles {
		switch strings.ToLower(filepath.Ext(strings.TrimSpace(f))) {
		case ".ts", ".tsx", ".js", ".jsx", ".mjs":
			hasTS = true
		case ".py":
			hasPy = true
		case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp":
			hasCPP = true
		case ".java":
			hasJava = true
		}
	}
	return hasTS, hasPy, hasCPP, hasJava
}

func runFrontendSuite(ctx context.Context, absRoot string, lim policy.ExecutionLimits) (StepResult, bool) {
	webDir := absRoot
	if _, err := os.Stat(filepath.Join(absRoot, "web", "package.json")); err == nil {
		webDir = filepath.Join(absRoot, "web")
	}
	vitestBin := filepath.Join(webDir, "node_modules", ".bin", "vitest")
	if _, err := os.Stat(vitestBin); err != nil {
		return StepResult{}, false
	}
	feLim := lim.LanguageLimit("frontend")
	workers := feLim.MaxWorkers
	if workers <= 0 {
		workers = 2
	}
	return RunThrottledLangCommand(ctx, "frontend_test", webDir, "frontend", lim, vitestBin, "run", "--maxWorkers="+strconv.Itoa(workers)), true
}

func runPythonSuite(ctx context.Context, absRoot string, changedFiles []string, lim policy.ExecutionLimits) (StepResult, bool) {
	pytestBin := ""
	if venvBin := filepath.Join(absRoot, ".venv", "bin", "pytest"); fileExists(venvBin) {
		pytestBin = venvBin
	} else if bin, err := exec.LookPath("pytest"); err == nil {
		pytestBin = bin
	}
	if pytestBin == "" {
		return StepResult{}, false
	}
	if _, hasTests := os.Stat(filepath.Join(absRoot, "tests")); hasTests != nil && !hasPyTestFiles(changedFiles) {
		return StepResult{}, false
	}
	pyLim := lim.LanguageLimit("python")
	pyArgs := []string{"-q"}
	if pyLim.MaxWorkers > 0 && pytestSupportsXdist(ctx, pytestBin) {
		pyArgs = append(pyArgs, "-n", strconv.Itoa(pyLim.MaxWorkers))
	}
	st := RunThrottledLangCommand(ctx, "python_test", absRoot, "python", lim, pytestBin, pyArgs...)
	if !st.Passed && strings.Contains(st.Output, "no tests ran") {
		st.Passed = true
		st.Skipped = true
		st.SkipReason = "pytest collected 0 tests"
	}
	return st, true
}

func runJavaSuite(ctx context.Context, absRoot string, lim policy.ExecutionLimits) (StepResult, bool) {
	javaLim := lim.LanguageLimit("java")
	workers := javaLim.MaxWorkers
	if workers <= 0 {
		workers = 2
	}
	workerStr := strconv.Itoa(workers)
	if _, err := os.Stat(filepath.Join(absRoot, "pom.xml")); err == nil {
		if mvnBin := resolveWrapperOrPath(absRoot, "mvnw", "mvn"); mvnBin != "" {
			return RunThrottledLangCommand(ctx, "java_test", absRoot, "java", lim, mvnBin, "-B", "-T", workerStr, "test"), true
		}
		return StepResult{Name: "java_test", Passed: true, Skipped: true, SkipReason: "pom.xml found but no mvnw/mvn runner"}, true
	}
	if fileExists(filepath.Join(absRoot, "build.gradle")) || fileExists(filepath.Join(absRoot, "build.gradle.kts")) {
		if grBin := resolveWrapperOrPath(absRoot, "gradlew", "gradle"); grBin != "" {
			return RunThrottledLangCommand(ctx, "java_test", absRoot, "java", lim, grBin, "--max-workers="+workerStr, "test"), true
		}
		return StepResult{Name: "java_test", Passed: true, Skipped: true, SkipReason: "gradle config found but no gradlew/gradle runner"}, true
	}
	return StepResult{}, false
}

func resolveWrapperOrPath(absRoot, wrapper, binName string) string {
	if w := filepath.Join(absRoot, wrapper); fileExists(w) {
		return w
	}
	if b, err := exec.LookPath(binName); err == nil {
		return b
	}
	return ""
}

func runCPPSuite(ctx context.Context, absRoot string, lim policy.ExecutionLimits) (StepResult, bool) {
	for _, buildDir := range []string{filepath.Join(absRoot, "build"), filepath.Join(absRoot, "out", "build")} {
		if _, err := os.Stat(filepath.Join(buildDir, "CTestTestfile.cmake")); err == nil {
			if ctestBin, lookErr := exec.LookPath("ctest"); lookErr == nil {
				cppLim := lim.LanguageLimit("cpp")
				jobs := cppLim.Jobs
				if jobs <= 0 {
					jobs = 2
				}
				return RunThrottledLangCommand(ctx, "cpp_test", buildDir, "cpp", lim, ctestBin, "--output-on-failure", "-j"+strconv.Itoa(jobs)), true
			}
			return StepResult{}, false
		}
	}
	return StepResult{}, false
}

func pytestSupportsXdist(ctx context.Context, pytestBin string) bool {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, pytestBin, "--help").CombinedOutput()
	return err == nil && strings.Contains(string(out), "-n numprocesses")
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func hasPyTestFiles(files []string) bool {
	for _, f := range files {
		low := strings.ToLower(filepath.Base(f))
		if strings.HasPrefix(low, "test_") && strings.HasSuffix(low, ".py") || strings.HasSuffix(low, "_test.py") {
			return true
		}
	}
	return false
}

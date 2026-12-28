package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestRunGoSuiteWithThrottledDefaults(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/demo\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "math.go"), []byte("package demo\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "math_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) { if Add(1,2) != 3 { t.Fatal(\"bad\") } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	lim := policy.DefaultPolicy().ExecutionLimits
	steps := RunGoSuite(context.Background(), tmp, []string{"."}, nil, false, lim)
	if len(steps) != 4 {
		t.Fatalf("expected 4 steps (build, vet, test, race-skipped), got %d", len(steps))
	}
	for _, st := range steps {
		if !st.Passed {
			t.Fatalf("expected step %s to pass, output:\n%s", st.Name, st.Output)
		}
		if st.Name == "go_build" && !strings.Contains(st.Command, "go test -run=^$") {
			t.Fatalf("expected v2 go_build step to compile prod+test files via `go test -run=^$`, got %q", st.Command)
		}
		if st.Name == "go_vet" && !strings.Contains(st.Command, "go vet") {
			t.Fatalf("expected go_vet step to invoke `go vet`, got %q", st.Command)
		}
		if st.Name == "go_test" && (!strings.Contains(st.Command, "GOMAXPROCS=2") || !strings.Contains(st.Command, "-p=2") || !strings.Contains(st.Command, "-cpu=2")) {
			t.Fatalf("expected throttled command flags, got %q", st.Command)
		}
		if st.Name == "go_test_race" && !st.Skipped {
			t.Fatalf("expected go_test_race skipped when no concurrent packages, got %+v", st)
		}
	}

	// Verify broken test file fails compilation in go_build (`go test -run=^$`), which `go build` alone would miss.
	brokenTmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(brokenTmp, "go.mod"), []byte("module example.com/brokentest\n\ngo 1.25\n"), 0o644)
	_ = os.WriteFile(filepath.Join(brokenTmp, "ok.go"), []byte("package brokentest\nfunc OK() int { return 1 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(brokenTmp, "ok_test.go"), []byte("package brokentest\nimport \"testing\"\nfunc TestBroken(t *testing.T) { _ = UndefinedSymbol() }\n"), 0o644)
	brokenSteps := RunGoSuite(context.Background(), brokenTmp, []string{"."}, nil, false, lim)
	if len(brokenSteps) == 0 || brokenSteps[0].Name != "go_build" || brokenSteps[0].Passed {
		t.Fatalf("expected go test -run=^$ compile step to fail on broken *_test.go, got %+v", brokenSteps)
	}

	if !strings.Contains(ThrottledPrefixForLanguage("cpp", lim), "ctest -j2") ||
		!strings.Contains(ThrottledPrefixForLanguage("java", lim), "-Xmx4096m") ||
		!strings.Contains(ThrottledPrefixForLanguage("frontend", lim), "--maxWorkers=2") {
		t.Fatal("unexpected multi-language throttled prefix")
	}
}

func TestTestOnlyPackageBuildTSkipOutcomeAndUTF8Truncation(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/testonly\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e2eDir := filepath.Join(tmp, "tests", "e2e")
	if err := os.MkdirAll(e2eDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e2eDir, "e2e_test.go"), []byte(`package e2e
import "testing"
func TestWillSkip(t *testing.T) { t.Skip("no network") }
func TestWillPass(t *testing.T) {}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	lim := policy.DefaultPolicy().ExecutionLimits
	steps := RunGoSuite(context.Background(), tmp, []string{"./tests/e2e"}, nil, false, lim)
	var testStep StepResult
	for _, st := range steps {
		if !st.Passed {
			t.Fatalf("expected test-only pkg step %s to pass, out:\n%s", st.Name, st.Output)
		}
		if st.Name == "go_test" {
			testStep = st
		}
	}
	if testStep.TestOutcomes["TestWillSkip"] != "skip" || testStep.TestOutcomes["TestWillPass"] != "pass" {
		t.Fatalf("expected TestOutcomes to distinguish skip vs pass, got %+v", testStep.TestOutcomes)
	}

	// Ensure head/tail truncation never slices through a multi-byte UTF-8 character.
	longUTF8 := strings.Repeat("中", 2000)
	tr := truncateHeadTail(longUTF8, 100, 100)
	if !utf8.ValidString(tr) {
		t.Fatalf("expected truncateHeadTail to preserve valid UTF-8, got invalid string")
	}
}

func TestRunnerCount1AndFailureAwareLogTruncation(t *testing.T) {
	// 1. Verify go_test and go_test_race both include -count=1 by default.
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/count1\n\ngo 1.25\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "conc.go"), []byte("package count1\nimport \"sync\"\nvar mu sync.Mutex\nfunc Touch() { mu.Lock(); defer mu.Unlock() }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "conc_test.go"), []byte("package count1\nimport \"testing\"\nfunc TestTouch(t *testing.T) { Touch() }\n"), 0o644)

	lim := policy.DefaultPolicy().ExecutionLimits
	steps := RunGoSuite(context.Background(), tmp, []string{"."}, []string{"."}, false, lim)
	sawTest, sawRace := false, false
	for _, st := range steps {
		if !st.Passed {
			t.Fatalf("expected step %s to pass, out=%s", st.Name, st.Output)
		}
		if st.Name == "go_test" {
			sawTest = true
			if !strings.Contains(st.Command, "-count=1") {
				t.Fatalf("expected go_test command to include -count=1, got %q", st.Command)
			}
		}
		if st.Name == "go_test_race" {
			sawRace = true
			if !strings.Contains(st.Command, "-count=1") {
				t.Fatalf("expected go_test_race command to include -count=1, got %q", st.Command)
			}
		}
	}
	if !sawTest || !sawRace {
		t.Fatalf("expected both go_test and go_test_race executed, got %+v", steps)
	}

	// 2. Verify failure-aware truncation preserves middle --- FAIL:, assertion, panic stack, and FAIL summary.
	var noisy strings.Builder
	for i := 0; i < 80; i++ {
		noisy.WriteString("=== RUN   TestPassBefore\n--- PASS: TestPassBefore (0.00s) padding=中文日志数据0123456789abcdef\n")
	}
	noisy.WriteString("=== RUN   TestMiddleFailure\n")
	noisy.WriteString("    service_test.go:42: expected status 200, got 500\n")
	noisy.WriteString("--- FAIL: TestMiddleFailure (0.01s)\n")
	noisy.WriteString("panic: runtime error: invalid memory address or nil pointer dereference\n")
	noisy.WriteString("goroutine 19 [running]:\n")
	noisy.WriteString("example.com/pkg.Handle(0x0)\n")
	noisy.WriteString("\t/repo/pkg/handler.go:88 +0x24\n")
	noisy.WriteString("FAIL\texample.com/pkg\t0.123s\n")
	for i := 0; i < 120; i++ {
		noisy.WriteString("=== RUN   TestPassAfter\n--- PASS: TestPassAfter (0.00s) trailing_noise_0123456789abcdef\n")
	}

	out := truncateFailureAware(noisy.String(), 4000, true)
	if !utf8.ValidString(out) {
		t.Fatalf("expected valid UTF-8 from truncateFailureAware")
	}
	for _, want := range []string{
		"--- FAIL: TestMiddleFailure",
		"expected status 200, got 500",
		"panic: runtime error",
		"handler.go:88",
		"FAIL\texample.com/pkg",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected failure-aware truncation to retain %q, got:\n%s", want, out)
		}
	}

	// 3. Verify go test -json failure extraction surfaces failing test output even when passing tests spam logs.
	failDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(failDir, "go.mod"), []byte("module example.com/faillog\n\ngo 1.25\n"), 0o644)
	_ = os.WriteFile(filepath.Join(failDir, "fail_test.go"), []byte(`package faillog
import (
	"strings"
	"testing"
)
func TestBroken(t *testing.T) {
	t.Fatalf("critical_assertion_marker_991")
}
func TestNoisyPass(t *testing.T) {
	for i := 0; i < 200; i++ {
		t.Log(strings.Repeat("x", 100))
	}
}
`), 0o644)
	failSteps := RunGoSuite(context.Background(), failDir, []string{"."}, nil, false, lim)
	var failTestStep StepResult
	for _, st := range failSteps {
		if st.Name == "go_test" {
			failTestStep = st
		}
	}
	if failTestStep.Passed {
		t.Fatalf("expected go_test to fail")
	}
	if !strings.Contains(failTestStep.Output, "--- FAIL: TestBroken") || !strings.Contains(failTestStep.Output, "critical_assertion_marker_991") {
		t.Fatalf("expected failing go_test output to preserve --- FAIL and assertion marker, got:\n%s", failTestStep.Output)
	}
}

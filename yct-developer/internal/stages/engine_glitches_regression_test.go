package stages

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

// TestGlitch1_PureTypePackageNoMissingTestsFP verifies that pure declarative Go packages
// (containing only type/const/var/struct/interface definitions with zero FuncDecl/FuncLit)
// do NOT trigger false-positive missing_tests_for_changed_code, while executable packages still do.
func TestGlitch1_PureTypePackageNoMissingTestsFP(t *testing.T) {
	ctx := context.Background()
	ca := yctca.NewClient()
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil

	repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/puretypes\n\ngo 1.25.0\n",
	})
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "models"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "models", "types.go"), []byte(`package models

import "time"

const DefaultBatchSize = 100

var ErrNotFoundCode = "NOT_FOUND"

type RecordStatus string

type Record struct {
	ID        string       `+"`json:\"id\"`"+`
	Status    RecordStatus `+"`json:\"status\"`"+`
	CreatedAt time.Time    `+"`json:\"created_at\"`"+`
}

type Store interface {
	Get(id string) (Record, error)
}
`), 0o644)

	repPure, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SessionID: "g1-pure"}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight pure type package error: %v", err)
	}
	for _, iss := range repPure.Issues {
		if iss.RuleID == policy.RuleMissingTestsForChange {
			t.Fatalf("pure type/const/var package MUST NOT emit missing_tests_for_changed_code, got %+v", iss)
		}
	}

	// Counterexample 1: adding a package with an executable func MUST still report missing_tests_for_changed_code.
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "logic"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "logic", "calc.go"), []byte(`package logic

func Add(a, b int) int { return a + b }
`), 0o644)
	repExec, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SessionID: "g1-exec"}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight exec package error: %v", err)
	}
	foundLogic := false
	for _, iss := range repExec.Issues {
		if iss.RuleID == policy.RuleMissingTestsForChange {
			if iss.File == "pkg/models" {
				t.Fatalf("pkg/models must remain exempt from missing_tests_for_changed_code, got %+v", iss)
			}
			if iss.File == "pkg/logic" {
				foundLogic = true
			}
		}
	}
	if !foundLogic {
		t.Fatalf("expected missing_tests_for_changed_code for executable package pkg/logic, got issues=%+v", repExec.Issues)
	}
}

// TestGlitch2_PostTestFilesNotDoubleCounted verifies post.go:355/417/476 never double-counts
// test files in both auditedCodeFiles (ast_parse audited=N) and SkippedFiles (skipped=M).
func TestGlitch2_PostTestFilesNotDoubleCounted(t *testing.T) {
	ctx := context.Background()
	ca := yctca.NewClient()
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil

	repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/nodoublecount\n\ngo 1.25.0\n",
	})
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "calc"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "calc", "calc.go"), []byte("package calc\n\nfunc Sum(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "calc", "calc_test.go"), []byte("package calc\n\nimport \"testing\"\n\nfunc TestSum(t *testing.T) { if Sum(1, 2) != 3 { t.Fail() } }\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(repo, "pyapp"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "pyapp", "math_util.py"), []byte("def add(a: int, b: int) -> int:\n    return a + b\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "pyapp", "test_math_util.py"), []byte("def test_add():\n    assert 1 + 1 == 2\n"), 0o644)

	rep, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SessionID: "g2-count"}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight error: %v", err)
	}
	chk, ok := rep.Checks["ast_parse"]
	if !ok {
		t.Fatalf("missing ast_parse check: %+v", rep.Checks)
	}
	// Total changed code files = 4: 2 first-party (calc.go, math_util.py) + 2 test_or_fixture (calc_test.go, test_math_util.py).
	// audited + skipped MUST equal 4 (audited=2 skipped=2), NEVER audited=4 skipped=2.
	if chk.Detail != "audited=2 skipped=2" {
		t.Fatalf("expected ast_parse detail 'audited=2 skipped=2' (zero test double-counting), got %q (skipped_files=%+v)", chk.Detail, rep.SkippedFiles)
	}
	if rep.FileAudit.SkippedTotal != 2 || rep.FileAudit.SkippedByClass[string(analyzer.FileClassTestFixture)] != 2 {
		t.Fatalf("expected SkippedTotal=2 and test_or_fixture=2, got %+v", rep.FileAudit)
	}
}

// TestGlitch3_SameSessionMultiTurnPreDedupNoFalseAlert verifies that running multiple Pre-Flight
// rounds in the SAME session never triggers false pre_rule_resolution_missing alerts due to
// session dedup rotating rules out of rep.Retrieval.Rules or pulling spillover core rules in.
func TestGlitch3_SameSessionMultiTurnPreDedupNoFalseAlert(t *testing.T) {
	ctx := context.Background()
	ca := yctca.NewClient()
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil

	// Configure offline retrieval with DedupWithinSession enabled.
	repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/multiturnpre\n\ngo 1.25.0\n",
		".yct-dev/policy.yaml": strings.Join([]string{
			"mode: balanced",
			"retrieval:",
			"  qdrant_url: http://127.0.0.1:1",
			"  top_k: 6",
			"  dedup_within_session: true",
		}, "\n") + "\n",
		"pkg/svc/worker.go": `package svc

import (
	"context"
	"sync"
)

type Worker struct {
	mu sync.Mutex
}

func (w *Worker) Run(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return ctx.Err()
}
`,
	})

	// Turn 1: probe initial rules and submit an approved plan resolving retrieved rules.
	basePlan := PlanInput{
		ID:               "turn-1",
		Title:            "Refactor worker mutex concurrency guard",
		Summary:          "Refine mutex critical section and goroutine context handling",
		Keywords:         []string{"mutex", "goroutine", "context", "error"},
		TargetFiles:      []string{"pkg/svc/worker.go"},
		TargetSymbols:    []string{"Worker.Run"},
		DesignPattern:    "Direct struct method with mutex guard",
		FlowOutline:      "Worker.Run acquires mutex, validates context, releases via defer Unlock",
		ConcurrencyNotes: "Single mutex acquired via defer Unlock without holding across I/O",
		ErrorContract:    "Return ctx.Err() wrapped cleanly without silent drop",
	}

	probeRep, err := RunPreFlightWithOptions(ctx, repo, basePlan, PreOptions{
		SessionID: "sess-multiturn-glitch3",
		ReadOnly:  true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("probe pre error: %v", err)
	}
	if len(probeRep.Retrieval.Rules) == 0 {
		t.Fatalf("expected non-empty builtin rules from offline probe")
	}

	// Build rule_resolutions for ALL core applicable constraints + first non-core retrieved rule from Turn 1.
	var resolutions []RuleResolution
	seenRes := map[string]bool{}
	addRes := func(id string) {
		if id == "" || seenRes[id] {
			return
		}
		seenRes[id] = true
		resolutions = append(resolutions, RuleResolution{
			RuleID:       id,
			Status:       "adopt",
			TargetSymbol: "Worker.Run",
			Invariant:    "Enforce explicit context propagation and defer Unlock without blocking I/O",
			TestName:     "pkg/svc#TestWorkerRun",
		})
	}
	for _, r := range probeRep.Retrieval.ApplicableConstraints {
		addRes(r.ID)
	}
	// Also bind a non-core suggestion from Turn 1; its resolution stays valid after dedup.
	turn1FirstRuleID := probeRep.Retrieval.Rules[0].ID
	addRes(turn1FirstRuleID)

	plan1 := basePlan
	plan1.ID = "turn-1-approved"
	plan1.RuleResolutions = resolutions
	rep1, err := RunPreFlightWithOptions(ctx, repo, plan1, PreOptions{
		SessionID:          "sess-multiturn-glitch3",
		RequireResolutions: true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("Turn 1 pre error: %v", err)
	}
	if rep1.ExitCode != 0 {
		t.Fatalf("Turn 1 expected approved exit 0, got exit=%d issues=%+v", rep1.ExitCode, rep1.Issues)
	}

	// Turn 2 (SAME session): dedup_skipped > 0 suppresses Turn 1 without replacing its suggestions.
	// Submitting Turn 2 plan referencing Turn 1's rule_resolutions MUST NOT emit false pre_rule_resolution_missing!
	plan2 := basePlan
	plan2.ID = "turn-2-followup"
	plan2.RuleResolutions = resolutions
	rep2, err := RunPreFlightWithOptions(ctx, repo, plan2, PreOptions{
		SessionID:          "sess-multiturn-glitch3",
		RequireResolutions: true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("Turn 2 pre error: %v", err)
	}
	if rep2.Retrieval.DedupSkipped == 0 {
		t.Fatalf("expected Turn 2 in same session to exercise dedup (DedupSkipped > 0), got 0")
	}
	if len(rep2.Retrieval.Rules) != 0 {
		ids := make([]string, 0, len(rep2.Retrieval.Rules))
		for _, r := range rep2.Retrieval.Rules {
			ids = append(ids, r.ID)
		}
		t.Errorf("same plan should not rotate in lower-ranked suggestions: %v", ids)
	}
	const fresh = "sess-unapproved-draft"
	invalid := basePlan
	invalid.ID = "unapproved-draft"
	failed, err := RunPreFlightWithOptions(ctx, repo, invalid, PreOptions{SessionID: fresh, RequireResolutions: true}, ca, ret)
	if err != nil || failed.ExitCode == 0 {
		t.Fatalf("expected rejected draft: exit=%d issues=%+v err=%v", failed.ExitCode, failed.Issues, err)
	}
	plan1.ID = "approved-after-draft"
	approved, err := RunPreFlightWithOptions(ctx, repo, plan1, PreOptions{SessionID: fresh, RequireResolutions: true}, ca, ret)
	if err != nil || approved.ExitCode != 0 || approved.Retrieval.DedupSkipped != 0 || len(approved.Retrieval.Rules) == 0 || approved.Retrieval.Rules[0].ID != turn1FirstRuleID {
		t.Fatalf("rejected draft must not contaminate a fresh approval: exit=%d retrieval=%+v err=%v", approved.ExitCode, approved.Retrieval, err)
	}

	for _, iss := range rep2.Issues {
		if iss.RuleID == policy.RulePreRuleResolutionMissing {
			t.Fatalf("Turn 2 same-session multi-turn pre MUST NOT emit false dedup alert %s: %+v", iss.RuleID, iss)
		}
	}
	if rep2.ExitCode != 0 {
		t.Fatalf("Turn 2 expected exit 0 without false dedup alerts, got exit=%d issues=%+v", rep2.ExitCode, rep2.Issues)
	}
}

// TestGlitch4_FileClassifierExcludesVenvAndVirtualEnvs verifies .venv/, venv/, .tox/,
// site-packages/, and pyvenv.cfg directories are excluded from walking and classified as
// vendored_or_third_party so third-party Python dependencies are never false-scanned.
func TestGlitch4_FileClassifierExcludesVenvAndVirtualEnvs(t *testing.T) {
	repo := initTempGitRepo(t, map[string]string{
		"app/main.py": "def greet(name: str) -> str:\n    return f'hello {name}'\n",
	})

	// Create .venv/, custom_env/ (with pyvenv.cfg), and .tox/ containing dangerous 3rd-party code that would fail security rules if scanned.
	venvPkg := filepath.Join(repo, ".venv", "lib", "python3.12", "site-packages", "thirdparty", "evil.py")
	_ = os.MkdirAll(filepath.Dir(venvPkg), 0o755)
	_ = os.WriteFile(filepath.Join(repo, ".venv", "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o644)
	_ = os.WriteFile(venvPkg, []byte("import subprocess\nsubprocess.Popen('ls', shell=True)\neval('1+1')\n"), 0o644)

	customVenv := filepath.Join(repo, "my_py_env", "lib", "python3.12", "site-packages", "lib", "mod.py")
	_ = os.MkdirAll(filepath.Dir(customVenv), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "my_py_env", "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o644)
	_ = os.WriteFile(customVenv, []byte("eval('boom')\n"), 0o644)

	toxFile := filepath.Join(repo, ".tox", "py312", "lib", "mod.py")
	_ = os.MkdirAll(filepath.Dir(toxFile), 0o755)
	_ = os.WriteFile(toxFile, []byte("eval('tox')\n"), 0o644)

	clf := analyzer.NewRepoFileClassifier(repo, policy.DefaultPolicy().Runtime)

	if !clf.ShouldSkipWalkDir(".venv") {
		t.Fatal("ShouldSkipWalkDir must skip .venv")
	}
	if !clf.ShouldSkipWalkDir(".tox") {
		t.Fatal("ShouldSkipWalkDir must skip .tox")
	}
	if !clf.ShouldSkipWalkDir("my_py_env") {
		t.Fatal("ShouldSkipWalkDir must skip directory with pyvenv.cfg marker")
	}
	if clf.ShouldSkipWalkDir("app") {
		t.Fatal("ShouldSkipWalkDir must NOT skip first-party app/")
	}

	for _, rel := range []string{
		".venv/lib/python3.12/site-packages/thirdparty/evil.py",
		"my_py_env/lib/python3.12/site-packages/lib/mod.py",
		".tox/py312/lib/mod.py",
	} {
		cls := clf.ClassifyFile(rel, []byte("eval('x')\n"))
		if cls.Classification != analyzer.FileClassVendored {
			t.Fatalf("expected %s to classify as vendored_or_third_party, got %+v", rel, cls)
		}
	}

	// Verify collectAllRepoFiles skips all virtual environments and never scans .venv third-party deps.
	allFiles := collectAllRepoFiles(repo, clf)
	for _, f := range allFiles {
		if strings.HasPrefix(f, ".venv/") || strings.HasPrefix(f, "my_py_env/") || strings.HasPrefix(f, ".tox/") {
			t.Fatalf("collectAllRepoFiles leaked virtualenv file %q", f)
		}
	}

	// Verify AuditAll PostFlight on repo produces 0 security blocks from .venv!
	ca := yctca.NewClient()
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil
	rep, err := RunPostFlight(context.Background(), repo, PostOptions{AuditAll: true, SkipExec: true, SessionID: "g4-venv"}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight AuditAll error: %v", err)
	}
	if rep.ExitCode != 0 {
		t.Fatalf("expected 0 blocks when .venv contains 3rd-party eval/shell=True, got exit=%d issues=%+v", rep.ExitCode, rep.Issues)
	}
}

// TestDocsOnlyVsContractConfigClassification verifies RFC P0-A: pure docs classify as docs_only,
// while contract/schema/infra configs NEVER get skipped as docs_only.
func TestDocsOnlyVsContractConfigClassification(t *testing.T) {
	clf := analyzer.NewRepoFileClassifier(t.TempDir(), policy.DefaultPolicy().Runtime)

	for _, doc := range []string{"README.md", "docs/architecture.md", "CHANGELOG.txt", "notes/guide.rst"} {
		cls := clf.ClassifyFile(doc, []byte("# doc\n"))
		if cls.Classification != analyzer.FileClassDocsOnly {
			t.Fatalf("expected %s -> docs_only, got %+v", doc, cls)
		}
	}
	for _, contract := range []string{
		"migrations/001_init.sql",
		"api/openapi.yaml",
		"proto/order.proto",
		"Dockerfile",
		"docker-compose.yml",
		"deploy/nginx.conf",
		"k8s/deployment.yaml",
		"ops/sysctl.conf",
	} {
		cls := clf.ClassifyFile(contract, []byte("key: value\n"))
		if cls.Classification == analyzer.FileClassDocsOnly {
			t.Fatalf("contract/config %s MUST NEVER be classified as docs_only, got %+v", contract, cls)
		}
		if !analyzer.IsContractOrConfigFile(contract) {
			t.Fatalf("expected IsContractOrConfigFile(%q) == true", contract)
		}
	}
}

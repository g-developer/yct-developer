package stages

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

type stubCARunner struct{}

func (stubCARunner) Run(_ context.Context, _ string, _ string, args ...string) ([]byte, []byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "coverage"):
		return []byte(`{"root":".","summary":{"files":4,"codegraph_indexed":4,"serena_indexed":4,"stale":0,"gaps":0,"codegraph_policy":{"state":"verified"}}}`), nil, nil
	case strings.Contains(joined, "prior"):
		return []byte(`{"keywords":["counter"],"verdict":"FOUND","counts":{"candidates":1,"docs":0},"symbols":[{"symbol":"NewCounter","path":"pkg/counter/counter.go","line":10}]}`), nil, nil
	case strings.Contains(joined, "node ") && strings.Contains(joined, " -f "):
		return []byte("**pkg/counter/counter.go** — 3 symbols, used by 1 files: pkg/counter/counter_test.go"), nil, nil
	case strings.Contains(joined, "node "):
		return []byte("**NewCounter** (function)\n**Called by ←** main (main.go:8)"), nil, nil
	case strings.Contains(joined, "context "):
		return []byte(`{"query":"NewCounter","nodes":[{"id":"fn:NewCounter","kind":"function","name":"NewCounter","qualifiedName":"NewCounter","filePath":"pkg/counter/counter.go","startLine":10},{"id":"fn:main","kind":"function","name":"main","qualifiedName":"main","filePath":"main.go","startLine":8}],"edges":[{"source":"fn:main","target":"fn:NewCounter","kind":"calls","line":8}],"relatedFiles":["pkg/counter/counter.go","main.go"],"stats":{"nodeCount":2,"edgeCount":1,"fileCount":2}}`), nil, nil
	default:
		return nil, nil, nil
	}
}

func TestDetectQueryLanguagesNestedGoModuleFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rootMod  bool
		childMod bool
		deepMod  bool
		wantGo   bool
	}{
		{name: "root-only", rootMod: true, wantGo: true},
		{name: "child-only", childMod: true, wantGo: true},
		{name: "root-and-child", rootMod: true, childMod: true, wantGo: true},
		{name: "second-level-negative", deepMod: true, wantGo: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.rootMod {
				if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module root\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.childMod {
				if err := os.MkdirAll(filepath.Join(root, "child"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "child", "go.mod"), []byte("module child\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.deepMod {
				if err := os.MkdirAll(filepath.Join(root, "child", "deep"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "child", "deep", "go.mod"), []byte("module deep\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			langs := detectQueryLanguages(root, nil)
			got := false
			for _, lang := range langs {
				if lang == "go" {
					got = true
				}
			}
			if got != tc.wantGo {
				t.Fatalf("languages=%v wantGo=%v", langs, tc.wantGo)
			}
		})
	}
}

func setupTempGoGitRepo(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = tmp
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init")
	run("config", "user.email", "test@local")
	run("config", "user.name", "Test")

	if err := os.MkdirAll(filepath.Join(tmp, "pkg", "counter"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/e2edemo\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg", "counter", "counter.go"), []byte(`package counter

import "sync"

type Counter struct {
	mu sync.Mutex
	n  int
}

func NewCounter() *Counter { return &Counter{} }

func (c *Counter) Inc() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return c.n
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg", "counter", "counter_test.go"), []byte(`package counter

import (
	"sync"
	"testing"
)

func TestCounterConcurrent(t *testing.T) {
	c := NewCounter()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Inc()
		}()
	}
	wg.Wait()
	if c.Inc() != 5 {
		t.Fatalf("expected 5")
	}
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	run("add", ".")
	run("commit", "-m", "initial")
	return tmp
}

func TestEndToEndPreInPostLifecycle(t *testing.T) {
	repo := setupTempGoGitRepo(t)
	ca := &yctca.Client{
		Runner:        stubCARunner{},
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
	}
	ret := retrieval.NewEngine()
	ctx := context.Background()

	// 1. Pre-Flight missing reuse declaration when prior candidate exists -> BLOCK.
	badPlan := PlanInput{
		ID:            "p-bad",
		Title:         "Add counter increment helper",
		Keywords:      []string{"counter"},
		TargetFiles:   []string{"pkg/counter/counter.go"},
		TargetSymbols: []string{"NewCounter"},
		FlowOutline:   "Inc acquires mutex, increments, returns count",
		ErrorContract: "non-failing counter",
	}
	repBad, err := RunPreFlight(ctx, repo, badPlan, "sess-e2e", ca, ret)
	if err != nil {
		t.Fatalf("RunPreFlight error: %v", err)
	}
	if repBad.Status != StatusBlock || repBad.ExitCode != 2 {
		t.Fatalf("expected BLOCK on missing reuse_symbols when prior found candidates, got %+v", repBad)
	}

	// 2. Valid Pre-Flight plan -> PASS with 10 rules.
	goodPlan := badPlan
	goodPlan.ID = "p-good"
	goodPlan.ReuseSymbols = []string{"NewCounter"}
	repPre, err := RunPreFlight(ctx, repo, goodPlan, "sess-e2e", ca, ret)
	if err != nil {
		t.Fatalf("RunPreFlight good error: %v", err)
	}
	if repPre.Status != StatusPass || repPre.ExitCode != 0 {
		t.Fatalf("expected PASS on good plan, got status=%s issues=%+v", repPre.Status, repPre.Issues)
	}
	if len(repPre.Retrieval.Rules) != 10 {
		t.Fatalf("expected Top-10 rules in Pre-Flight, got %d", len(repPre.Retrieval.Rules))
	}

	// 3. In-Flight hook catches sync.Mutex passed by value -> BLOCK.
	badInline := []byte(`package counter
import "sync"
func BadCopy(mu sync.Mutex) { mu.Lock(); mu.Unlock() }
`)
	repHookBad, err := RunInFlight(ctx, repo, "pkg/counter/counter.go", badInline, "sess-e2e", ca, ret)
	if err != nil {
		t.Fatalf("RunInFlight bad error: %v", err)
	}
	if repHookBad.Status != StatusBlock || repHookBad.ExitCode != 2 {
		t.Fatalf("expected BLOCK on mutex-by-value in hook, got status=%s issues=%+v", repHookBad.Status, repHookBad.Issues)
	}

	// 4. Write clean change referencing NewCounter, pass In-Flight hook and Post-Flight throttled build/vet/test/race!
	cleanSrc := []byte(`package counter

import "sync"

type Counter struct {
	mu sync.Mutex
	n  int
}

func NewCounter() *Counter { return &Counter{} }

func NewCounterWithStart(start int) *Counter {
	c := NewCounter()
	c.n = start
	return c
}

func (c *Counter) Inc() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return c.n
}
`)
	targetFile := filepath.Join(repo, "pkg", "counter", "counter.go")
	if err := os.WriteFile(targetFile, cleanSrc, 0o644); err != nil {
		t.Fatal(err)
	}

	repHookOK, err := RunInFlight(ctx, repo, "pkg/counter/counter.go", nil, "sess-e2e", ca, ret)
	if err != nil {
		t.Fatalf("RunInFlight ok error: %v", err)
	}
	if repHookOK.Status == StatusBlock {
		t.Fatalf("unexpected BLOCK in clean hook: %+v", repHookOK.Issues)
	}

	repPost, err := RunPostFlight(ctx, repo, PostOptions{
		PlanID:    "p-good",
		SessionID: "sess-e2e",
	}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight error: %v", err)
	}
	if repPost.Status != StatusPass || repPost.ExitCode != 0 {
		t.Fatalf("expected PASS in Post-Flight, got status=%s issues=%+v exec=%+v", repPost.Status, repPost.Issues, repPost.Execution)
	}
	if len(repPost.Retrieval.Rules) != 10 {
		t.Fatalf("expected Top-10 rules in Post-Flight, got %d", len(repPost.Retrieval.Rules))
	}
	sawRace := false
	for _, st := range repPost.Execution {
		if !st.Passed {
			t.Fatalf("expected execution step %s pass, output=%s", st.Name, st.Output)
		}
		if st.Name == "go_test_race" && !st.Skipped {
			sawRace = true
		}
	}
	if !sawRace {
		t.Fatalf("expected targeted -race to execute on concurrent counter package: %+v", repPost.Execution)
	}
}

func TestParseHookInputFromClaudePayload(t *testing.T) {
	raw := `{"session_id":"abc","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"pkg/a.go","content":"package a\n"}}`
	hi, ok := ParseHookInput([]byte(raw))
	if !ok {
		t.Fatal("expected ParseHookInput true")
	}
	if hi.SessionID != "abc" || hi.EffectiveFile() != "pkg/a.go" || hi.ToolInput.Content == nil || *hi.ToolInput.Content == "" {
		t.Fatalf("unexpected hook input: %+v", hi)
	}
	_ = policy.DefaultTopK
}

func TestPreFlightDesignAndPostPatternConformance(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := setupTempGoGitRepo(t)
	ifaceFile := filepath.Join(repo, "pkg", "counter", "iface.go")
	if err := os.WriteFile(ifaceFile, []byte("package counter\ntype Store interface {\n\tGet(k string) int\n\tInc() int\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ca := &yctca.Client{
		Runner:        stubCARunner{},
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
	}
	ret := retrieval.NewEngine()
	ctx := context.Background()

	// Pre-Flight should auto-detect Store interface in target file (requiring lsp_contracts)
	// and catch missing sync.Once in singleton design_pattern.
	draft := PlanInput{
		ID:            "p-design",
		Title:         "Singleton Store implementation",
		Keywords:      []string{"counter"},
		TargetFiles:   []string{"pkg/counter/iface.go", "pkg/counter/counter.go"},
		TargetSymbols: []string{"NewCounter"},
		ReuseSymbols:  []string{"NewCounter"},
		DesignPattern: "singleton store via global var",
		FlowOutline:   "Check store state -> increment counter -> return",
		ErrorContract: "return wrapped sentinel error on store failure",
	}
	repPre, err := RunPreFlight(ctx, repo, draft, "sess-design", ca, ret)
	if err != nil {
		t.Fatalf("RunPreFlight error: %v", err)
	}
	hasRule := func(rep GateReport, rid string) bool {
		for _, iss := range rep.Issues {
			if iss.RuleID == rid {
				return true
			}
		}
		return false
	}
	if !hasRule(repPre, policy.RuleLSPContractRisk) {
		t.Fatalf("expected auto-detected lsp_contract_risk when target touches interface without lsp_contracts, got %+v", repPre.Issues)
	}
	if !hasRule(repPre, policy.RuleDesignPatternSmell) {
		t.Fatalf("expected design_pattern_smell when singleton omits sync.Once or DI, got %+v", repPre.Issues)
	}

	// Post-Flight verifies promised sync.Once singleton actually exists in changed Go files.
	goodDraft := draft
	goodDraft.ID = "p-design-ok"
	goodDraft.DesignPattern = "singleton via sync.OnceValue and Strategy map table"
	goodDraft.LSPContracts = "Preserve zero-value safety, errors.Is sentinel chain, and ctx cancellation"
	if _, err := RunPreFlight(ctx, repo, goodDraft, "sess-design", ca, ret); err != nil {
		t.Fatalf("RunPreFlight goodDesign error: %v", err)
	}
	// Modify counter.go without sync.Once or Strategy map -> Post-Flight must flag design_pattern_smell!
	if err := os.WriteFile(filepath.Join(repo, "pkg", "counter", "counter.go"), []byte("package counter\nfunc NewCounter() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repPost, err := RunPostFlight(ctx, repo, PostOptions{
		PlanID:    "p-design-ok",
		SessionID: "sess-design",
		SkipExec:  true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight error: %v", err)
	}
	if !hasRule(repPost, policy.RuleDesignPatternSmell) {
		t.Fatalf("expected Post-Flight design_pattern_smell when promised sync.Once/Strategy is missing from code, got %+v", repPost.Issues)
	}

	// Pre-Flight FSM + Event-Driven domain checks
	fsmPlan := PlanInput{
		ID:            "p-fsm-bad",
		Title:         "Order lifecycle FSM and Outbox Event Consumer",
		TargetFiles:   []string{"pkg/counter/counter.go"},
		DesignPattern: "state machine and event-driven consumer",
		FlowOutline:   "Consume message -> update state -> finish",
		ErrorContract: "return wrapped error on db failure",
	}
	repFSM, err := RunPreFlight(ctx, repo, fsmPlan, "sess-fsm", ca, ret)
	if err != nil {
		t.Fatalf("RunPreFlight fsmPlan error: %v", err)
	}
	if !hasRule(repFSM, policy.RuleDesignPatternSmell) {
		t.Fatalf("expected Pre-Flight design_pattern_smell for FSM/Event missing invariants, got %+v", repFSM.Issues)
	}

	// Post-Flight catches changed production package without *_test.go
	untestedDir := filepath.Join(repo, "pkg", "untested")
	if err := os.MkdirAll(untestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(untestedDir, "svc.go"), []byte("package untested\nfunc Run() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repUntested, err := RunPostFlight(ctx, repo, PostOptions{
		PlanID:    "p-design-ok",
		SessionID: "sess-untested",
		SkipExec:  true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight untested error: %v", err)
	}
	if !hasRule(repUntested, policy.RuleMissingTestsForChange) {
		t.Fatalf("expected missing_tests_for_changed_code on pkg/untested, got %+v", repUntested.Issues)
	}
}

func TestP0P1TruthfulnessContractsAndReview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := setupTempGoGitRepo(t)
	if err := os.MkdirAll(filepath.Join(repo, "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "migrations", "001_receipts.sql"),
		[]byte("CREATE TABLE op_receipts (id TEXT PRIMARY KEY, status TEXT NOT NULL);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ca := &yctca.Client{
		Runner:        stubCARunner{},
		YctCABin:      "yct-ca",
		CodeGraphBin:  "codegraph",
		DefaultTimout: 2 * time.Second,
	}
	ret := retrieval.NewEngine()
	ctx := context.Background()

	// P0: hook rejects invalid Go syntax cleanly instead of returning pass/exit 0.
	repSyntax, err := RunInFlight(ctx, repo, "pkg/counter/counter.go", []byte("package\n"), "sess-p0", ca, ret)
	if err != nil {
		t.Fatalf("RunInFlight syntax err: %v", err)
	}
	if repSyntax.Status != StatusBlock || repSyntax.ExitCode != 2 {
		t.Fatalf("expected BLOCK/exit 2 on syntax error in hook, got %+v", repSyntax)
	}

	// P0: post rejects invalid --base ref cleanly instead of returning clean exit 0.
	repBadBase, err := RunPostFlight(ctx, repo, PostOptions{BaseRef: "nonexistent_ref_xyz", SkipExec: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight badBase err: %v", err)
	}
	if repBadBase.Status != StatusBlock || repBadBase.ExitCode != 2 {
		t.Fatalf("expected BLOCK/exit 2 on invalid --base ref, got %+v", repBadBase)
	}

	// P1: Pre-Flight --review runs grounded red-team review + na falsifier + migration snippets.
	reviewPlan := PlanInput{
		ID:               "p-rev",
		Title:            "Concurrent ledger mutex handler",
		Keywords:         []string{"counter", "receipt"},
		TargetFiles:      []string{"pkg/counter/counter.go"},
		TargetSymbols:    []string{"NewCounter"},
		ReuseSymbols:     []string{"NewCounter"},
		DesignPattern:    "singleton via sync.OnceValue",
		FlowOutline:      "Update ledger state and emit receipt",
		ErrorContract:    "return wrapped error on conflict",
		ConcurrencyNotes: "use worker mutex loop",
		RuleResolutions: []RuleResolution{
			{
				RuleID:   "go_mutex_copy",
				Status:   "na",
				Reason:   "claiming no mutex used",
				TestName: "TestMissingRegressionProof",
			},
		},
	}
	repRev, err := RunPreFlightWithOptions(ctx, repo, reviewPlan, PreOptions{SessionID: "sess-rev", Review: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPreFlightWithOptions error: %v", err)
	}
	if repRev.Review == nil || !repRev.Review.Performed || len(repRev.Review.MigrationSnippets) == 0 {
		t.Fatalf("expected populated Pre-Flight review with migration snippets, got %+v", repRev.Review)
	}
	hasRule := func(rep GateReport, rid string) bool {
		for _, iss := range rep.Issues {
			if iss.RuleID == rid {
				return true
			}
		}
		return false
	}
	if !hasRule(repRev, policy.RulePreRuleResolutionMissing) {
		t.Fatalf("expected NA falsifier to emit %s, got %+v", policy.RulePreRuleResolutionMissing, repRev.Issues)
	}
	if !hasRule(repRev, policy.RulePreDesignRedTeamFinding) {
		t.Fatalf("expected red-team review finding, got %+v", repRev.Issues)
	}

	// P1: Exported signature break vs HEAD caught in hook, and missing TestName + comment-only ReuseSymbols caught in Post-Flight.
	changedCounter := []byte(`package counter
// NewCounter mentioned in comment only
func NewCounter(extra int) int { return extra }
`)
	repBreak, err := RunInFlight(ctx, repo, "pkg/counter/counter.go", changedCounter, "sess-rev", ca, ret)
	if err != nil {
		t.Fatalf("RunInFlight break err: %v", err)
	}
	if !hasRule(repBreak, policy.RuleExportSignatureBreak) {
		t.Fatalf("expected exported signature break in hook, got %+v", repBreak.Issues)
	}

	if err := os.WriteFile(filepath.Join(repo, "pkg", "counter", "counter.go"), changedCounter, 0o644); err != nil {
		t.Fatal(err)
	}
	repPost, err := RunPostFlight(ctx, repo, PostOptions{PlanID: "p-rev", SkipExec: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight error: %v", err)
	}
	if !hasRule(repPost, policy.RuleDuplicationPrior) || !hasRule(repPost, policy.RulePlanVsCodeDrift) {
		t.Fatalf("expected duplication_against_prior (AST ReuseSymbols) & plan_vs_code_drift (missing TestName), got %+v", repPost.Issues)
	}
}

func TestEditHookPatchSymbolSliceMultiLangAndOutboxWiring(t *testing.T) {
	tmp := t.TempDir()
	// 1. Edit patch reconstruction (old_string -> new_string)
	p := filepath.Join(tmp, "svc.go")
	if err := os.WriteFile(p, []byte("package svc\nfunc Hello() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hi, ok := ParseHookInput([]byte(`{"tool_name":"Edit","tool_input":{"file_path":"svc.go","old_string":"return 1","new_string":"return 1 + ("}}`))
	if !ok {
		t.Fatal("expected ParseHookInput true")
	}
	patched := string(hi.ResolveInlineContent(tmp, "svc.go"))
	if !strings.Contains(patched, "return 1 + (") {
		t.Fatalf("expected Edit patch applied in memory, got %q", patched)
	}

	// 2. extractTargetFileSnippet retrieves target symbol past 8KB head slice
	bigSrc := "package big\n" + strings.Repeat("// pad line\n", 650) + "func DeepShrinkCardTarget() int { return 42 }\n"
	snip := extractTargetFileSnippet("big.go", []byte(bigSrc), []string{"DeepShrinkCardTarget"})
	if !strings.Contains(snip, "DeepShrinkCardTarget") {
		t.Fatalf("expected symbol past 8KB extracted into snippet, len=%d", len(snip))
	}

	// 3. detectQueryLanguages returns union of touched languages
	langs := detectQueryLanguages(tmp, []string{"api.go", "ui.tsx", "V001.sql"})
	if len(langs) != 3 || langs[0] != "go" || langs[1] != "typescript" || langs[2] != "sql" {
		t.Fatalf("expected [go typescript sql], got %v", langs)
	}

	// 4. Outbox Topic producer without matching production consumer triggers sibling_invariant_mismatch
	pubDir := filepath.Join(tmp, "internal", "pub")
	cmdDir := filepath.Join(tmp, "cmd", "relay")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cmdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "repo.go"), []byte(`package pub
func emit() {
	_ = messaging.EnqueuePubOutboxInTx(ctx, tx, messaging.EventEnvelope{Topic: messaging.TopicOrphanEvents})
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cmdDir, "main.go"), []byte(`package main
func run() {
	_ = &messaging.PubOutboxRelay{OnlyTopic: messaging.TopicRelayOnly}
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	pol := policy.DefaultPolicy()
	rep := newBaseReport(policy.StagePostFlight, tmp, "s-outbox", pol, nil)
	checkOutboxTopicWiring(&rep, pol, tmp, []string{"internal/pub/repo.go", "cmd/relay/main.go"})
	foundOrphan := false
	for _, iss := range rep.Issues {
		if iss.Symbol == "TopicOrphanEvents" && iss.RuleID == policy.RuleOutboxTopicWiring {
			foundOrphan = true
		}
	}
	if !foundOrphan {
		t.Fatalf("expected orphan outbox topic finding for TopicOrphanEvents, got %+v", rep.Issues)
	}
}

func TestHardenedContractsReviewerFailClosedPlanIDAndDeletedPost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()

	// 1. ParsePlan rejects YAML typos & path-traversal IDs; ctx token does not falsify tx.
	if _, err := ParsePlan([]byte("id: p1\ntitle: demo\nunknown_field_typo: true\n")); err == nil {
		t.Fatal("expected ParsePlan KnownFields to reject unknown YAML field")
	}
	if _, err := ParsePlan([]byte("id: ../../../escape\ntitle: demo\ntarget_files: [a.go]\nflow_outline: x\nerror_contract: y\n")); err == nil {
		t.Fatal("expected ParsePlan to reject traversal plan ID")
	}
	toks := splitTokenSet("use ctx timeout helper")
	if containsWholeToken(toks, "tx", "db", "transaction") {
		t.Fatalf("expected 'ctx' token not to match 'tx': %+v", toks)
	}

	// 2. Pre-Flight --review fails closed when external reviewer fails.
	repo := setupTempGoGitRepo(t)
	polDir := filepath.Join(repo, ".yct-dev")
	if err := os.MkdirAll(polDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(polDir, "policy.yaml"), []byte("version: 1\nruntime:\n  reviewer_argv: [\"sh\", \"-c\", \"exit 1\"]\n  reviewer_fail_mode: block\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repExt, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:            "p-ext",
		Title:         "Safe plan",
		TargetFiles:   []string{"pkg/counter/counter.go"},
		FlowOutline:   "step one",
		ErrorContract: "return wrapped error",
	}, PreOptions{SessionID: "sess-ext", Review: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repExt.Status != StatusBlock || repExt.ExitCode != 2 {
		t.Fatalf("expected failing external reviewer in fail_mode=block to block Pre-Flight, got %+v", repExt)
	}

	// 3. Non-git workspace fails closed in Post-Flight with git_scope_error.
	nonGit := t.TempDir()
	repNonGit, err := RunPostFlight(ctx, nonGit, PostOptions{SkipExec: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repNonGit.Status != StatusBlock || repNonGit.ExitCode != 2 {
		t.Fatalf("expected non-git workspace in Post-Flight to fail closed, got %+v", repNonGit)
	}

	// 4. Multiline PubOutboxRelay{OnlyTopic: ...} triggers sibling outbox gap (not ignored or falsely matching all).
	tmpOutbox := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpOutbox, "internal", "pub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmpOutbox, "cmd", "relay"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(tmpOutbox, "internal", "pub", "repo.go"), []byte("package pub\nfunc f(){\n\tmessaging.EnqueuePubOutboxInTx(ctx, tx, messaging.EventEnvelope{\n\t\tTopic: messaging.TopicA,\n\t})\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmpOutbox, "cmd", "relay", "main.go"), []byte("package main\nfunc r(){\n\t_ = &messaging.PubOutboxRelay{\n\t\tOnlyTopic: messaging.TopicB,\n\t}\n}\n"), 0o644)
	pol := policy.DefaultPolicy()
	repOut := newBaseReport(policy.StagePostFlight, tmpOutbox, "s-m", pol, nil)
	checkOutboxTopicWiring(&repOut, pol, tmpOutbox, []string{"internal/pub/repo.go", "cmd/relay/main.go"})
	foundTopicA := false
	for _, iss := range repOut.Issues {
		if iss.Symbol == "TopicA" && iss.RuleID == policy.RuleOutboxTopicWiring {
			foundTopicA = true
		}
	}
	if !foundTopicA {
		t.Fatalf("expected multiline PubOutboxRelay{OnlyTopic: TopicB} not to treat relay as subscribing to TopicA, got %+v", repOut.Issues)
	}
}

package stages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestDesignPromiseBoundToTarget(t *testing.T) {
	const dispatch = `func route(k string) int { handlers:=map[string]func()int{"a":func()int{return 1},"b":func()int{return 2}}; return handlers[k]() }`
	const strategies = `type Policy interface{ Apply() int }; type fast struct{}; func (fast) Apply() int{return 1}`
	const factory = `type slow struct{}; func(slow) Apply() int{return 2};func makePolicy(k bool) Policy { if k {return fast{}}; return slow{} }`
	const machine = `func advance(state string) string { switch state {case "open":return "closed"; case "closed": return "locked"};return state }`
	for _, tc := range []struct {
		name, pattern, target, other, sym string
		valid                             bool
	}{
		{"unrelated store", "Strategy", "func route(){}", "type leadDiscoveryStore interface { List() []string }", "", false},
		{"unrelated dispatch", "Strategy", "func run(){}", dispatch, "", false},
		{"same file unrelated function", "Strategy", "func run(){};" + dispatch, "", "run", false},
		{"method cannot cover free function", "Strategy", "func route(){};type Other struct{};func(Other)route(k string,handlers map[string]func()){handlers[k]()}", "", "route", false},
		{"wrong receiver", "Strategy", "type A struct{};type B struct{};func(A)route(){};func(B) route(k string,handlers map[string]func()){handlers[k]()}", "", "(*A).route", false},
		{"receiver dispatch", "Strategy", "type A struct{handlers map[string]func()};func(a *A)route(k string){h,ok:=a.handlers[k];if ok{h()}}", "", "(*A).route", true},
		{"lone callback", "Strategy", "type handler func();func run(h handler){h()}", "", "run", false},
		{"unused table", "Strategy", `func run(){ _=map[string]func(){"one":one,"two":two} }`, "", "run", false},
		{"dispatch", "Strategy", dispatch, "", "route", true},
		{"bound interface across files", "Strategy", "func run(p Policy)int{return p.Apply()}", strategies, "run", true},
		{"no implementation", "Strategy", "type Policy interface{ Apply() int };func run(p Policy)int{return p.Apply()}", "", "run", false},
		{"unrelated method", "Strategy", "type Policy interface{ Apply() int }; type fast struct{};func(fast) Apply(x int)int{return x};func run(p Policy)int{return p.Apply()}", "", "run", false},
		{"ordinary builder", "Factory", "type Radar struct{};func BuildRadarV3() Radar{return Radar{}}", "", "BuildRadarV3", false},
		{"ordinary error", "Factory", "type failure struct{};func(failure) Error()string{return \"failed\"};func run()error{return failure{}}", "", "run", false},
		{"factory outside target", "Factory", "func run(){}", "func NewFactory() Policy {return fast{}};" + strategies, "", false},
		{"variants", "Factory", factory, strategies, "makePolicy", true},
		{"interface construction", "Factory", "func NewPolicy() Policy {return fast{}}", strategies, "NewPolicy", true},
		{"registry constructor", "Factory", "func build(k string) *Widget {return constructors[k]()}", "type Widget struct{};var constructors map[string]func()*Widget", "build", true},
		{"primitive results", "Factory", "func build(k bool) int {if k{return NewA()};return NewB()};func NewA()int{return 1};func NewB()int{return 2}", "", "build", false},
		{"status label", "FSM", `func label(status string)string{ switch status{case "ok":return "green";case "error":return "red"};return "" }`, "", "label", false},
		{"transition validation switch", "FSM", `func validTransition(from, to string)bool{ switch from{case "open":return to=="closed"};return false }`, "", "validTransition", true},
		{"status and switch", "FSM", `func run(status string){ switch status{case "ok": println("state transition")} }`, "", "run", false},
		{"strategy unrelated to FSM", "FSM", dispatch, "", "route", false},
		{"other transition", "FSM", "func run(){}", machine, "", false},
		{"state handler", "FSM", machine, "", "advance", true},
		{"typed state", "FSM", "type State int;const(Ready State=iota;Done);func next(s State)State{switch s{case Ready:return Done};return s}", "", "next", true},
		{"direct table", "FSM", `type State string;var transitions=map[State]State{"init":"ready"};func next(s State)State{return transitions[s]}`, "", "next", true},
		{"valid transition", "FSM", `func validTransition(from,to string)bool{return from=="new" && to=="ready"}`, "", "validTransition", true},
		{"empty validator", "FSM", `func validTransition(from,to string)bool{return true}`, "", "validTransition", false},
		{"transition table", "FSM transition table", `var transitions=map[string]map[string]string{"open":{"close":"closed"}};func next(state,event string) string{return transitions[state][event]}`, "", "next", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			files := []string{"target.go"}
			if tc.other != "" {
				files = append(files, "other.go")
			}
			for i, name := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte("package app\n"+[]string{tc.target, tc.other}[i]), 0600); err != nil {
					t.Fatal(err)
				}
			}
			plan := PlanInput{DesignPattern: tc.pattern, TargetFiles: []string{"target.go"}}
			if tc.sym != "" {
				plan.TargetSymbols = []string{tc.sym}
			}
			pol := policy.ForMode(policy.ModeStrict)
			rep := newBaseReport(policy.StagePostFlight, root, "", pol, nil)
			checkPlanDrift(&rep, pol, root, plan, analyzer.ChangedWorkspace{ChangedFiles: files, ChangedGoFiles: files})
			missing := false
			for _, iss := range rep.Issues {
				if iss.RuleID == policy.RuleDesignPatternSmell {
					missing = true
					if iss.Severity != policy.SeverityBlock {
						t.Errorf("strict drift must block: %+v", iss)
					}
				}
			}
			if missing == tc.valid {
				t.Errorf("promise valid=%t, want %t: %+v", !missing, tc.valid, rep.Issues)
			}
		})
	}
}

func TestDesignPostMetricsWithExplicitFlags(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	for _, tc := range []struct {
		name   string
		strict bool
		stop   string
		want   policy.Severity
	}{
		{"balanced", false, "advisory", policy.SeverityAdvisory},
		{"strict flag", true, "advisory", policy.SeverityAuditRequired},
		{"enforce", false, "enforce", policy.SeverityBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := initTempGitRepo(t, map[string]string{
				"go.mod":               "module example.com/app\n\ngo 1.25.0\n",
				".yct-dev/policy.yaml": "runtime:\n  stop_mode: " + tc.stop + "\n",
				"flow.go":              "package app\n",
			})
			if err := os.WriteFile(filepath.Join(root, "flow.go"), []byte("package app\ntype catchUpRunner struct{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u func()}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ca, ret := newTestClients()
			rep, err := RunPostFlight(t.Context(), root, PostOptions{Strict: tc.strict, SkipExec: true}, ca, ret)
			if err != nil {
				t.Fatal(err)
			}
			if issue, ok := findRuleIssue(rep, policy.RuleGodStructSRP); !ok || issue.Severity != tc.want || issue.Waived {
				t.Fatalf("want %s for changed struct, got %+v", tc.want, issue)
			}
		})
	}
}

func TestDesignBalancedEditDoesNotForceBlockModuleSize(t *testing.T) {
	pol := policy.DefaultPolicy()
	pol.CI.StrictRequired = false
	rep := newBaseReport(policy.StageInFlight, t.TempDir(), "", pol, nil)
	st := inFlightRunState{env: inFlightEnv{ctx: t.Context(), absRoot: rep.Root, pol: pol, rep: &rep}}
	st.runInHighOrder("workflow.go", []byte("package app\n"+strings.Repeat("// line\n", 1501)), nil, mutationBaseAbsent, false)
	FinalizeGateReport(&rep)
	if rep.ExitCode != 0 || rep.Counts.AuditRequired != 1 {
		t.Fatalf("balanced edit should request audit: %+v", rep.Issues)
	}
}

func TestDesignSeverePostGate(t *testing.T) {
	root := t.TempDir()
	for path, src := range map[string]string{"httpserver/query.go": "package httpserver\nconst query = `SELECT id FROM leads`", "application/service.go": "package application"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		strict bool
		stop   string
		want   policy.Severity
	}{
		{"balanced", false, "advisory", policy.SeverityAuditRequired},
		{"strict", true, "advisory", policy.SeverityBlock},
		{"enforce", false, "enforce", policy.SeverityBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := policy.DefaultPolicy()
			pol.CI.StrictRequired = false
			pol.Runtime.StopMode = tc.stop
			rep := newBaseReport(policy.StagePostFlight, root, "", pol, nil)
			runPostHighOrder(t.Context(), &rep, pol, PostOptions{Strict: tc.strict}, []string{"httpserver/query.go"}, analyzer.NewRepoFileClassifier(root, pol.Runtime))
			for _, issue := range rep.Issues {
				if issue.RuleID == "arch_transport_sql" && issue.Severity == tc.want && issue.Line == 2 {
					return
				}
			}
			t.Fatalf("missing transport SQL %s: %+v", tc.want, rep.Issues)
		})
	}
}

func TestPostHighOrderFiltersUntouchedBaselineTransportSQLAndMagicState(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"httpserver/workbench.go": strings.Join([]string{
			"package httpserver",
			"const legacySQL = `SELECT id FROM leads`",
			"const multiLineSQL = `SELECT id",
			"  FROM orders`",
			"func register() {}",
			"const newSQL = `SELECT id FROM deals`",
		}, "\n") + "\n",
		"application/service.go": "package application\n",
		"webui/assets/app.ts": strings.Join([]string{
			"export function legacyCheck(status: string) { return status === 'PENDING'; }",
			"export function touchedCheck(status: string) { return status === 'APPROVED'; }",
		}, "\n") + "\n",
	}
	for rel, src := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	pol := policy.DefaultPolicy()
	pol.CI.StrictRequired = false
	diffLines := map[string]map[int]bool{
		// Touches multiLineSQL's 2nd line (line 4), register (line 5), and newSQL (line 6); leaves legacySQL (line 2) untouched.
		"httpserver/workbench.go": {4: true, 5: true, 6: true},
		// Touches only line 2; leaves line 1 untouched.
		"webui/assets/app.ts": {2: true},
	}

	rep := newBaseReport(policy.StagePostFlight, root, "", pol, nil)
	runPostHighOrderWithDiff(t.Context(), &rep, pol, PostOptions{AuditAll: false}, []string{"httpserver/workbench.go", "webui/assets/app.ts"}, postHighOrderDiff{lines: diffLines}, analyzer.NewRepoFileClassifier(root, pol.Runtime))

	var sqlLines []int
	var magicLines []int
	for _, iss := range rep.Issues {
		if iss.RuleID == crosslang.SigArchTransportSQL {
			sqlLines = append(sqlLines, iss.Line)
		}
		if iss.RuleID == crosslang.SigArchStateMagicInAdapter {
			magicLines = append(magicLines, iss.Line)
		}
	}
	if len(sqlLines) != 2 || sqlLines[0] != 3 || sqlLines[1] != 6 {
		t.Fatalf("expected only multiLineSQL (start line 3, hunk touched line 4) and newSQL (line 6), got lines=%v", sqlLines)
	}
	if len(magicLines) != 1 || magicLines[0] != 2 {
		t.Fatalf("expected only touched magic state line 2, got lines=%v", magicLines)
	}
}

func TestPostAndReviewSurfacePoolingRetryPipelineAndSkipStalePlan(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)

	root := initTempGitRepo(t, map[string]string{
		"go.mod":     "module example.com/fullaudit\n\ngo 1.25.0\n",
		"service.go": "package app\n",
	})
	// Pretend a stale coding plan exists for a completely different session/file, then add StoreAndRetry in diff.
	ca, ret := newTestClients()
	if _, err := RunPreFlightWithOptions(t.Context(), root, PlanInput{
		ID:                     "stale-other-plan",
		Title:                  "Unrelated task",
		Summary:                "Unrelated task",
		TargetFiles:            []string{"other.go"},
		DesignPattern:          "layered",
		FlowOutline:            "handler -> service",
		ConcurrencyNotes:       "none",
		ErrorContract:          "wrap",
		SkipPriorJustification: "test fixture",
	}, PreOptions{SessionID: "review-sess"}, ca, ret); err != nil {
		t.Fatal(err)
	}
	newService := `package app
import (
	"bytes"
	"database/sql"
	"net/http"
	"sync"
	"time"
)
var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func StoreAndRetry(dsn string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	b := bufPool.Get().(*bytes.Buffer)
	b.WriteString("hello")
	bufPool.Put(b)

	for i := 0; i < 3; i++ {
		if _, err := http.Get("https://example.com"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, _ = db.Exec("INSERT INTO audit(x) VALUES(1)")
	_, _ = db.Exec("INSERT INTO audit(x) VALUES(2)")
	return db, nil
}
`
	if err := os.WriteFile(filepath.Join(root, "service.go"), []byte(newService), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := RunPostFlight(t.Context(), root, PostOptions{
		SkipExec:      true,
		SkipPlanCheck: true,
		Query:         "database connection pool sync.Pool retry backoff",
		SessionID:     "review-sess",
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, iss := range rep.Issues {
		seen[iss.RuleID] = true
		if iss.RuleID == policy.RulePlanVsCodeDrift {
			t.Fatalf("SkipPlanCheck review mode must not flag stale plan_vs_code_drift: %+v", iss)
		}
	}
	for _, want := range []string{
		crosslang.SigNetConnPoolOrKeepAliveMissing,
		crosslang.SigAlgoRepeatedAllocInHotLoop,
		crosslang.SigNetRetryStormOrNoBackoff,
		crosslang.SigPipeDirtyWriteIsolation,
	} {
		if !seen[want] {
			t.Fatalf("expected review/post to surface %s, got issues=%+v", want, rep.Issues)
		}
	}
}

func TestPreArchitectureSequenceAndNestedSubgraph(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)

	root := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/archflow\n\ngo 1.25.0\n",
		"svc.go": "package app\n",
	})
	ca, ret := newTestClients()

	nestedSubgraphFlow := `flowchart TD
	Start[Receive Order] --> EnterLock[Enter Guard]
	subgraph LockGuard [Mutex Critical Section]
		subgraph InnerRPC [Payment Step]
			CallPay[HTTP Charge Gateway]
		end
	end
	EnterLock --> CallPay
	CallPay --> Done[Done]
`
	seqDiagram := `sequenceDiagram
	participant Client
	participant Mutex as LockGuard
	participant Gateway as RPC Gateway
	Client->>Mutex: Acquire Mutex Lock
	critical Mutex Lock
		Client->>Gateway: RPC SendPayment
		Client-)Gateway: Async callback update state
	end
`
	repBad, err := RunPreFlightWithOptions(t.Context(), root, PlanInput{
		ID:                     "arch-seq-subgraph-bad",
		Title:                  "Payment worker with critical lock section",
		Summary:                "Processes payment synchronously under mutex lock",
		TargetFiles:            []string{"svc.go", "worker.go", "repo.go"},
		DesignPattern:          "strategy registry map",
		FlowOutline:            "validate -> process -> persist",
		MainFlowchart:          nestedSubgraphFlow,
		CriticalFlowcharts:     []PlanFlowchart{{Name: "payment_sequence", Kind: "sequence", Diagram: seqDiagram}},
		ConcurrencyNotes:       "snapshot under mutex before network I/O",
		ErrorContract:          "timeout and rollback",
		SkipPriorJustification: "test fixture",
	}, PreOptions{SessionID: "seq-sub-bad"}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repBad.ArchitectureReview == nil {
		t.Fatalf("expected non-nil ArchitectureReview")
	}
	if repBad.ArchitectureReview.SequenceDiagramsChecked != 1 {
		t.Fatalf("expected SequenceDiagramsChecked=1, got %d", repBad.ArchitectureReview.SequenceDiagramsChecked)
	}
	if repBad.ArchitectureReview.SubgraphScopes != 2 {
		t.Fatalf("expected SubgraphScopes=2, got %d", repBad.ArchitectureReview.SubgraphScopes)
	}
	joined := strings.Join(repBad.ArchitectureReview.Findings, "\n")
	for _, substr := range []string{
		"blocking I/O inside a held lock critical section",
		"async concurrency/callback timing hazard",
		"without explicit error/timeout/rollback",
		"leave lock unreleased",
	} {
		if !strings.Contains(joined, substr) {
			t.Fatalf("expected finding containing %q, got:\n%s", substr, joined)
		}
	}
	if repBad.Status != StatusBlock {
		t.Fatalf("expected blocking status for lock->I/O in subgraph/sequenceDiagram, got %s", repBad.Status)
	}
}

func TestPreArchitectureMissingMultiFileGate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)

	root := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/multifile\n\ngo 1.25.0\n",
		"a.go":   "package app\n",
		"b.go":   "package app\n",
		"c.go":   "package app\n",
	})
	ca, ret := newTestClients()

	rep, err := RunPreFlightWithOptions(t.Context(), root, PlanInput{
		ID:                     "multi-no-flow",
		Title:                  "Refactor service handlers",
		Summary:                "Split service across 3 files",
		TargetFiles:            []string{"a.go", "b.go", "c.go"},
		DesignPattern:          "strategy registry map",
		FlowOutline:            "request -> validate -> persist",
		ConcurrencyNotes:       "stateless",
		ErrorContract:          "explicit wrapped errors",
		SkipPriorJustification: "test fixture",
	}, PreOptions{SessionID: "multi-no-flow"}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts.AuditRequired == 0 {
		t.Fatalf("expected multi-file (>=3) plan without main_flowchart/design_docs to trigger audit_required, got counts=%+v", rep.Counts)
	}
}

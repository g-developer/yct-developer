package analyzer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestAnalyzeGoFileDetectsRealDefectsAndWaiver(t *testing.T) {
	src := `package sample

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sync"
)

func BadMutexCopy(mu sync.Mutex) {
	mu.Lock()
	mu.Unlock()
}

func BadSQLAndBody(db *sql.DB, id string) {
	q := "SELECT * FROM users WHERE id=" + id
	_, _ = db.Query(q)
	_, _ = db.Exec(fmt.Sprintf("DELETE FROM t WHERE id=%s", id))

	q2 := "SELECT * FROM users"
	const cond = " WHERE active = true"
	_, _ = db.Query(q2 + cond)

	resp, _ := http.Get("http://example.com")
	_ = resp
}

func SafeDeferRollbackAndConstantTable(db *sql.DB, isAlt bool) {
	defer func() { _ = db.PingContext(context.Background()) }()
	tbl := "tbl_a"
	if isAlt {
		tbl = "tbl_b"
	}
	q := fmt.Sprintf("SELECT id FROM %s WHERE id = $1", tbl)
	_, _ = db.Query(q, 1)
}

func BadLockIO(mu *sync.Mutex) {
	mu.Lock()
	defer mu.Unlock()
	_, _ = http.Get("http://example.com")
}

func WaivedLockIO(mu *sync.Mutex) {
	mu.Lock()
	defer mu.Unlock()
	// yct-dev:allow io_inside_lock reason="benchmark mock handler"
	_, _ = http.Get("http://example.com")
}

func LeakyWorker(ctx context.Context) {
	_ = context.TODO()
	go func() {
		for {
		}
	}()
}
`
	rt := policy.DefaultPolicy().Runtime
	res, err := AnalyzeGoFile("sample.go", []byte(src), rt)
	if err != nil {
		t.Fatalf("AnalyzeGoFile error: %v", err)
	}
	if !res.HasConcurrency {
		t.Fatal("expected HasConcurrency=true")
	}

	got := map[string]int{}
	waived := 0
	for _, f := range res.Findings {
		if f.Waived {
			waived++
			continue
		}
		got[f.RuleID]++
	}
	if waived != 1 {
		t.Fatalf("expected 1 waived finding, got %d (%+v)", waived, res.Findings)
	}
	if got[policy.RuleSQLStringConcatRisk] != 2 || got[policy.RuleUnwrappedContextTODO] != 1 {
		t.Fatalf("unexpected static SQL / defer context false positives: got=%+v", got)
	}

	testFileRes, err := AnalyzeGoFile("sample_test.go", []byte(src), rt)
	if err != nil {
		t.Fatalf("AnalyzeGoFile test file error: %v", err)
	}
	for _, f := range testFileRes.Findings {
		if f.RuleID == policy.RuleSQLStringConcatRisk {
			t.Fatalf("did not expect sql_string_concat_risk block in _test.go fixture: %+v", f)
		}
	}
	for _, want := range []string{
		policy.RuleGoMutexCopy,
		policy.RuleSQLStringConcatRisk,
		policy.RuleResourceLeakAndErr,
		policy.RuleIOInsideLock,
		policy.RuleUnwrappedContextTODO,
		policy.RuleGoroutineLifecycleLeak,
	} {
		if got[want] == 0 {
			t.Fatalf("expected finding for %s, got map=%+v", want, got)
		}
	}
}

func TestAnalyzeGoFileSiblingConstSanitizeCleanupAndNewDetectors(t *testing.T) {
	tmp := t.TempDir()
	constSrc := `package repo
const sharedFilter = "j.valid = true"
var WhitelistViews = map[string]string{"main": "v_main"}
`
	if err := os.WriteFile(filepath.Join(tmp, "constants.go"), []byte(constSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	targetSrc := `package repo

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync"
)

type HugeStore interface {
	A()
	B()
	C()
	D()
	E()
	F()
}

var MutableCache = map[string]int{}

type txLike interface {
	QueryRow(context.Context, string, ...any) any
	Exec(context.Context, string, ...any) (any, error)
	Rollback(context.Context) error
	Commit(context.Context) error
}

type poolLike interface {
	Begin(context.Context) (txLike, error)
}

type identLike []string

func (i identLike) Sanitize() string { return "t" }

func SafeCrossFileAndSanitize(ctx context.Context, tx txLike, tbl identLike, view string, r *http.Request) func() {
	_ = r.Header.Get("X-Nonce")
	_ = r.URL.Query().Get("format")
	_ = tx.QueryRow(ctx, "SELECT * FROM "+tbl.Sanitize()+" WHERE "+sharedFilter+" AND v="+WhitelistViews[view])
	rel := func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 1)
		defer cancel()
		_ = relCtx
	}
	return rel
}

func RealDefects(ctx context.Context, pool poolLike, paths []string) {
	for _, p := range paths {
		f, _ := os.Open(p)
		defer f.Close()
		var out map[string]any
		_ = json.Unmarshal([]byte(p), &out)
	}
	tx, _ := pool.Begin(ctx)
	_, _ = tx.Exec(ctx, "DELETE FROM x")
	_ = &http.Client{}
	var wg sync.WaitGroup
	for range paths {
		go func() {
			wg.Add(1)
			defer wg.Done()
		}()
	}
}
`
	targetPath := filepath.Join(tmp, "repo.go")
	if err := os.WriteFile(targetPath, []byte(targetSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := AnalyzeGoFile(targetPath, nil, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatalf("AnalyzeGoFile error: %v", err)
	}

	got := map[string]int{}
	for _, f := range res.Findings {
		got[f.RuleID]++
	}
	if got[policy.RuleSQLStringConcatRisk] != 0 {
		t.Fatalf("expected 0 sql_string_concat_risk false positives, got %+v", res.Findings)
	}
	if got[policy.RuleUnwrappedContextTODO] != 0 {
		t.Fatalf("expected 0 unwrapped_context_todo_in_prod on cleanup closure, got %+v", res.Findings)
	}
	for _, want := range []string{
		policy.RuleLargeInterfaceISP,
		policy.RuleMutableGlobalState,
		policy.RuleDeferInLoopLeak,
		policy.RuleIgnoredErrorRisk,
		policy.RuleSQLTxMissingRollback,
		policy.RuleHTTPNoTimeout,
		policy.RuleGoroutineLifecycleLeak,
	} {
		if got[want] == 0 {
			t.Fatalf("expected %s finding, got=%+v", want, got)
		}
	}
}

func TestAnalyzeGoFileSingletonLSPAndStrategyChecks(t *testing.T) {
	src := `package design

type SmallStore interface {
	Get(k string) string
	Set(k, v string)
}

type concreteStore struct{}

func (concreteStore) Get(k string) string {
	panic("not implemented")
}

func (concreteStore) Set(k, v string) {}

var globalPool *concreteStore

func init() {
	globalPool = &concreteStore{}
}

func NewStore() SmallStore {
	if globalPool == nil {
		globalPool = &concreteStore{}
	}
	return globalPool
}

func Dispatch(kind string) int {
	switch kind {
	case "a":
		x := 1
		return x
	case "b":
		x := 2
		return x
	case "c":
		x := 3
		return x
	case "d":
		x := 4
		return x
	case "e":
		x := 5
		return x
	default:
		return 0
	}
}
`
	res, err := AnalyzeGoFile("design.go", []byte(src), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatalf("AnalyzeGoFile error: %v", err)
	}
	got := map[string]int{}
	for _, f := range res.Findings {
		got[f.RuleID]++
	}
	if got[policy.RuleSingletonAntiPattern] < 2 {
		t.Fatalf("expected singleton_antipattern on init() + nil-check singleton, got %+v", got)
	}
	if got[policy.RuleLSPContractRisk] == 0 {
		t.Fatalf("expected lsp_contract_risk on panic(not implemented), got %+v", got)
	}
	if got[policy.RuleReturnInterfaceSmell] == 0 {
		t.Fatalf("expected constructor_returns_interface on NewStore() -> SmallStore, got %+v", got)
	}
	if got[policy.RuleStrategyBranchSmell] == 0 {
		t.Fatalf("expected strategy_branch_smell on 5-case switch, got %+v", got)
	}
}

func TestCollectChangedWorkspaceOnTempGitRepo(t *testing.T) {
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

	if err := os.MkdirAll(filepath.Join(tmp, "pkg", "worker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/tmp\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "pkg", "worker", "w.go"), []byte("package worker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")

	// Add untracked go file
	if err := os.WriteFile(filepath.Join(tmp, "pkg", "worker", "new.go"), []byte("package worker\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cw := CollectChangedWorkspace(context.Background(), tmp, "")
	if !cw.IsGitRepo || len(cw.ChangedGoFiles) != 1 || len(cw.AffectedGoPackages) != 1 || cw.AffectedGoPackages[0] != "./pkg/worker" {
		t.Fatalf("unexpected changed workspace: %+v", cw)
	}
}

func TestHolisticSOLIDSecurityPrecisionAndMultiLang(t *testing.T) {
	src := `package kernel

import (
	"io"
	"math/rand"
	"net/http"
	"sync"
	"time"
)

type GodService struct {
	F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, F13 int
	Amount float64
}

func ExportedManyParams(a, b, c, d, e, f, g int) {
	srv := &http.Server{Addr: ":8080"}
	_ = srv
}

func BadLockAndTimer(mu *sync.Mutex, ch <-chan int, r *http.Request, stop bool) error {
	mu.Lock()
	if stop {
		return http.ErrServerClosed
	}
	mu.Unlock()
	for range ch {
		<-time.After(time.Second)
	}
	_, _ = io.ReadAll(r.Body)
	return nil
}

func GenerateToken() int {
	return rand.Intn(1000)
}
`
	res, err := AnalyzeGoFile("internal/kernel/ledger/service.go", []byte(src), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatalf("AnalyzeGoFile error: %v", err)
	}
	got := map[string]int{}
	for _, f := range res.Findings {
		got[f.RuleID]++
	}
	for _, want := range []string{
		policy.RuleDependencyLayerRisk,
		policy.RuleGodStructSRP,
		policy.RuleFloatForMoneyRisk,
		policy.RuleExcessiveParamsOptions,
		policy.RuleHTTPServerNoTimeouts,
		policy.RuleLockWithoutDeferUnlock,
		policy.RuleTimerLeakInLoop,
		policy.RuleUnboundedReadAll,
		policy.RuleWeakCryptoRand,
	} {
		if got[want] == 0 {
			t.Fatalf("expected holistic rule %s, got map=%+v", want, got)
		}
	}

	// Non-Go multi-language checks
	pySrc := "import subprocess, yaml\ndef f(x=[]):\n  try:\n    subprocess.run('ls', shell=True)\n    yaml.load('a: 1')\n  except:\n    pass\n"
	pyRes, err := AnalyzeNonGoFile("worker.py", []byte(pySrc))
	if err != nil || len(pyRes.Findings) < 4 {
		t.Fatalf("expected >=4 Python findings, got %+v err=%v", pyRes.Findings, err)
	}

	tsSrc := "export function render(x: string) {\n  // @ts-ignore\n  return eval(x);\n}\n"
	tsRes, err := AnalyzeNonGoFile("ui.tsx", []byte(tsSrc))
	if err != nil || len(tsRes.Findings) < 2 {
		t.Fatalf("expected >=2 TS findings, got %+v err=%v", tsRes.Findings, err)
	}

	cppSrc := "void bad(char *d, char *s) { strcpy(d, s); system(\"id\"); }\n"
	cppRes, err := AnalyzeNonGoFile("native.cpp", []byte(cppSrc))
	if err != nil || len(cppRes.Findings) < 2 {
		t.Fatalf("expected >=2 C++ findings, got %+v err=%v", cppRes.Findings, err)
	}
}

func TestSQLWhitelistAndSemanticProbes(t *testing.T) {
	// 1. Bounded whitelist SQL formatting patterns must NOT trigger sql_string_concat_risk,
	//    while unsafe unvalidated string concat still fires.
	whitelistSrc := []byte(`package thesis

import (
	"context"
	"fmt"
)

type dbLike interface {
	QueryContext(ctx context.Context, q string, args ...any) (any, error)
}

func LoadHorizon(ctx context.Context, db dbLike, horizon int, delisted bool) error {
	if (horizon != 20 && horizon != 60 && horizon != 120 && horizon != 250) || delisted {
		return fmt.Errorf("invalid horizon")
	}
	col := fmt.Sprintf("ret_%dd", horizon)
	_, err := db.QueryContext(ctx, fmt.Sprintf("SELECT %s FROM thesis_eval WHERE horizon=$1", col), horizon)
	return err
}

func LoadHorizonSuffix(ctx context.Context, db dbLike, horizon int, delisted bool) error {
	if (horizon != 20 && horizon != 60 && horizon != 120 && horizon != 250) || delisted {
		return fmt.Errorf("invalid horizon")
	}
	suffix := fmt.Sprintf("%dd", horizon)
	q := "UPDATE ledger SET status_" + suffix + "='SETTLED' WHERE id=$1"
	_, err := db.QueryContext(ctx, q, 1)
	return err
}

func QueryOrderByStatus(ctx context.Context, db dbLike, mode string) error {
	var where string
	switch mode {
	case "dead":
		where = "status = 'dead'"
	default:
		where = "status = 'pending'"
	}
	_, err := db.QueryContext(ctx, fmt.Sprintf("SELECT id FROM outbox WHERE %s", where))
	return err
}
`)
	resWL, err := AnalyzeGoFile("pkg/thesis/reader.go", whitelistSrc, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatalf("AnalyzeGoFile whitelist error: %v", err)
	}
	for _, f := range resWL.Findings {
		if f.RuleID == policy.RuleSQLStringConcatRisk {
			t.Fatalf("unexpected sql_string_concat_risk false positive: %+v", f)
		}
	}

	// _test.go long function should not trigger function_complexity_warn
	longTest := "package x\nfunc TestHuge(t *struct{}) {\n" + strings.Repeat("\t_ = 1\n", 95) + "}\n"
	testRes, err := AnalyzeGoFile("pkg/thesis/reader_test.go", []byte(longTest), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range testRes.Findings {
		if f.RuleID == policy.RuleFunctionComplexityWarn {
			t.Fatalf("did not expect function_complexity_warn on _test.go: %+v", f)
		}
	}

	// 2. Real P0/P1 semantic defects caught at file + package level.
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "internal", "acct_private")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fileA := filepath.Join(pkgDir, "store.go")
	srcA := `package acct_private

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
)

type Tx interface {
	Exec(context.Context, string, ...any) error
	Rollback(context.Context) error
}

type Store struct {
	mu sync.Mutex
}

func (s *Store) ConfirmOrder(ctx context.Context, payload []byte, tx Tx) error {
	var req map[string]any
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil // silent idempotency fallthrough!
	}
	defer tx.Rollback(ctx)
	if err := tx.Exec(ctx, "SELECT op_receipts"); err != nil {
		return err
	}
	return tx.Exec(ctx, "UPDATE orders SET status = 'confirmed'")
}

func (s *Store) CancelOrder(ctx context.Context, req any, tx Tx) error {
	payload := req.([]byte) // unchecked type assertion
	_ = payload
	return tx.Exec(ctx, "UPDATE orders SET status = 'canceled'")
}

func (s *Store) LockAndCall(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Host == "127.0.0.1" {
		s.remoteFetch()
	}
}

func (s *Store) remoteFetch() {
	_, _ = http.Get("https://example.com")
}

func hmacSecretFallback(envVal string) string {
	if envVal != "" {
		return envVal
	}
	fallback := "example-local-dev-hmac-secret"
	return fallback
}
`
	if err := os.WriteFile(fileA, []byte(srcA), 0o644); err != nil {
		t.Fatal(err)
	}
	rt := policy.DefaultPolicy().Runtime
	fa, err := AnalyzeGoFile(fileA, []byte(srcA), rt)
	if err != nil {
		t.Fatalf("AnalyzeGoFile fileA failed: %v", err)
	}
	pkgFindings, err := AnalyzeGoPackageSemantics(context.Background(), pkgDir, rt)
	if err != nil {
		t.Fatalf("AnalyzeGoPackageSemantics failed: %v", err)
	}
	gotRules := map[string]bool{}
	for _, f := range append(fa.Findings, pkgFindings...) {
		gotRules[f.RuleID] = true
	}
	for _, want := range []string{
		policy.RuleIdempotencyFallthrough,
		policy.RuleRollbackContextRisk,
		policy.RuleUncheckedTypeAssertion,
		policy.RuleHardcodedFallbackSecret,
		policy.RuleHostHeaderTrustFallback,
		policy.RuleIOInsideLock,
		policy.RuleSiblingInvariantMismatch,
	} {
		if !gotRules[want] {
			t.Fatalf("expected semantic finding %s, got map=%+v (file=%+v pkg=%+v)", want, gotRules, fa.Findings, pkgFindings)
		}
	}

	// 3. Design Pattern Strategy check: if/else-if chain >= 4 equality branches on same variant
	elseIfSrc := []byte(`package strat
func Dispatch(kind string) int {
	if kind == "a" { return 1 } else if kind == "b" { return 2 } else if kind == "c" { return 3 } else if kind == "d" { return 4 }
	return 0
}
`)
	stratRes, err := AnalyzeGoFile("strat.go", elseIfSrc, rt)
	if err != nil {
		t.Fatal(err)
	}
	sawStrat := false
	for _, f := range stratRes.Findings {
		if f.RuleID == policy.RuleStrategyBranchSmell {
			sawStrat = true
		}
	}
	if !sawStrat {
		t.Fatalf("expected strategy_branch_smell on 4-branch if/else-if chain, got %+v", stratRes.Findings)
	}

	// 4. Java synchronized block closes cleanly: Thread.sleep outside block must NOT false-trigger.
	javaSrc := "public class W {\n  public void run() {\n    synchronized (this) { int x = 1; }\n    Thread.sleep(5);\n  }\n}\n"
	javaRes, err := AnalyzeNonGoFile("W.java", []byte(javaSrc))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range javaRes.Findings {
		if f.Symbol == "sleep_in_synchronized" {
			t.Fatalf("did not expect sleep_in_synchronized after synchronized block closed: %+v", javaRes.Findings)
		}
	}
}

func TestP0P1PrecisionFixesAndSQLSchemaDrift(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	tmp := t.TempDir()

	// 1. Real resource leaks inside functions that DO return error + ListenAndServe + zero false positives.
	src := `package precision

import (
	"context"
	"database/sql"
	"errors"
	"go/ast"
	"net/http"
)

type FeedConfig struct {
	FeedRefreshSeconds float64
}

func SafeReadAndFallback(r *http.Request, db *sql.DB, ctx context.Context, stmt ast.Stmt) (string, error) {
	cacheKey := "non-secret-redis-prefix-key"
	_ = cacheKey
	_, _ = safenetReadLimited(r.Body)
	go work(ctx)
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		_ = s
	case *ast.IfStmt:
		_ = s
	case *ast.ReturnStmt:
		_ = s
	case *ast.ExprStmt:
		_ = s
	}
	var st string
	err := db.QueryRowContext(ctx, "SELECT status FROM jobs LIMIT 1").Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return "UNKNOWN", nil
	}
	return st, err
}

func safenetReadLimited(any) ([]byte, error) { return nil, nil }
func work(context.Context) {}

func LeakAndServe(ctx context.Context, db *sql.DB) error {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return err
	}
	_ = resp
	rows, err := db.QueryContext(ctx, "SELECT id FROM jobs")
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	return http.ListenAndServe(":8080", nil)
}
`
	fa, err := AnalyzeGoFile(filepath.Join(tmp, "precision.go"), []byte(src), rt)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fa.Findings {
		got[f.RuleID] = true
	}
	for _, unexpected := range []string{
		policy.RuleFloatForMoneyRisk,
		policy.RuleGoroutineLifecycleLeak,
		policy.RuleHardcodedFallbackSecret,
		policy.RuleStrategyBranchSmell,
		policy.RuleEmptyRowsSilentFallback,
	} {
		if got[unexpected] {
			t.Fatalf("unexpected false-positive %s in precision sample: %+v", unexpected, fa.Findings)
		}
	}
	for _, want := range []string{
		policy.RuleResourceLeakAndErr,
		policy.RuleHTTPServerNoTimeouts,
	} {
		if !got[want] {
			t.Fatalf("expected %s to fire even in error-returning fn, got %+v", want, fa.Findings)
		}
	}

	// 2. Package-wide exported signature move produces ZERO breaks.
	gitDir := t.TempDir()
	runGitCmd := func(args ...string) {
		c := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGitCmd("init")
	runGitCmd("config", "user.email", "test@example.com")
	runGitCmd("config", "user.name", "Test")
	pkg := filepath.Join(gitDir, "pkg", "move")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "a.go"), []byte("package move\nfunc StableAPI(x int) int { return x }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd("add", ".")
	runGitCmd("commit", "-m", "init")
	// Move StableAPI from a.go to b.go without changing signature.
	if err := os.WriteFile(filepath.Join(pkg, "a.go"), []byte("package move\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "b.go"), []byte("package move\nfunc StableAPI(renamed int) int { return renamed }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	breaks := DetectPackageSignatureBreaks(context.Background(), gitDir, "HEAD", "pkg/move", nil)
	if len(breaks) != 0 {
		t.Fatalf("expected 0 signature breaks when moving exported func between files in same pkg, got %+v", breaks)
	}

	// 3. SQL migration + Go schema drift detection.
	sqlRepo := t.TempDir()
	migDir := filepath.Join(sqlRepo, "migrations")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(migDir, "001_orders.sql"), []byte("CREATE TABLE orders (\n\tid BIGINT,\n\ttotal_amount NUMERIC(12,2),\n\tPRIMARY KEY (missing_id)\n);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sqlRepo, "repo.go"), []byte("package repo\nimport \"database/sql\"\nfunc load(db *sql.DB) { _, _ = db.Query(\"SELECT id FROM missing_orders\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sqlFindings := AnalyzeSQLMigrationsAndGo(sqlRepo, []string{"migrations/001_orders.sql"}, []string{"repo.go"})
	if len(sqlFindings) < 2 {
		t.Fatalf("expected >=2 SQL schema drift / missing PRIMARY KEY findings, got %+v", sqlFindings)
	}
}

func TestPhase6InterProceduralAndCTEHelpers(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "phase6")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/phase6\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	helperSrc := `package phase6

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"
)

type Tx interface {
	Rollback(context.Context) error
	Commit(context.Context) error
	Exec(context.Context, string, ...any) (CommandTag, error)
}
type CommandTag interface{ RowsAffected() int64 }
type Pool interface{ Begin(context.Context) (Tx, error) }
type CodedError struct {
	Code    string
	Message string
	Err     error
}
func (e *CodedError) Error() string { return e.Message }

type Server struct{ nets []*net.IPNet }

func (s *Server) isTrustedLocalRemote(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func finishTx(ctx context.Context, tx Tx) {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(rbCtx)
}

func noopCleanup(Tx) {}

func checkReceiptInsert(tag CommandTag) error {
	if tag.RowsAffected() == 0 {
		return &CodedError{Code: "ERR_CONFLICT", Message: "dup"}
	}
	return nil
}
`
	cleanCallerSrc := `package phase6

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

type IssueCmd struct {
	PortfolioID int64
	Currency    string
	Amount      string
}

func computePayloadDigest(cmd IssueCmd) string {
	return cmd.Currency + ":" + cmd.Amount
}

func RunClean(ctx context.Context, pool Pool, s *Server, r *http.Request, f *zip.File, cmd IssueCmd, raw []byte) error {
	if !(s.isTrustedLocalRemote(r) && strings.HasPrefix(r.Host, "127.0.0.1")) {
		return &CodedError{Code: "ERR_FORBIDDEN", Message: "forbidden"}
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return &CodedError{Code: "ERR_IDEMPOTENCY_RECEIPT_CORRUPT", Message: "bad receipt", Err: err}
	}
	digest := computePayloadDigest(cmd)
	_ = digest
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer finishTx(ctx, tx)

	tag, err := tx.Exec(ctx, "INSERT INTO idempotency_receipts(id,digest) VALUES($1,$2) ON CONFLICT DO NOTHING", cmd.PortfolioID, digest)
	if err != nil {
		return err
	}
	if err := checkReceiptInsert(tag); err != nil {
		return err
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	lim := &io.LimitedReader{R: rc, N: 1024}
	_, err = io.ReadAll(lim)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "helper.go"), []byte(helperSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(pkgDir, "clean.go")
	if err := os.WriteFile(cleanPath, []byte(cleanCallerSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	faClean, err := AnalyzeGoFile(cleanPath, []byte(cleanCallerSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	helperPath := filepath.Join(pkgDir, "helper.go")
	faHelper, err := AnalyzeGoFile(helperPath, []byte(helperSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	pkgFindings, _, err := AnalyzeGoPackageSemanticsDetailed(context.Background(), pkgDir, rt)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(append(faClean.Findings, faHelper.Findings...), pkgFindings...) {
		switch f.RuleID {
		case policy.RuleSQLTxMissingRollback,
			policy.RuleRollbackContextRisk,
			policy.RuleIdempotencyFallthrough,
			policy.RuleZipBombSizeHeader,
			policy.RuleHostHeaderTrustFallback:
			t.Fatalf("unexpected phase6 false positive %s at %s:%d: %s", f.RuleID, f.File, f.Line, f.Message)
		}
	}

	// Negative control: fake cleanup helper without Rollback, omitted Currency in helper, return nil on Unmarshal, bare r.Host, unbounded zip read must STILL be caught.
	badSrc := `package phase6bad

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

type Tx interface{ Rollback(context.Context) error; Exec(context.Context, string, ...any) (int64, error) }
type Pool interface{ Begin(context.Context) (Tx, error) }
type OrderCmd struct{ PortfolioID int64; Currency string }

func fakeCleanup(Tx) {}
func partialDigest(cmd OrderCmd) string { return string(rune(cmd.PortfolioID)) }

func RunBad(ctx context.Context, pool Pool, r *http.Request, f *zip.File, cmd OrderCmd, raw []byte) error {
	if strings.HasPrefix(r.Host, "127.0.0.1") {
		_ = r
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	PayloadDigest := partialDigest(cmd)
	_ = PayloadDigest
	_ = cmd.Currency
	tx, _ := pool.Begin(ctx)
	defer fakeCleanup(tx)
	rc, _ := f.Open()
	defer rc.Close()
	_, _ = io.ReadAll(rc)
	return nil
}
`
	badPath := filepath.Join(t.TempDir(), "bad.go")
	faBad, err := AnalyzeGoFile(badPath, []byte(badSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	badGot := map[string]bool{}
	for _, f := range faBad.Findings {
		badGot[f.RuleID] = true
	}
	for _, want := range []string{
		policy.RuleSQLTxMissingRollback,
		policy.RuleIdempotencyFallthrough,
		policy.RuleZipBombSizeHeader,
		policy.RuleHostHeaderTrustFallback,
	} {
		if !badGot[want] {
			t.Fatalf("negative control missing expected %s, got %+v", want, faBad.Findings)
		}
	}

	// SQL CTE AS MATERIALIZED must not trigger sql_schema_drift.
	cteRepo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cteRepo, "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	migSQL := "CREATE TABLE pub_market.trading_calendars (market_code TEXT, cal_date DATE, is_trading_day BOOLEAN, PRIMARY KEY (market_code, cal_date));\n"
	if err := os.WriteFile(filepath.Join(cteRepo, "migrations", "001_cal.sql"), []byte(migSQL), 0o644); err != nil {
		t.Fatal(err)
	}
	cteGo := "package cte\nimport \"database/sql\"\nfunc q(db *sql.DB) {\n\t_, _ = db.Query(`WITH sessions AS MATERIALIZED (SELECT market_code FROM pub_market.trading_calendars) SELECT * FROM sessions LEFT JOIN pub_market.trading_calendars ON true`)\n}\n"
	if err := os.WriteFile(filepath.Join(cteRepo, "cte.go"), []byte(cteGo), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range AnalyzeSQLMigrationsAndGo(cteRepo, nil, []string{"cte.go"}) {
		if f.RuleID == policy.RuleSQLSchemaDrift {
			t.Fatalf("unexpected CTE MATERIALIZED false positive: %+v", f)
		}
	}
}

func TestIsBlockingIOCallAndSyncOnceUnderLock(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/lockio\n\ngo 1.25.0\n"), 0o644)
	src := `package lockio

import (
	"net/http"
	"sync"
)

type Hub struct {
	mu   sync.Mutex
	seed sync.Once
}

func (h *Hub) Handle() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.buildMux()
	h.statusLabel()
	h.runSeed()
}

func (h *Hub) buildMux()        { _ = http.NewServeMux() }
func (h *Hub) statusLabel()     { _ = http.StatusText(http.StatusOK) }
func (h *Hub) runSeed()         { h.seed.Do(func() {}) }
func (h *Hub) RemoteCall()      { _, _ = http.Get("https://example.com") }
func (h *Hub) BadInterProc() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.RemoteCall()
}
`
	if err := os.WriteFile(filepath.Join(tmp, "hub.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgFindings, _, err := AnalyzeGoPackageSemanticsDetailed(context.Background(), tmp, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	var badFound bool
	for _, f := range pkgFindings {
		if f.RuleID != policy.RuleIOInsideLock {
			continue
		}
		if f.Symbol == "Hub.Handle" {
			t.Fatalf("non-I/O net/http helpers and sync.Once.Do must not trigger io_inside_lock: %+v", f)
		}
		if f.Symbol == "Hub.BadInterProc" {
			badFound = true
			if len(f.RelatedLocations) == 0 {
				t.Fatalf("expected RelatedLocations on inter-procedural io_inside_lock, got %+v", f)
			}
		}
	}
	if !badFound {
		t.Fatalf("expected Hub.BadInterProc inter-procedural io_inside_lock, got %+v", pkgFindings)
	}
}

func TestAnalyzeGoFileReadOnlyTablesVsMutatedCollections(t *testing.T) {
	tmp := t.TempDir()
	dataSrc := `package tables

type spec struct {
	id   string
	code int
}

var readOnlySpecs = []spec{
	{id: "HS300", code: 300},
	{id: "SSE50", code: 50},
}

var readOnlyMap = map[string]int{
	"HS300": 1,
	"SSE50": 2,
}

var mutSlice = []int{1, 2}
var emptyCache = map[string]int{}
var ExportedTable = []int{1, 2}
var escapedSlice = []int{3, 4}
`
	useSrc := `package tables

import "slices"

func ReadOnlyUse(k string) (int, bool) {
	total := len(readOnlySpecs)
	for _, s := range readOnlySpecs {
		total += s.code
	}
	v, ok := readOnlyMap[k]
	cloned := slices.Clone(readOnlySpecs)
	_ = cloned
	return total + v, ok
}

func MutateUse() {
	mutSlice[0] = 9
	emptyCache["x"] = 1
	mutateArg(escapedSlice)
}

func mutateArg(s []int) { s[0] = 8 }
`
	dataFile := filepath.Join(tmp, "data.go")
	useFile := filepath.Join(tmp, "use.go")
	if err := os.WriteFile(dataFile, []byte(dataSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(useFile, []byte(useSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeGoFile(dataFile, nil, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatalf("AnalyzeGoFile error: %v", err)
	}
	flagged := map[string]bool{}
	for _, f := range res.Findings {
		if f.RuleID == policy.RuleMutableGlobalState {
			flagged[f.Symbol] = true
		}
	}
	if flagged["readOnlySpecs"] || flagged["readOnlyMap"] {
		t.Fatalf("unexported read-only lookup tables must not trigger mutable_global_state: %+v", res.Findings)
	}
	for _, want := range []string{"mutSlice", "emptyCache", "ExportedTable", "escapedSlice"} {
		if !flagged[want] {
			t.Fatalf("expected mutable/exported/escaped collection %s flagged, got=%+v", want, flagged)
		}
	}
}

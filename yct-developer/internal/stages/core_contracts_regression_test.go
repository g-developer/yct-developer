package stages

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/runner"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func initTempGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Tester")
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return dir
}

func findRuleIssue(rep GateReport, ruleID string) (Issue, bool) {
	for _, iss := range rep.Issues {
		if iss.RuleID == ruleID {
			return iss, true
		}
	}
	return Issue{}, false
}

// C01: FinalizeGateReport guarantees blocking checks, missing --require-resolutions, missing --plan,
// and falsified NA resolutions never contradict ExitCode (always StatusBlock / ExitCode 2).
func TestC01FinalizeGateReportConsistency(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()
	repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/m01\n\ngo 1.25.0\n",
		"svc.go": "package m01\nfunc Ping() error { return nil }\n",
	})

	// 1. Pre-Flight --require-resolutions missing rules -> BLOCK / ExitCode 2 and Approved=false
	repPre, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:            "m01-req-res",
		Title:         "Update Ping service",
		TargetFiles:   []string{"svc.go"},
		TargetSymbols: []string{"Ping"},
		FlowOutline:   "Check input then return nil",
		ErrorContract: "return wrapped error",
	}, PreOptions{SessionID: "m01", RequireResolutions: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repPre.Status != StatusBlock || repPre.ExitCode != 2 {
		t.Fatalf("expected StatusBlock/ExitCode=2 for missing --require-resolutions, got status=%s exit=%d checks=%+v", repPre.Status, repPre.ExitCode, repPre.Checks)
	}
	loadedPlan, ok, err := LoadPlanSnapshotForSession(repo, "m01-req-res", "m01")
	if err != nil || !ok || loadedPlan.Approved {
		t.Fatalf("expected persisted blocked plan Approved=false, ok=%v err=%v plan=%+v", ok, err, loadedPlan)
	}

	// 2. Post-Flight explicit missing --plan -> BLOCK / ExitCode 2
	repMissingPlan, err := RunPostFlight(ctx, repo, PostOptions{PlanID: "does-not-exist", SkipExec: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repMissingPlan.Status != StatusBlock || repMissingPlan.ExitCode != 2 {
		t.Fatalf("expected StatusBlock/ExitCode=2 for missing explicit --plan, got %+v", repMissingPlan)
	}
}

// C02: Multi-file apply_patch (Update + Add + Rename + Delete) and AGY CodeContent reconstruction.
func TestC02MultiFilePatchRenameDeleteAndCodeContent(t *testing.T) {
	repo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repo, "pkg", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "api", "a.go"), []byte("package api\nfunc OldA() int {\n\treturn 1\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "pkg", "api", "del.go"), []byte("package api\nfunc Gone() {}\n"), 0o644)

	patch := `*** Begin Patch
*** Update File: pkg/api/a.go
*** Move to: pkg/api/a_moved.go
@@
 func OldA() int {
-	return 1
+	return 2
 }
*** Add File: pkg/api/b.go
+package api
+func NewB() int { return 3 }
*** Delete File: pkg/api/del.go
*** End Patch`

	payloadObj := map[string]any{
		"tool_name": "apply_patch",
		"tool_input": map[string]any{
			"input": patch,
		},
	}
	rawPatchJSON, _ := json.Marshal(payloadObj)
	hi, ok := ParseHookInput(rawPatchJSON)
	if !ok {
		t.Fatal("expected ParseHookInput true for apply_patch JSON")
	}
	muts := hi.ResolveHookMutations(repo, "")
	if len(muts) != 3 {
		t.Fatalf("expected 3 multi-file mutations (rename, add, delete), got %+v", muts)
	}
	if muts[0].Op != MutationRename || muts[0].MoveTo != "pkg/api/a_moved.go" || !strings.Contains(string(muts[0].Content), "return 2") {
		t.Fatalf("unexpected rename mutation: %+v", muts[0])
	}
	if muts[1].Op != MutationAdd || muts[1].TargetFile != "pkg/api/b.go" || !strings.Contains(string(muts[1].Content), "NewB") {
		t.Fatalf("unexpected add mutation: %+v", muts[1])
	}
	if muts[2].Op != MutationDelete || muts[2].TargetFile != "pkg/api/del.go" {
		t.Fatalf("unexpected delete mutation: %+v", muts[2])
	}

	// Move + edit without @@ header must still apply hunk and emit MutationRename.
	moveNoAtPatch := "*** Begin Patch\n*** Update File: pkg/api/a.go\n*** Move to: pkg/api/a2.go\n-\treturn 1\n+\treturn 9\n*** End Patch"
	hiMove := HookInput{ToolName: "apply_patch"}
	hiMove.ToolInput.Input = moveNoAtPatch
	moveMuts := hiMove.ResolveHookMutations(repo, "")
	if len(moveMuts) != 1 || moveMuts[0].Op != MutationRename || moveMuts[0].MoveTo != "pkg/api/a2.go" || !strings.Contains(string(moveMuts[0].Content), "return 9") {
		t.Fatalf("expected Move+Edit without @@ to reconstruct hunk, got %+v", moveMuts)
	}

	// Same-file sequential Update then Delete must keep deleted file absent in final pkgOverlay (triggering export break vs HEAD).
	delRepo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/m02del\n\ngo 1.25.0\n",
		"api.go": "package m02del\nfunc Keep() int { return 1 }\nfunc GoneAPI() int { return 2 }\n",
	})
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()
	repDel, err := RunInFlightWithOptions(context.Background(), delRepo, HookOptions{
		SessionID: "m02-del",
		Mutations: []FileMutation{
			{Op: MutationUpdate, TargetFile: "api.go", Content: []byte("package m02del\nfunc Keep() int { return 1 }\n"), HasContent: true},
			{Op: MutationDelete, TargetFile: "api.go"},
		},
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findRuleIssue(repDel, policy.RuleExportSignatureBreak); !found {
		t.Fatalf("expected Update-then-Delete to detect export_signature_break vs HEAD instead of resurrecting Update overlay, got %+v", repDel.Issues)
	}

	// CodeContent payload support (AGY write_to_file style)
	rawAGY := `{"tool_name":"write_to_file","tool_input":{"target_file":"pkg/api/c.go","code_content":"package api\nfunc C() {}\n"}}`
	hiAGY, ok := ParseHookInput([]byte(rawAGY))
	if !ok {
		t.Fatal("expected ParseHookInput true")
	}
	mutAGY := hiAGY.ResolveHookMutations(repo, "")
	if len(mutAGY) != 1 || !mutAGY[0].HasContent || !strings.Contains(string(mutAGY[0].Content), "func C()") {
		t.Fatalf("expected code_content extracted, got %+v", mutAGY)
	}
}

// C03: ScopeDriftExtraMax non-zero threshold counts extra edited files instead of silent noop.
func TestC03ScopeDriftNonZeroThreshold(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":               "module example.com/m03\n\ngo 1.25.0\n",
		".yct-dev/policy.yaml": "version: 1\nruntime:\n  scope_drift_extra_files: 2\n",
		"inplan.go":            "package m03\nfunc Planned() {}\n",
		"ex1.go":               "package m03\nfunc E1() {}\n",
		"ex2.go":               "package m03\nfunc E2() {}\n",
		"ex3.go":               "package m03\nfunc E3() {}\n",
	})

	repPre, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:                     "p-m03",
		Title:                  "Edit planned file",
		Keywords:               []string{"planned"},
		TargetFiles:            []string{"inplan.go"},
		TargetSymbols:          []string{"Planned"},
		SkipPriorJustification: "Planned symbol is self-contained in single file with no shared callers",
		FlowOutline:            "Modify Planned safely",
		ErrorContract:          "return wrapped error on failure",
	}, PreOptions{SessionID: "s-m03"}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repPre.ExitCode != 0 {
		t.Fatalf("expected approved Pre-Flight plan, got %+v", repPre)
	}

	// Extra 1 & 2 stay within threshold (=2)
	rep12, err := RunInFlightWithOptions(ctx, repo, HookOptions{
		SessionID: "s-m03",
		Mutations: []FileMutation{
			{Op: MutationUpdate, TargetFile: "ex1.go", Content: []byte("package m03\nfunc E1() {}\n"), HasContent: true},
			{Op: MutationUpdate, TargetFile: "ex2.go", Content: []byte("package m03\nfunc E2() {}\n"), HasContent: true},
		},
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findRuleIssue(rep12, policy.RulePlanVsCodeDrift); found {
		t.Fatalf("did not expect drift for 2 extra files with scope_drift_extra_files=2, got %+v", rep12.Issues)
	}

	// 3rd extra file exceeds threshold=2 -> must emit plan_vs_code_drift!
	rep3, err := RunInFlightWithOptions(ctx, repo, HookOptions{
		SessionID: "s-m03",
		Mutations: []FileMutation{
			{Op: MutationUpdate, TargetFile: "ex3.go", Content: []byte("package m03\nfunc E3() {}\n"), HasContent: true},
		},
	}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findRuleIssue(rep3, policy.RulePlanVsCodeDrift); !found {
		t.Fatalf("expected plan_vs_code_drift on 3rd extra file (threshold=2), got %+v", rep3.Issues)
	}
}

// C04: Hardened Bash command parser blocks silent file writers and allows safe python inspection / 2>&1.
func TestC04HardenedBashMutationDetection(t *testing.T) {
	mutating := []string{
		`printf 'package x\n' > foo.go`,
		`cp a.go b.go`,
		`mv a.go b.go`,
		`git apply patch.diff`,
		`git -C subrepo apply fix.patch`,
		`python3 -c "open('x.go','w').write('bad')"`,
		`python3 -c "import os; os.system('rm x.go')"`,
		`cat > main.go <<EOF`,
		`sh -c 'printf ok > foo.go'`,
		`bash -c "rm -f foo.go"`,
		`env cp a.go b.go`,
		`(rm -f bar.go)`,
		`echo $(touch pwn.go)`,
	}
	for _, cmd := range mutating {
		hi := HookInput{ToolName: "Bash"}
		hi.ToolInput.Command = cmd
		mut := hi.ResolveHookMutation(".", "")
		if mut.Error == "" {
			t.Fatalf("expected mutating bash command to fail closed: %s", cmd)
		}
	}

	readOnly := []string{
		`python -c "print(1 + 2)"`,
		`go test ./... 2>&1`,
		`git status > /dev/null`,
		`git apply --check patch.diff`,
	}
	for _, cmd := range readOnly {
		hi := HookInput{ToolName: "Bash"}
		hi.ToolInput.Command = cmd
		mut := hi.ResolveHookMutation(".", "")
		if mut.Error != "" {
			t.Fatalf("expected read-only command to pass cleanly (%s), got error: %s", cmd, mut.Error)
		}
	}
}

// C05 & C06: Contextual baseline does not cancel modified line / body-edited function defects,
// and Post-Flight keeps inter-procedural io_inside_lock findings on unchanged callers.
func TestC05C06ContextualBaselineAndInterProcCaller(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()

	origMain := `package main

import "example.com/m05/app"

func boot() {
	_ = app.NewIngestServiceWithPool()
}
`
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":     "module example.com/m05\n\ngo 1.25.0\n",
		"app/app.go": "package app\ntype Svc struct{}\nfunc NewIngestServiceWithPool() *Svc { return &Svc{} }\nfunc NewIngestService() *Svc { return &Svc{} }\n",
		"main.go":    origMain,
	})

	// Replace constructor on modified line -> must NOT be cancelled as baseline!
	editedMain := strings.ReplaceAll(origMain, "NewIngestServiceWithPool()", "NewIngestService()")
	repHook, err := RunInFlight(ctx, repo, "main.go", []byte(editedMain), "s-m05", ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	iss, found := findRuleIssue(repHook, policy.RuleDiscardedConstructor)
	if !found || iss.Scope != "diff" || iss.Waived {
		t.Fatalf("expected modified discarded constructor line reported as non-waived diff issue, got found=%v iss=%+v", found, iss)
	}

	// M06: Shifting line down above untouched issue keeps it baseline, while changing callee triggers io_inside_lock on unchanged caller.
	lockRepo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/m06\n\ngo 1.25.0\n",
		"worker.go": `package worker
import "sync"
type W struct{ mu sync.Mutex }
func (w *W) Handle() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.helper()
}
`,
		"helper.go": `package worker
func (w *W) helper() {}
`,
	})
	_ = os.WriteFile(filepath.Join(lockRepo, "helper.go"), []byte(`package worker
import "net/http"
func (w *W) helper() {
	_, _ = http.Get("http://example.com")
}
`), 0o644)
	repLock, err := RunPostFlight(ctx, lockRepo, PostOptions{SkipExec: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := findRuleIssue(repLock, policy.RuleIOInsideLock); !found {
		t.Fatalf("expected unchanged caller W.Handle io_inside_lock when changed helper.go performs HTTP I/O, got %+v", repLock.Issues)
	}

	// Upstream taint edit inside same function invalidates baseline waiver on untouched sink line.
	taintRepo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/taint\n\ngo 1.25.0\n",
		"q.go": `package taint
import (
	"context"
	"fmt"
)
type DB interface{ Query(context.Context, string) }
func Fetch(ctx context.Context, db DB, filter string) {
	q := "SELECT id FROM items WHERE id = " + filter
	_ = fmt.Sprint(q)
	db.Query(ctx, q)
}
`,
	})
	editedTaint := `package taint
import (
	"context"
	"fmt"
)
type DB interface{ Query(context.Context, string) }
func Fetch(ctx context.Context, db DB, filter string) {
	q := "SELECT id FROM ledger_accounts WHERE owner = " + filter
	_ = fmt.Sprint(q)
	db.Query(ctx, q)
}
`
	repTaint, err := RunInFlight(ctx, taintRepo, "q.go", []byte(editedTaint), "s-taint", ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if sqlIss, okSQL := findRuleIssue(repTaint, policy.RuleSQLStringConcatRisk); !okSQL || sqlIss.Waived || sqlIss.Scope != "diff" {
		t.Fatalf("expected upstream SQL taint edit to keep untouched sink unwaived in diff scope, got ok=%v iss=%+v", okSQL, sqlIss)
	}
}

// C07 - C12: Workspace go/types loader, pgx.CollectRows / URL.Query / ownership transfer,
// managed goroutines, return helper errors & ON CONFLICT DO NOTHING, SyncOnceFunc, UncompressedSize64+LimitReader,
// [N]string / [N]T constants, discarded Store constructors, interface param rename vs JSON tag changes.
func TestC07ToC12AnalyzerSemanticsAndDiffContracts(t *testing.T) {
	// M07: Single-workspace go/packages loader across two packages with zero type errors.
	modDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/ws\n\ngo 1.25.0\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(modDir, "sub"), 0o755)
	_ = os.MkdirAll(filepath.Join(modDir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(modDir, "sub", "sub.go"), []byte("package sub\nimport \"errors\"\nfunc DoWork() error { return errors.New(\"boom\") }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(modDir, "app", "app.go"), []byte(`package app
import (
	"example.com/ws/sub"
)
func Run() {
	_ = sub.DoWork()
}
`), 0o644)
	pkgFindings, typeErrs, pkgErr := analyzer.AnalyzeGoPackageSemanticsDetailed(context.Background(), filepath.Join(modDir, "app"), policy.DefaultPolicy().Runtime)
	if pkgErr != nil || len(typeErrs) > 0 {
		t.Fatalf("expected clean workspace packages.Load with 0 type errors, pkgErr=%v typeErrs=%+v", pkgErr, typeErrs)
	}
	hasIgnoredErr := false
	for _, f := range pkgFindings {
		if f.RuleID == policy.RuleIgnoredErrorRisk {
			hasIgnoredErr = true
		}
	}
	if !hasIgnoredErr {
		t.Fatalf("expected cross-package DoWork() ignored error caught via go/types, got %+v", pkgFindings)
	}

	// C08, C09, C10, C11: Safe CoreContract idioms must have 0 false positives while real bugs are caught.
	safeSrc := `package safetest

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
)

type GateCode string

var FixedCodes = [2]GateCode{"A", "B"}
var SafeCols = [2]string{"id", "status"}
var ErrBlocked = errors.New("blocked")

type FetchOut struct {
	Body io.ReadCloser
}

func SafePGXAndHTTP(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (any, error)
	QueryRow(context.Context, string, ...any) any
}, pgx interface {
	CollectRows(any, any) ([]string, error)
}, r *http.Request, zr *zip.Reader) (*FetchOut, error) {
	col := SafeCols[0]
	_ = db.QueryRow(ctx, "SELECT "+col+" FROM items WHERE id=$1", 1)
	_ = r.URL.Query().Get("tab")
	rows, err := db.Query(ctx, "SELECT id FROM items")
	if err != nil {
		return nil, err
	}
	_, _ = pgx.CollectRows(rows, nil)
	if zr.File[0].UncompressedSize64 > 1024 {
		rc, _ := zr.File[0].Open()
		_, _ = io.ReadAll(io.LimitReader(rc, 1024))
	}
	resp, err := http.Get("https://example.com")
	if err != nil {
		return nil, err
	}
	out := &FetchOut{Body: resp.Body}
	return out, nil
}

func ManagedGoroutines(ctx context.Context, runWork func(context.Context), srv *http.Server) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWork(ctx)
	}()
	go func() {
		_ = srv.ListenAndServe()
	}()
	_ = srv.Shutdown(ctx)
	<-done
}

func OnceUnlockHelper(mu *sync.Mutex) func() {
	mu.Lock()
	return sync.OnceFunc(func() { mu.Unlock() })
}

func IdempotencyHelperReturn(data []byte, v any) error {
	var err error
	if err = nil; err != nil {
		return ErrBlocked
	}
	return nil
}
`
	faSafe, err := analyzer.AnalyzeGoFile("internal/ledger/safe.go", []byte(safeSrc), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range faSafe.Findings {
		switch f.RuleID {
		case policy.RuleResourceLeakAndErr, policy.RuleGoroutineLifecycleLeak, policy.RuleLockWithoutDeferUnlock,
			policy.RuleZipBombSizeHeader, policy.RuleSQLStringConcatRisk, policy.RuleMutableGlobalState, policy.RuleIdempotencyFallthrough:
			t.Fatalf("unexpected false positive in safe CoreContract fixture: %+v", f)
		}
	}

	// Real defects: discarded Store constructor & ON CONFLICT DO NOTHING without RowsAffected()
	badLedger := `package ledger
import "context"
type Tx interface{ Exec(context.Context, string, ...any) (any, error) }
type Store struct{}
func NewVolumeStore(dir string) *Store { return &Store{} }
func boot() {
	_ = NewVolumeStore("/tmp")
}
func saveLedgerIdempotencyTx(ctx context.Context, tx Tx) error {
	_, err := tx.Exec(ctx, "INSERT INTO ledger_receipts (id) VALUES ($1) ON CONFLICT DO NOTHING", "k")
	return err
}
`
	tmpBadPkg := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmpBadPkg, "bad.go"), []byte(badLedger), 0o644)
	badFindings, _, err := analyzer.AnalyzeGoPackageSemanticsDetailed(context.Background(), tmpBadPkg, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	hasOnConflict := false
	for _, f := range badFindings {
		if f.RuleID == policy.RuleIdempotencyFallthrough {
			hasOnConflict = true
		}
	}
	if !hasOnConflict {
		t.Fatalf("expected ON CONFLICT DO NOTHING without RowsAffected detected, got %+v", badFindings)
	}
	faBad, err := analyzer.AnalyzeGoFile(filepath.Join(tmpBadPkg, "bad.go"), []byte(badLedger), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	hasDiscardedStore := false
	for _, f := range faBad.Findings {
		if f.RuleID == policy.RuleDiscardedConstructor {
			hasDiscardedStore = true
		}
	}
	if !hasDiscardedStore {
		t.Fatalf("expected discarded NewVolumeStore caught, got %+v", faBad.Findings)
	}

	// M12: diff.go allows interface param rename & single named return `(err error)` while blocking JSON tag & exported type changes.
	diffRepo := initTempGitRepo(t, map[string]string{
		"ports.go": "package ports\ntype Commander interface { Run(expectedRev int) error }\ntype Card struct { Side string `json:\"-\"` }\ntype Money string\n",
	})
	renameOnly := []byte("package ports\ntype Commander interface { Run(expectedRevision int) (err error) }\ntype Card struct { Side string `json:\"-\"` }\ntype Money string\n")
	if br := analyzer.DetectPackageSignatureBreaks(context.Background(), diffRepo, "HEAD", ".", map[string][]byte{"ports.go": renameOnly}); len(br) != 0 {
		t.Fatalf("expected interface param rename & named return equivalence not to break signature, got %+v", br)
	}
	tagChanged := []byte("package ports\ntype Commander interface { Run(expectedRevision int) error }\ntype Card struct { Side string `json:\"side\"` }\ntype Money string\n")
	if br := analyzer.DetectPackageSignatureBreaks(context.Background(), diffRepo, "HEAD", ".", map[string][]byte{"ports.go": tagChanged}); len(br) == 0 {
		t.Fatalf("expected JSON tag exposure change to be detected as contract break")
	}
	typeChanged := []byte("package ports\ntype Commander interface { Run(expectedRevision int) error }\ntype Card struct { Side string `json:\"-\"` }\ntype Money int\n")
	if br := analyzer.DetectPackageSignatureBreaks(context.Background(), diffRepo, "HEAD", ".", map[string][]byte{"ports.go": typeChanged}); len(br) == 0 {
		t.Fatalf("expected exported defined type change (string -> int) detected as contract break")
	}
}

// C13 & C14: Retrieval stack filtering + ApplicableConstraints, Pre-Flight /ports/ detection & V0008 trigger priority & custom bypass rejection.
func TestC13C14QdrantStackAndPreFlightGrounding(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /collections/yct_rules_v1/points/scroll", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"result":{"points":[
			{"id":1,"payload":{
				"rule_id":"c13_pgx_transaction","title":"pgx PostgreSQL transaction workflow",
				"summary":"Preserve idempotency across transaction retries.",
				"tier":"core","language":"go","stages":["pre_flight"],"tags":["sql","sql_tx"]}},
			{"id":2,"payload":{
				"rule_id":"c13_mysql_transaction","title":"MySQL transaction workflow",
				"summary":"Preserve idempotency across transaction retries.",
				"tier":"core","language":"go","stages":["pre_flight"],"tags":["sql","sql_tx"]}}
		]}}`)); err != nil {
			t.Errorf("write Qdrant fixture: %v", err)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ret := retrieval.NewEngine()
	pol := policy.DefaultPolicy()
	pol.Retrieval.QdrantURL = srv.URL
	res := ret.Query(ctx, retrieval.QueryRequest{
		Stage:     policy.StagePreFlight,
		Language:  "go",
		Languages: []string{"go", "sql"},
		QueryText: "transaction workflow idempotency state_machine",
		Tags:      []string{"sql", "sql_tx"},
		RepoDeps:  []string{"github.com/jackc/pgx/v5"},
		ReadOnly:  true,
	}, pol, "")
	if len(res.Rules) > policy.HardMaxTopK || res.TopKApplied != 10 {
		t.Fatalf("expected TopK=10 <= 16, got topK=%d len=%d", res.TopKApplied, len(res.Rules))
	}
	if res.QdrantCnt != 2 {
		t.Fatalf("expected both Qdrant fixture rules to be fetched, got %d (%s)", res.QdrantCnt, res.QdrantStatus)
	}
	sawPGX := false
	for _, constraint := range res.ApplicableConstraints {
		switch constraint.ID {
		case "c13_pgx_transaction":
			sawPGX = true
		case "c13_mysql_transaction":
			t.Fatalf("expected unrelated MySQL constraint filtered out, got %+v", res.ApplicableConstraints)
		}
	}
	if !sawPGX {
		t.Fatalf("expected pgx constraint surfaced in retrieval output, got %+v", res.ApplicableConstraints)
	}

	// C14: custom_audit + invalid hex placeholder "abcdef" must fail --require-resolutions, and V0008 trigger prioritized
	repo := initTempGitRepo(t, map[string]string{
		".yct-dev/policy.yaml":   "retrieval:\n  qdrant_url: " + srv.URL + "\n",
		"go.mod":                 "module example.com/c14\n\ngo 1.25.0\n",
		"migrations/V0002_a.sql": "CREATE TABLE a (id INT PRIMARY KEY);\n",
		"migrations/V0003_b.sql": "CREATE TABLE b (id INT PRIMARY KEY);\n",
		"migrations/V0004_c.sql": "CREATE TABLE c (id INT PRIMARY KEY);\n",
		"migrations/V0005_d.sql": "CREATE TABLE d (id INT PRIMARY KEY);\n",
		"migrations/V0006_e.sql": "CREATE TABLE e (id INT PRIMARY KEY);\n",
		"migrations/V0007_f.sql": "CREATE TABLE f (id INT PRIMARY KEY);\n",
		"migrations/V0008_fsm.sql": "CREATE TABLE action_cards (\n" +
			"  id TEXT PRIMARY KEY,\n" +
			"  c1 TEXT,\n  c2 TEXT,\n  c3 TEXT,\n  c4 TEXT,\n  c5 TEXT,\n  c6 TEXT,\n  c7 TEXT,\n  c8 TEXT,\n  c9 TEXT,\n  c10 TEXT,\n" +
			"  c11 TEXT,\n  c12 TEXT,\n  c13 TEXT,\n  c14 TEXT,\n  c15 TEXT,\n  c16 TEXT,\n  c17 TEXT,\n  c18 TEXT,\n  c19 TEXT,\n  c20 TEXT,\n" +
			"  c21 TEXT,\n  c22 TEXT,\n  is_real BOOLEAN DEFAULT TRUE\n);\n" +
			"CREATE OR REPLACE FUNCTION enforce_fsm() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'illegal' USING ERRCODE='P9001'; END; $$ LANGUAGE plpgsql;\nCREATE TRIGGER trg_fsm BEFORE UPDATE ON action_cards FOR EACH ROW EXECUTE FUNCTION enforce_fsm();\n",
		"internal/workflowgate/fsm.go": "package workflowgate\ntype FSM interface { Transition() error }\nfunc Transition() {}\n",
	})
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	repFake, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:            "p-c14",
		Title:         "ActionCard FSM update",
		TargetFiles:   []string{"internal/workflowgate/fsm.go"},
		TargetSymbols: []string{"Transition"},
		FlowOutline:   "Transition state machine for action_cards",
		ErrorContract: "propagate errors cleanly",
		LSPContracts:  "xxxxxxxxxxxxx",
		RuleResolutions: []RuleResolution{
			{RuleID: "custom_audit", Status: "adopt", TargetSymbol: "Phantom.Method", Invariant: "must enforce idempotent transition", TestName: "-"},
		},
	}, PreOptions{SessionID: "s-c14", Review: true, RequireResolutions: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repFake.Status != StatusBlock || repFake.ExitCode != 2 {
		t.Fatalf("expected Phantom.Method + xxxxxxxxxxxxx placeholder + invalid test_name rejected with BLOCK, got %+v", repFake)
	}
	if _, okLSP := findRuleIssue(repFake, policy.RuleLSPContractRisk); !okLSP {
		t.Fatalf("expected 13x repeated-rune lsp_contracts rejected by RuleLSPContractRisk, got %+v", repFake.Issues)
	}
	if repFake.Review == nil {
		t.Fatal("expected Review populated")
	}
	sawV8 := false
	for _, s := range repFake.Review.MigrationSnippets {
		if strings.Contains(s, "V0008_fsm.sql") && strings.Contains(s, "P9001") && strings.Contains(s, "CREATE TRIGGER") {
			sawV8 = true
		}
	}
	if !sawV8 {
		t.Fatalf("expected V0008 trigger migration prioritized despite 22+ columns, got %+v", repFake.Review.MigrationSnippets)
	}

	// Negated float64 statement in financial plan must NOT trigger false float_for_money_risk BLOCK.
	repMoneySafe, err := RunPreFlightWithOptions(ctx, repo, PlanInput{
		ID:            "p-c14-money",
		Title:         "Settlement balance update",
		TargetFiles:   []string{"internal/workflowgate/fsm.go"},
		TargetSymbols: []string{"Transition"},
		DesignPattern: "strategy table using int64 minor units, forbid float64 and reject float32",
		FlowOutline:   "Compute settlement balance strictly in int64 minor units",
		ErrorContract: "propagate errors cleanly",
		LSPContracts:  "Preserve zero-value FSM invariants and errors.Is wrapping",
	}, PreOptions{SessionID: "s-c14-neg", Review: true}, ca, ret)
	if err != nil {
		t.Fatal(err)
	}
	if repMoneySafe.Review != nil {
		for _, rf := range repMoneySafe.Review.Findings {
			if rf.RuleRef == policy.RuleFloatForMoneyRisk {
				t.Fatalf("did not expect negated float64 design rationale to trigger float_for_money_risk, got %+v", rf)
			}
		}
	}
}

// C15, C16, C17: Cross-end HTTP route mismatch, JS syntax node --check, Package#Test skip detection,
// 0-method data carrier struct exemption, and SQL schema/view/CTE parsing.
func TestC15ToC17CrossEndMultiLangTestsAndSQL(t *testing.T) {
	// M15: Missing backend route & JS syntax error
	webRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(webRepo, "cmd", "api"), 0o755)
	_ = os.MkdirAll(filepath.Join(webRepo, "web"), 0o755)
	_ = os.WriteFile(filepath.Join(webRepo, "cmd", "api", "routes.go"), []byte(`package api
import "net/http"
func register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/health", nil)
	mux.HandleFunc("POST /api/v1/cards", nil)
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(webRepo, "web", "workbench.js"), []byte(`export async function loadAll() {
	const raw = await fetch("/api/v1/public/reports/daily");
	if (raw && String(raw).startsWith("/api/v1/helper-prefix")) return raw;
	await load("/api/v1/health");
	return command("/api/v1/missing-cmd", {});
}
`), 0o644)
	httpDrift := analyzer.AnalyzeCrossEndHTTPContracts(webRepo, nil)
	hasPub, hasMissingCmd, hasPrefixFP := false, false, false
	for _, f := range httpDrift {
		if strings.Contains(f.Message, "/api/v1/public/reports/daily") {
			hasPub = true
		}
		if strings.Contains(f.Message, "/api/v1/missing-cmd") {
			hasMissingCmd = true
		}
		if strings.Contains(f.Message, "/api/v1/helper-prefix") {
			hasPrefixFP = true
		}
	}
	if !hasPub || !hasMissingCmd || hasPrefixFP {
		t.Fatalf("unexpected cross-end HTTP findings: %+v", httpDrift)
	}
	if _, err := analyzer.AnalyzeNonGoFile(filepath.Join(webRepo, "web", "bad.js"), []byte("function broken( { return 1; }\n")); err == nil {
		if _, lookErr := exec.LookPath("node"); lookErr == nil {
			t.Fatal("expected node --check to fail on broken JS syntax")
		}
	}

	// M16: Package#Test execution with t.Skip() and --skip-exec prohibition fail closed in Post-Flight
	if steps := runner.RunGoSuite(context.Background(), t.TempDir(), nil, nil, false, policy.DefaultPolicy().ExecutionLimits); len(steps) != 1 || !steps[0].Skipped {
		t.Fatalf("unexpected empty RunGoSuite: %+v", steps)
	}
	t.Setenv("HOME", t.TempDir())
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()
	m16Repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/m16\n\ngo 1.25.0\n",
		"pkg/svc.go": `package pkg
func Compute(x int) int { return x + 1 }
`,
		"pkg/svc_test.go": `package pkg
import "testing"
func TestComputeReal(t *testing.T) {
	if Compute(1) != 2 { t.Fatal("bad") }
}
func TestSkippedOne(t *testing.T) {
	t.Skip("not ready")
}
`,
	})
	repPreM16, err := RunPreFlightWithOptions(context.Background(), m16Repo, PlanInput{
		ID:                     "p-m16",
		Title:                  "Modify Compute",
		Keywords:               []string{"Compute"},
		TargetFiles:            []string{"pkg/svc.go", "pkg/svc_test.go"},
		TargetSymbols:          []string{"Compute"},
		SkipPriorJustification: "Compute is leaf helper without shared alternatives",
		FlowOutline:            "Increment input by 2",
		ErrorContract:          "pure arithmetic returns int",
		RuleResolutions: []RuleResolution{
			{RuleID: policy.RuleMissingTestsForChange, Status: "adopt", TargetSymbol: "Compute", Invariant: "verify Compute with TestSkippedOne", TestName: "pkg#TestSkippedOne"},
		},
	}, PreOptions{SessionID: "s-m16"}, ca, ret)
	if err != nil || repPreM16.ExitCode != 0 {
		t.Fatalf("expected M16 Pre-Flight approval, err=%v rep=%+v", err, repPreM16)
	}
	_ = os.WriteFile(filepath.Join(m16Repo, "pkg/svc.go"), []byte("package pkg\nfunc Compute(x int) int { return x + 2 }\n"), 0o644)
	repSkipExec, err := RunPostFlight(context.Background(), m16Repo, PostOptions{PlanID: "p-m16", SessionID: "s-m16", SkipExec: true}, ca, ret)
	if err != nil || repSkipExec.ExitCode != 2 {
		t.Fatalf("expected --skip-exec with bound TestName to block (exit 2), err=%v rep=%+v", err, repSkipExec)
	}
	repRealSkip, err := RunPostFlight(context.Background(), m16Repo, PostOptions{PlanID: "p-m16", SessionID: "s-m16", SkipExec: false}, ca, ret)
	if err != nil || repRealSkip.ExitCode != 2 {
		t.Fatalf("expected t.Skip() on bound pkg#TestSkippedOne to block (exit 2), err=%v rep=%+v", err, repRealSkip)
	}

	// C17: SQL schema precision (wrong explicit schema), //go:embed & const map exemptions, ListenAndServeUnix, hmac.Hash.Write
	sqlRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(sqlRepo, "migrations"), 0o755)
	_ = os.MkdirAll(filepath.Join(sqlRepo, "repo"), 0o755)
	_ = os.WriteFile(filepath.Join(sqlRepo, "migrations", "V013.sql"), []byte(`
CREATE TABLE acct_private.outbox_events (id TEXT PRIMARY KEY);
CREATE OR REPLACE VIEW v_active_positions AS SELECT id FROM acct_private.outbox_events;
`), 0o644)
	_ = os.WriteFile(filepath.Join(sqlRepo, "repo", "q.go"), []byte(`package repo
import "context"
type DB interface{ Query(context.Context, string) }
func Load(ctx context.Context, db DB) {
	db.Query(ctx, "WITH cte AS (SELECT id FROM v_active_positions) SELECT id FROM cte")
	db.Query(ctx, "INSERT INTO acct_private.outbox_events (id) VALUES ($1)")
	db.Query(ctx, "SELECT id FROM wrong_schema.outbox_events")
}
`), 0o644)
	sqlFindings := analyzer.AnalyzeSQLMigrationsAndGo(sqlRepo, nil, []string{"repo/q.go"})
	if len(sqlFindings) != 1 || sqlFindings[0].Symbol != "wrong_schema.outbox_events" {
		t.Fatalf("expected only wrong_schema.outbox_events schema drift, got %+v", sqlFindings)
	}

	// 0-method data carrier struct exemption, //go:embed, ListenAndServeUnix, hmac.Write
	miscRepo := t.TempDir()
	_ = os.WriteFile(filepath.Join(miscRepo, "go.mod"), []byte("module example.com/m17misc\n\ngo 1.25.0\n"), 0o644)
	miscSrc := `package domain
import (
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"net"
	"net/http"
)
//go:embed go.mod
var staticFS embed.FS

const topicEv = "ev.v1"
var topicMap = map[string]string{"e": topicEv}
var mutArr = [2]int{1, 2}

type IssueCardCmd struct {
	F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, F13, F14 string
}
func sign(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}
func serveUnix(ln net.Listener, srv *http.Server) {
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ln)
	}()
	<-done
}
func mutateArr() { mutArr[0] = 9 }
`
	miscFile := filepath.Join(miscRepo, "cmd.go")
	_ = os.WriteFile(miscFile, []byte(miscSrc), 0o644)
	faMisc, err := analyzer.AnalyzeGoFile(miscFile, []byte(miscSrc), policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	pkgMisc, _, err := analyzer.AnalyzeGoPackageSemanticsDetailed(context.Background(), miscRepo, policy.DefaultPolicy().Runtime)
	if err != nil {
		t.Fatal(err)
	}
	mutArrFlagged := false
	for _, f := range append(faMisc.Findings, pkgMisc...) {
		if f.RuleID == policy.RuleGodStructSRP || f.RuleID == policy.RuleGoroutineLifecycleLeak || f.RuleID == policy.RuleIgnoredErrorRisk {
			t.Fatalf("unexpected false positive in M17 misc fixture: %+v", f)
		}
		if f.RuleID == policy.RuleMutableGlobalState {
			if f.Symbol == "mutArr" {
				mutArrFlagged = true
			} else {
				t.Fatalf("did not expect //go:embed or const topicMap flagged as mutable_global_state: %+v", f)
			}
		}
	}
	if !mutArrFlagged {
		t.Fatalf("expected mutated fixed array mutArr flagged as mutable_global_state")
	}
}

func TestPostDiffIgnoresUntouchedBaselineLockIOAndSQLMigrationsAndHighOrderNoise(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	ca := &yctca.Client{Runner: stubCARunner{}, YctCABin: "yct-ca", CodeGraphBin: "codegraph", DefaultTimout: time.Second}
	ret := retrieval.NewEngine()

	const handler = "package app\nfunc Safe(v string) string { return v }\n"
	const migration = `CREATE TABLE only_meta (
    id INT,
    PRIMARY KEY (undeclared_col)
);
`
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                 "module example.com/diffscope\n\ngo 1.25.0\n",
		"migrations/001_bad.sql": migration,
		"app/untouched_lock.go": `package app
import (
	"net/http"
	"sync"
)
type S struct{ mu sync.Mutex }
func (s *S) Touchless() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remote()
}
func (s *S) remote() { _, _ = http.Get("https://example.com") }
`,
		"app/handler.go":        handler,
		"assets/vendor/huge.js": strings.Repeat("/* big bundle */\n", 140000),
	})
	write := func(file, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(repo, file), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	checkDrift := func(audit bool, file, symbol string) GateReport {
		t.Helper()
		rep, err := RunPostFlight(ctx, repo, PostOptions{AuditAll: audit, SkipExec: true}, ca, ret)
		if err != nil {
			t.Fatal(err)
		}
		for _, iss := range rep.Issues {
			if iss.RuleID == policy.RuleSQLSchemaDrift && iss.File == file && iss.Symbol == symbol {
				return rep
			}
		}
		t.Fatalf("expected SQL drift for %s in %s (audit=%v), got %+v", symbol, file, audit, rep.Issues)
		return rep
	}
	checkDrift(true, "migrations/001_bad.sql", "only_meta.undeclared_col")
	write("app/handler.go", handler+`func Read(db interface{ Query(string) }) { db.Query("SELECT id FROM missing_users") }
`)
	rep := checkDrift(false, "app/handler.go", "missing_users")
	for _, iss := range rep.Issues {
		if iss.RuleID == policy.RuleIOInsideLock && iss.File == "app/untouched_lock.go" {
			t.Fatalf("untouched caller+callee io_inside_lock must not leak into diff: %+v", iss)
		}
		if iss.RuleID == policy.RuleSQLSchemaDrift && iss.File == "migrations/001_bad.sql" {
			t.Fatalf("untouched migration sql_schema_drift must not leak onto Go-only diff: %+v", iss)
		}
		if iss.RuleID == "high_order_analysis_incomplete" && iss.File == "assets/vendor/huge.js" {
			t.Fatalf("unrelated oversized asset outside target Go package must not emit high_order_analysis_incomplete: %+v", iss)
		}
	}
	write("app/handler.go", handler)
	write("migrations/001_bad.sql", strings.Replace(migration, "undeclared_col", "missing_col", 1))
	checkDrift(false, "migrations/001_bad.sql", "only_meta.missing_col")
}

func TestBuiltinRedTeamSkipsUnrelatedSQLTriggersAndNonConcurrencyLockWords(t *testing.T) {
	findings := runBuiltinRedTeamChecks(
		PlanInput{
			Title:            "Fix role_pipeline truncation and answer_resume readonly block",
			Summary:          "Skip released readonly stage candidates on answer_resume.",
			TargetFiles:      []string{"server/internal/assistant/answer_resume.go"},
			ConcurrencyNotes: "Pure read-only snapshot inspection under existing service locks.",
			ErrorContract:    "Missing pipeline fails closed.",
		},
		policy.DefaultPolicy().Runtime,
		&GateReport{},
		[]string{"CREATE TRIGGER lock_tr BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();"},
		map[string]string{"server/internal/assistant/answer_resume.go": "package assistant\nfunc candidate() {}\n"},
	)
	for _, f := range findings {
		if f.RuleRef == "sql-trigger-fsm-contract" || f.RuleRef == "concurrency-liveness-contract" {
			t.Fatalf("unexpected builtin red-team false positive on pure Go non-SQL plan: %+v", f)
		}
	}
}

func TestBuiltinRedTeamSQLScope(t *testing.T) {
	for _, tc := range []struct {
		name, file, body string
		want             bool
	}{
		{"channel select", "app/user.go", "select { case <-done: return }", false},
		{"URL query", "app/user.go", "r.URL.Query()", false},
		{"ordinary update", "app/user.go", "// update display text", false},
		{"commented query", "app/user.go", "// example: SELECT id FROM users", false},
		{"database field", "app/user.go", "var conn *sql.DB", true},
		{"root db", "db/user.go", "", true},
		{"nested dao", "app/dao/user.go", "", true},
		{"unrelated directory", "app/dbviewer/user.go", "", false},
		{"SQL migration", "new.SQL", "", true},
		{"query context", "app/user.go", "db.QueryContext(ctx, query)", true},
		{"query row context", "app/user.go", "db.QueryRowContext(ctx, query)", true},
		{"exec context", "app/user.go", "db.ExecContext(ctx, query)", true},
		{"SQL select", "app/user.go", `q := "SELECT id FROM accounts"`, true},
		{"SQL update", "app/user.go", `q := "UPDATE accounts SET active = 0"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := runBuiltinRedTeamChecks(PlanInput{Title: "Modify user display", TargetFiles: []string{tc.file}},
				policy.DefaultPolicy().Runtime, nil, []string{"CREATE TRIGGER op_receipt BEFORE INSERT ON users"},
				map[string]string{tc.file: "package app\nfunc read() {\n" + tc.body + "\n}"})
			got := make(map[string]bool)
			for _, f := range findings {
				got[f.RuleRef] = true
			}
			for _, rule := range []string{"sql-trigger-fsm-contract", "sql-idempotency-contract"} {
				if got[rule] != tc.want {
					t.Errorf("%s = %v, want %v", rule, got[rule], tc.want)
				}
			}
		})
	}
}

func TestBuiltinRedTeamConcurrencyScope(t *testing.T) {
	for _, tc := range []struct {
		title string
		want  bool
	}{
		{"change distributed lock ordering", true},
		{"fix readonly lock race", true},
		{"worker lease renewal", true},
		{"change sync.RWMutex", true},
		{"skip released candidates", false},
		{"publish release notes", false},
		{"update block and clock labels", false},
		{"refresh package-lock.json", false},
	} {
		t.Run(tc.title, func(t *testing.T) {
			findings := runBuiltinRedTeamChecks(PlanInput{Title: tc.title}, policy.DefaultPolicy().Runtime, nil, nil, nil)
			got := make(map[string]bool)
			for _, f := range findings {
				got[f.RuleRef] = true
			}
			for _, rule := range []string{"missing-concurrency-notes", "concurrency-liveness-contract"} {
				if got[rule] != tc.want {
					t.Errorf("%s = %v, want %v", rule, got[rule], tc.want)
				}
			}
		})
	}
}

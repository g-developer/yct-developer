package analyzer

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestHTTPWrapperOwnershipAndPointerAliasRebinding(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime

	safeSrc := `package client

import (
	"io"
	"net/http"
)

type Wrap struct {
	Resp *http.Response
}

type Outer struct {
	Inner *Wrap
}

func closeWrap(w *Wrap) {
	if w != nil && w.Resp != nil && w.Resp.Body != nil {
		_ = w.Resp.Body.Close()
	}
}

func (w *Wrap) Close() error {
	if w != nil && w.Resp != nil && w.Resp.Body != nil {
		return w.Resp.Body.Close()
	}
	return nil
}

func SafeDirectWrap(cli *http.Client, req *http.Request) error {
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	w := &Wrap{Resp: resp}
	defer w.Resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(w.Resp.Body, 1024))
	return nil
}

func SafeHelperWrap(cli *http.Client, req *http.Request) error {
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	w := &Wrap{Resp: resp}
	defer closeWrap(w)
	return nil
}

func SafeMethodWrap(cli *http.Client, req *http.Request) error {
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	w := &Wrap{Resp: resp}
	defer w.Close()
	return nil
}

func SafeNestedWrap(cli *http.Client, req *http.Request) error {
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	o := &Outer{Inner: &Wrap{Resp: resp}}
	defer o.Inner.Resp.Body.Close()
	return nil
}
`
	faSafe, err := AnalyzeGoFile("wrapper_safe.go", []byte(safeSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range faSafe.Findings {
		if f.RuleID == policy.RuleResourceLeakAndErr {
			t.Fatalf("unexpected resource_leak_and_err_check false positive on safe wrapper: %+v", f)
		}
	}

	rebindSrc := `package client

import "net/http"

type Wrap struct {
	Resp *http.Response
}

func RebindViaAlias(cli *http.Client, r1, r2 *http.Request, w *Wrap) {
	resp1, err := cli.Do(r1)
	if err != nil {
		return
	}
	resp2, err := cli.Do(r2)
	if err != nil {
		return
	}
	p := w
	p.Resp = resp1
	q := p
	q.Resp = resp2
	_ = p.Resp.Body.Close()
}
`
	faRebind, err := AnalyzeGoFile("wrapper_rebind.go", []byte(rebindSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	var leaks []string
	for _, f := range faRebind.Findings {
		if f.RuleID == policy.RuleResourceLeakAndErr {
			leaks = append(leaks, f.Message)
		}
	}
	if len(leaks) != 1 || leaks[0] == "" {
		t.Fatalf("expected exactly 1 leak finding (for overwritten resp1), got %+v", faRebind.Findings)
	}
	if want := "HTTP response resp1 obtained"; !containsSub(leaks[0], want) {
		t.Fatalf("expected leak for resp1, got %q", leaks[0])
	}
}

func TestGlobalSliceSubsliceEscapeDetected(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	src := `package state

import "slices"

var escapedSlice = []int{1, 2}
var clonedSlice = []int{3, 4}

func LeakSlice() []int {
	s := escapedSlice[:]
	return s
}

func SafeReadSlice() []int {
	return slices.Clone(clonedSlice[:])
}
`
	fa, err := AnalyzeGoFile("slice_escape.go", []byte(src), rt)
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]bool{}
	for _, f := range fa.Findings {
		if f.RuleID == policy.RuleMutableGlobalState {
			flagged[f.Symbol] = true
		}
	}
	if !flagged["escapedSlice"] {
		t.Fatalf("expected escapedSlice[:] to trigger mutable_global_state, got %+v", fa.Findings)
	}
	if flagged["clonedSlice"] {
		t.Fatalf("did not expect slices.Clone(clonedSlice[:]) to trigger mutable_global_state, got %+v", fa.Findings)
	}
}

func TestSiblingGuardsSliceBackingArrayPropagation(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	rt.GuardKeys = []string{"idempotency_key"}

	src := `package orders

import "context"

type Tx interface {
	Exec(context.Context, string, ...any) (any, error)
}

type Input struct {
	IdempotencyKey string
	Other          string
}

type holder struct {
	keys []string
}

func (h holder) overwrite(v string) {
	h.keys[0] = v
}

func setSlot(keys []string, v string) {
	keys[0] = v
}

func persist(ctx context.Context, tx Tx, key string) error {
	_, err := tx.Exec(ctx, "UPDATE orders SET status='ok' WHERE id=$1", key)
	return err
}

type Service struct {
	tx Tx
}

func (s *Service) BaselineProtected(ctx context.Context, in Input) error {
	return persist(ctx, s.tx, in.IdempotencyKey)
}

func (s *Service) ValueReceiverMutatesSlice(ctx context.Context, in Input) error {
	h := holder{keys: []string{in.IdempotencyKey}}
	h.overwrite(in.Other)
	return persist(ctx, s.tx, h.keys[0])
}

func (s *Service) ValueReceiverRestoresSlice(ctx context.Context, in Input) error {
	h := holder{keys: []string{in.Other}}
	h.overwrite(in.IdempotencyKey)
	return persist(ctx, s.tx, h.keys[0])
}

func (s *Service) HelperMutatesSlice(ctx context.Context, in Input) error {
	keys := []string{in.IdempotencyKey}
	setSlot(keys, in.Other)
	return persist(ctx, s.tx, keys[0])
}

func (s *Service) HelperRestoresSliceSubslice(ctx context.Context, in Input) error {
	keys := []string{in.Other}
	sub := keys[:]
	setSlot(sub, in.IdempotencyKey)
	return persist(ctx, s.tx, keys[0])
}

func (s *Service) BranchReturnIsolated(ctx context.Context, in Input, flag bool) error {
	keys := []string{in.IdempotencyKey}
	if flag {
		setSlot(keys, in.Other)
		return nil
	}
	return persist(ctx, s.tx, keys[0])
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/orders\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "service.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, errs, err := AnalyzeGoPackageSemanticsDetailed(context.Background(), dir, rt)
	if err != nil || len(errs) > 0 {
		t.Fatalf("AnalyzeGoPackageSemanticsDetailed failed: errs=%v err=%v", errs, err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == policy.RuleSiblingInvariantMismatch {
			got[f.Symbol] = true
		}
	}
	if !got["Service.ValueReceiverMutatesSlice"] || !got["Service.HelperMutatesSlice"] {
		t.Fatalf("expected backing-array overwrite methods to be flagged, got %+v", findings)
	}
	for _, clean := range []string{
		"Service.BaselineProtected",
		"Service.ValueReceiverRestoresSlice",
		"Service.HelperRestoresSliceSubslice",
		"Service.BranchReturnIsolated",
	} {
		if got[clean] {
			t.Fatalf("unexpected sibling_invariant_mismatch false positive on %s: %+v", clean, findings)
		}
	}
}

func TestUnboundedSelectLateralJSONBCaught(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	src := `package repo

import "database/sql"

func LateralElements(db *sql.DB) (*sql.Rows, error) {
	return db.Query("SELECT DISTINCT ON (o.id) o.id, e FROM orders o CROSS JOIN LATERAL jsonb_array_elements(o.items) AS e")
}

func LateralEach(db *sql.DB) (*sql.Rows, error) {
	return db.Query("SELECT k, v FROM items CROSS JOIN LATERAL jsonb_each(items.meta)")
}

func BoundedWhere(db *sql.DB, id int) (*sql.Rows, error) {
	return db.Query("SELECT o.id, e FROM orders o CROSS JOIN LATERAL jsonb_array_elements(o.items) AS e WHERE o.id = $1", id)
}
`
	fa, err := AnalyzeGoFile("lateral.go", []byte(src), rt)
	if err != nil {
		t.Fatal(err)
	}
	unbounded := map[string]bool{}
	for _, f := range fa.Findings {
		if f.RuleID == policy.RuleUnboundedSelect {
			unbounded[f.Symbol] = true
		}
	}
	if !unbounded["LateralElements"] || !unbounded["LateralEach"] {
		t.Fatalf("expected LATERAL jsonb_array_elements / jsonb_each without WHERE/LIMIT to trigger unbounded_select, got %+v", fa.Findings)
	}
	if unbounded["BoundedWhere"] {
		t.Fatalf("unexpected unbounded_select on BoundedWhere: %+v", fa.Findings)
	}
}

func TestDiffPureTestToProdRenameAndDeletedBlockCommentCursor(t *testing.T) {
	setupIsolatedGitEnv(t)

	t.Run("pure_test_to_prod_git_mv", func(t *testing.T) {
		repo := t.TempDir()
		runGitFixture(t, repo, nil, "init", "--quiet", "--template=")
		runGitFixture(t, repo, nil, "config", "user.name", "Rename Test")
		runGitFixture(t, repo, nil, "config", "user.email", "rename@example.invalid")
		runGitFixture(t, repo, nil, "config", "commit.gpgsign", "false")

		writeFixtureFile(t, repo, "pkg/helper_test.go", "package pkg\n\nfunc Helper() int { return 1 }\n")
		runGitFixture(t, repo, nil, "add", ".")
		runGitFixture(t, repo, nil, "commit", "--quiet", "-m", "initial test file")

		runGitFixture(t, repo, nil, "mv", "pkg/helper_test.go", "pkg/helper.go")
		lines, _, err := CollectDiffLineChanges(context.Background(), repo, "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		if !lines["pkg/helper.go"][0] {
			t.Fatalf("expected whole-file sentinel 0 on pure _test.go -> .go git mv, got %+v", lines)
		}
	})

	t.Run("deleted_block_comment_cursor", func(t *testing.T) {
		rawMixed := `diff --git a/sample.go b/sample.go
--- a/sample.go
+++ b/sample.go
@@ -2,2 +2,1 @@
-/*
-oldLine()
+newLine()
@@ -5 +4,0 @@
-*/
`
		lines := make(map[string]map[int]bool)
		deleted := make(map[string]map[int]bool)
		if err := parseGitDiffLineChanges(rawMixed, lines, deleted); err != nil {
			t.Fatal(err)
		}
		wantLines := map[int]bool{2: true, 3: true, 4: true}
		if !reflect.DeepEqual(lines["sample.go"], wantLines) {
			t.Fatalf("mixed-hunk deleted comment cursor mismatch: got %v want %v", lines["sample.go"], wantLines)
		}

		rawWholeDeleted := `diff --git a/clean.go b/clean.go
--- a/clean.go
+++ b/clean.go
@@ -2,3 +1,0 @@
-/*
-commentedOut()
-*/
`
		lines2 := make(map[string]map[int]bool)
		deleted2 := make(map[string]map[int]bool)
		if err := parseGitDiffLineChanges(rawWholeDeleted, lines2, deleted2); err != nil {
			t.Fatal(err)
		}
		if len(lines2["clean.go"]) != 0 {
			t.Fatalf("deleting a self-contained /* ... */ block must not mark surrounding lines: got %v", lines2["clean.go"])
		}
	})
}

func TestPRY4Y6_CallbackFuncLitOwnership(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime
	leakSrc := `package p

import (
	"io"
	"net/http"
	"sync"
)

var once sync.Once

func leakInOnce(url string) {
	once.Do(func() {
		r, err := http.Get(url)
		if err != nil {
			return
		}
		_ = r
	})
}

func outerNotClosedByCallback(url string) error {
	r, err := http.Get(url)
	if err != nil {
		return err
	}
	once.Do(func() {
		_ = r.Body.Close()
	})
	return nil
}

func closeInOnce(url string) {
	once.Do(func() {
		r, err := http.Get(url)
		if err != nil {
			return
		}
		defer r.Body.Close()
		_, _ = io.ReadAll(r.Body)
	})
}

func closeViaBoundJobInOnce(url string) {
	job := func() {
		r, err := http.Get(url)
		if err != nil {
			return
		}
		defer r.Body.Close()
		_, _ = io.ReadAll(r.Body)
	}
	once.Do(func() {
		job()
	})
}

func uninvokedCloserDoesNotCreditOuter(url string) error {
	r, err := http.Get(url)
	if err != nil {
		return err
	}
	unused := func() {
		_ = r.Body.Close()
	}
	_ = unused
	return nil
}
`
	fa, err := AnalyzeGoFile("once_cb.go", []byte(leakSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	leaks := make(map[string]bool)
	for _, f := range fa.Findings {
		if f.RuleID == policy.RuleResourceLeakAndErr {
			leaks[f.Symbol] = true
		}
	}
	if !leaks["leakInOnce"] {
		t.Fatalf("expected leakInOnce finding, got %+v", fa.Findings)
	}
	if !leaks["outerNotClosedByCallback"] {
		t.Fatalf("expected outerNotClosedByCallback finding, got %+v", fa.Findings)
	}
	if !leaks["uninvokedCloserDoesNotCreditOuter"] {
		t.Fatalf("expected uninvokedCloserDoesNotCreditOuter finding, got %+v", fa.Findings)
	}
	if leaks["closeInOnce"] {
		t.Fatalf("closeInOnce should not be flagged as leak, got %+v", fa.Findings)
	}
	if leaks["closeViaBoundJobInOnce"] {
		t.Fatalf("closeViaBoundJobInOnce should not be flagged as leak, got %+v", fa.Findings)
	}
}

func containsSub(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

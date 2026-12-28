package stages

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func checkPhase1b2ePost(t *testing.T, fixture string, want map[string]string) {
	t.Helper()
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                  "module example.com/branchfixture\n\ngo 1.26.0\n",
		".yct-dev/policy.yaml":    "mode: balanced\nretrieval:\n  qdrant_url: http://127.0.0.1:1\nruntime:\n  guard_keys: [idempotency_key]\n",
		"internal/plans/store.go": fixture,
	})
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil
	rep, err := RunPostFlight(context.Background(), repo, PostOptions{AuditAll: true, SkipExec: true, ReadOnly: true}, yctca.NewClient(), ret)
	if err != nil {
		t.Fatal(err)
	}
	semanticPass := false
	for name, check := range rep.Checks {
		if name == "go_types_semantics" {
			semanticPass = check.Status == "pass"
			if !semanticPass {
				t.Errorf("semantic check: %+v", check)
			}
		}
	}
	if !semanticPass {
		_, errors, err := analyzer.AnalyzeGoPackageSemanticsDetailed(context.Background(), filepath.Join(repo, "internal/plans"), policy.RuntimeConfig{GuardKeys: []string{"idempotency_key"}})
		t.Fatalf("Go package semantic check did not pass: %v %v", errors, err)
	}
	seen := map[string]int{}
	for _, issue := range rep.Issues {
		if issue.RuleID != policy.RuleSiblingInvariantMismatch && issue.RuleID != policy.RuleIdempotencyFallthrough {
			continue
		}
		seen[issue.Symbol]++
		if want[issue.Symbol] != issue.RuleID || seen[issue.Symbol] != 1 {
			t.Errorf("unexpected or duplicate target issue: %+v", issue)
		}
	}
	for symbol, rule := range want {
		if seen[symbol] != 1 {
			t.Errorf("%s: got %d target issues, want exactly one %s", symbol, seen[symbol], rule)
		}
	}
}

func TestPostPhase1b2eRound4(t *testing.T) {
	data, err := os.ReadFile("testdata/phase1b2e/store.go")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, name := range strings.Fields("MissingGuard TraceOnly LogLiteralOnly DerivedLogOnly ValidateOnly UnusedLocal HelperTraceOnly DiscardedSQL LogSQLAlias OverwrittenRead CapturedOverwrite ForeignCollision") {
		want["Store."+name] = policy.RuleSiblingInvariantMismatch
	}
	for _, name := range strings.Fields("NoRead OmitOwner OmitCurrency OmitAmount OmitEnd WrongTable WrongKeyColumn WrongKeyArgument WrongError SwallowConflict") {
		want["Store."+name] = policy.RuleIdempotencyFallthrough
	}
	checkPhase1b2ePost(t, string(data), want)
}

const phase1b2eHeader = `package plans
import ("context"; "strings"; "errors")
var ErrIdempotencyConflict=errors.New("different request")
type row interface { Scan(...any) error }
type transaction interface {
 Exec(context.Context, string, ...any) (any, error)
 QueryRow(context.Context, string, ...any) row
 RunAppWriteTx(context.Context, func(transaction) error) error
 RunWriteTx(context.Context, func(transaction) error) error
 WithWriteTx(context.Context, func(transaction) error) error
 RunAppTx(context.Context, func(transaction) error) error
 RunLedgerTx(context.Context, func(transaction) error) error
 Transaction(context.Context, func(transaction) error) error
 WithTx(context.Context, func(transaction) error) error
 ReadOnly(context.Context, func(transaction) error) error
 WithTxReadOnly(context.Context, func(transaction) error) error
 WithTxRead_Only(context.Context, func(transaction) error) error
}
type Input struct { IdempotencyKey, Other string }
type Receipt struct{}
type Store struct { tx transaction }
func trimValue(value string) string { return strings.TrimSpace(value) }
func persist(ctx context.Context, tx transaction, key string) error { _,err:=tx.Exec(ctx,"UPDATE work_items SET owner='saved' WHERE ticket=$1",key); return err }
func withinTx(ctx context.Context, tx transaction, apply func(transaction) error) error { return apply(tx) }
func replayTx[T any](ctx context.Context, tx transaction, key string) error { return persist(ctx,tx,key) }
func replayPair[A, B any](ctx context.Context, tx transaction, key string) error { return persist(ctx,tx,key) }
type writer[T any] struct { tx transaction }
func (w writer[T]) apply(ctx context.Context,key string) error {return persist(ctx,w.tx,key)}
func (s *Store) Protected(ctx context.Context, in Input, flag bool) error { return persist(ctx,s.tx,in.IdempotencyKey) }
`

func TestPostPhase1b2eBranchesAndClosures(t *testing.T) {
	var fixture strings.Builder
	fixture.WriteString(phase1b2eHeader)
	want := map[string]string{}
	const sink = `; return persist(ctx,s.tx,key)`
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"Reversed", `key:=in.Other; if ""!=in.IdempotencyKey {key=in.IdempotencyKey}` + sink, false},
		{"Negated", `key:=in.Other; if !(in.IdempotencyKey=="") {key=in.IdempotencyKey}` + sink, false},
		{"EmptyElse", `key:=in.Other; if ""==in.IdempotencyKey {key=in.Other} else {key=in.IdempotencyKey}` + sink, false},
		{"Length", `key:=in.Other; if len(in.IdempotencyKey)>0 {key=in.IdempotencyKey}` + sink, false},
		{"ReverseLength", `key:=in.Other; if 0<len(in.IdempotencyKey) {key=in.IdempotencyKey}` + sink, false},
		{"ZeroLength", `key:=in.Other; if 0==len(in.IdempotencyKey) {key=in.Other} else {key=in.IdempotencyKey}` + sink, false},
		{"LengthZero", `key:=in.Other; if len(in.IdempotencyKey)==0 {key=in.Other} else {key=in.IdempotencyKey}` + sink, false},
		{"LengthNotDependency", `key:=len(in.IdempotencyKey); _,err:=s.tx.Exec(ctx,"UPDATE work_items SET owner=$1",key); return err`, true},
		{"TrimReversed", `key:=in.Other; if ""!=strings.TrimSpace(in.IdempotencyKey) {key=in.IdempotencyKey}` + sink, false},
		{"TrimNegated", `key:=in.Other; if !(strings.TrimSpace(in.IdempotencyKey)!="") {key=in.Other} else {key=in.IdempotencyKey}` + sink, false},
		{"TrimAlias", `key:=in.Other; alias:=strings.TrimSpace(in.IdempotencyKey); keyed:=alias!=""; if keyed {key=alias}` + sink, false},
		{"AndConservative", `key:=in.Other; keyed:=in.IdempotencyKey!=""; if keyed && flag {key=in.IdempotencyKey}` + sink, true},
		{"OrConservative", `key:=in.Other; keyed:=in.IdempotencyKey!=""; if keyed || flag {key=in.Other} else {key=in.IdempotencyKey}` + sink, true},
		{"OrKeyed", `key:=in.Other; if in.IdempotencyKey!="" || flag {key=in.IdempotencyKey}` + sink, false},
		{"AndEmpty", `key:=in.Other; if in.IdempotencyKey=="" && flag {key=in.Other} else {key=in.IdempotencyKey}` + sink, false},
		{"OrEmptyConservative", `key:=in.Other; if in.IdempotencyKey=="" || flag {key=in.Other} else {key=in.IdempotencyKey}` + sink, true},
		{"BothPredicates", `key:=in.Other; if in.IdempotencyKey!="" && ""!=strings.TrimSpace(in.IdempotencyKey) {key=in.IdempotencyKey}` + sink, false},
		{"OrdinaryOverwrite", `key:=in.IdempotencyKey; if flag {key=in.Other}` + sink, true},
		{"BothGuarded", `key:=in.Other; if flag {key=in.IdempotencyKey} else {key="prefix:"+in.IdempotencyKey}` + sink, false},
		{"BothMissing", `key:=in.IdempotencyKey; if flag {key=in.Other} else {key="plain"}` + sink, true},
		{"KeyedOverwrite", `key:=in.IdempotencyKey; if in.IdempotencyKey!="" {key=in.Other}` + sink, true},
		{"NestedField", `alias:=Input{Other:in.Other}; if in.IdempotencyKey!="" {alias.Other=in.IdempotencyKey}; return persist(ctx,s.tx,alias.Other)`, false},
		{"InitShadow", `key:=in.IdempotencyKey; if key:=in.Other; flag {_=key}` + sink, false},
		{"InitOuterWrite", `key:=in.IdempotencyKey; if key=in.Other; flag {_=key}` + sink, true},
		{"InitPredicateShadow", `key:=in.Other; keyed:=in.IdempotencyKey!=""; if keyed:=flag; keyed {key=in.IdempotencyKey}; _=keyed` + sink, true},
		{"PredicateShared", `key:=in.Other; keyed:=false; if flag {keyed=in.IdempotencyKey!=""} else {keyed=""!=in.IdempotencyKey}; if keyed {key=in.IdempotencyKey}` + sink, false},
		{"PredicateUncertain", `key:=in.Other; keyed:=in.IdempotencyKey!=""; if flag {keyed=flag}; if keyed {key=in.IdempotencyKey}` + sink, true},
		{"InitScan", `var stored string; if err:=s.tx.QueryRow(ctx,"SELECT owner FROM work_items WHERE ticket=$1",in.Other).Scan(&stored);err!=nil{return err}; if stored!=in.IdempotencyKey {return ErrIdempotencyConflict}; return persist(ctx,s.tx,in.Other)`, false},
		{"ThenReturn", `key:=in.IdempotencyKey; if flag {key=in.Other; return nil}` + sink, false},
		{"ElseReturn", `key:=in.Other; if flag {key=in.IdempotencyKey} else {return nil}` + sink, false},
		{"NestedReturn", `key:=in.Other; if flag {if in.Other=="" {return nil} else {panic("stop")}} else {key=in.IdempotencyKey}` + sink, false},
		{"ShadowPanic", `panic:=func(string){}; key:=in.IdempotencyKey; if flag {key=in.Other;panic("continue")}` + sink, true},
		{"DeadSink", `if flag {return nil} else {panic("stop")}; return persist(ctx,s.tx,in.Other)`, false},
		{"ShadowLen", `len:=func(string) int{return 1}; key:=in.Other; if len(in.IdempotencyKey)>0 {key=in.IdempotencyKey}` + sink, true},
		{"ClosureLatest", `key:=in.Other; f:=func(transaction) error{return persist(ctx,s.tx,key)}; key=in.IdempotencyKey; return withinTx(ctx,s.tx,f)`, false},
		{"ClosureAfterJoin", `key:=in.Other; f:=func(transaction) error{return persist(ctx,s.tx,key)}; if in.IdempotencyKey!="" {key=in.IdempotencyKey}; return withinTx(ctx,s.tx,f)`, false},
		{"ClosureInitCondition", `key:=in.Other; f:=func()bool{_=persist(ctx,s.tx,key);return true}; if key=in.IdempotencyKey; f() {}; return nil`, false},
		{"ClosureInitConditionOverwrite", `key:=in.IdempotencyKey; f:=func()bool{_=persist(ctx,s.tx,key);return true}; if key=in.Other; f() {}; return nil`, true},
		{"ClosureOverwrite", `key:=in.IdempotencyKey; f:=func(transaction) error{return persist(ctx,s.tx,key)}; key=in.Other; return withinTx(ctx,s.tx,f)`, true},
		{"ClosureBranchLatest", `key:=in.Other; f:=func(transaction) error{return persist(ctx,s.tx,key)}; if flag {key=in.IdempotencyKey; return withinTx(ctx,s.tx,f)}; return nil`, false},
		{"ClosureBranchOverwrite", `key:=in.IdempotencyKey; f:=func(transaction) error{return persist(ctx,s.tx,key)}; if flag {key=in.Other; return withinTx(ctx,s.tx,f)}; return nil`, true},
		{"ClosureWrite", `key:=in.Other; f:=func(){key=in.IdempotencyKey}; f()` + sink, false},
		{"ClosureWriteOverwrite", `key:=in.IdempotencyKey; f:=func(){key=in.Other}; f()` + sink, true},
		{"ClosureBranchIsolation", `key:=in.Other; f:=func(){key=in.IdempotencyKey}; if flag {f()}` + sink, true},
		{"ClosureBranchErase", `key:=in.IdempotencyKey; f:=func(){key=in.Other}; if flag {f()} else {return persist(ctx,s.tx,key)}; return nil`, false},
		{"ClosureParamIsolation", `key:=in.IdempotencyKey; f:=func(key string){_=key}; f(in.Other)` + sink, false},
		{"ClosureIIFEWrite", `key:=in.Other; (func(){key=in.IdempotencyKey})()` + sink, false},
		{"ClosureHelperWrite", `key:=in.Other; f:=func(transaction) error{key=in.IdempotencyKey;return nil}; _=withinTx(ctx,s.tx,f)` + sink, false},
		{"SQLPrefix", `query:="UPDATE work_items SET owner='a'"; if flag {query+=" WHERE idempotency_key=$1"}; _,err:=s.tx.Exec(ctx,query,in.Other); return err`, true},
		{"SQLShared", `query:=""; if flag {query="UPDATE work_items SET idempotency_key=$1 WHERE ticket='a'"} else {query="UPDATE work_items SET idempotency_key=$1 WHERE ticket='b'"}; _,err:=s.tx.Exec(ctx,query,in.Other); return err`, false},
		{"SQLPartialWord", `query:=""; if flag {query="UPDATE idempotency_keys SET owner='a'"} else {query="UPDATE idempotency_keyset SET owner='b'"}; _,err:=s.tx.Exec(ctx,query,in.Other); return err`, true},
		{"SQLKeyed", `query:="UPDATE work_items SET owner='a'"; if in.IdempotencyKey!="" {query+=" WHERE idempotency_key=$1"}; _,err:=s.tx.Exec(ctx,query,in.Other); return err`, false},
		{"SQLEmptyElse", `query:="UPDATE work_items SET owner='a'"; if in.IdempotencyKey=="" {query+=" WHERE ticket=$1"} else {query+=" WHERE idempotency_key=$1"}; _,err:=s.tx.Exec(ctx,query,in.Other); return err`, false},
	} {
		fmt.Fprintf(&fixture, "\nfunc (s *Store) %s(ctx context.Context,in Input,flag bool) error {%s}\n", tc.name, tc.body)
		if tc.missing {
			want["Store."+tc.name] = policy.RuleSiblingInvariantMismatch
		}
	}
	checkPhase1b2ePost(t, fixture.String(), want)
}

func TestPostPhase1b2eWrappersAndGenerics(t *testing.T) {
	var fixture strings.Builder
	fixture.WriteString(phase1b2eHeader)
	want := map[string]string{}
	for i, wrapper := range []string{"RunAppWriteTx", "RunWriteTx", "WithWriteTx", "RunAppTx", "RunLedgerTx", "Transaction", "WithTx"} {
		recv := fmt.Sprintf("Wrapper%d", i)
		fmt.Fprintf(&fixture, "type %s struct {tx transaction}\n", recv)
		for _, variant := range []struct{ name, key string }{{"Guarded", "in.IdempotencyKey"}, {"Missing", "in.Other"}} {
			fmt.Fprintf(&fixture, `func(s *%s) %s(ctx context.Context,in Input) error { return s.tx.%s(ctx,func(tx transaction) error { err:=tx.QueryRow(ctx,"SELECT owner FROM work_items WHERE ticket=$1",%s).Scan();return err }) }
`, recv, variant.name, wrapper, variant.key)
		}
		want[recv+".Missing"] = policy.RuleSiblingInvariantMismatch
		for _, variant := range []struct{ name, key string }{{"WriteGuarded", "in.IdempotencyKey"}, {"WriteMissing", "in.Other"}} {
			fmt.Fprintf(&fixture, `func(s *%s) %s(ctx context.Context,in Input) error { return s.tx.%s(ctx,func(tx transaction) error {return persist(ctx,tx,%s)}) }
`, recv, variant.name, wrapper, variant.key)
		}
		want[recv+".WriteMissing"] = policy.RuleSiblingInvariantMismatch
		for _, read := range []string{"ReadOnly", "WithTxReadOnly", "WithTxRead_Only"} {
			fmt.Fprintf(&fixture, `func(s *%s) %s(ctx context.Context,in Input) error { return s.tx.%s(ctx,func(tx transaction) error { return tx.QueryRow(ctx,"SELECT owner FROM work_items WHERE ticket=$1",in.Other).Scan() }) }
`, recv, read, read)
		}
	}
	for i, call := range []string{"replayTx[Receipt]", "(replayTx[Receipt])", "replayPair[Receipt, Input]", "(replayPair[Receipt, Input])"} {
		recv := fmt.Sprintf("Generic%d", i)
		fmt.Fprintf(&fixture, "type %s struct {tx transaction}\n", recv)
		for _, variant := range []struct{ name, key string }{{"Guarded", "in.IdempotencyKey"}, {"Missing", "in.Other"}} {
			fmt.Fprintf(&fixture, "func(s *%s) %s(ctx context.Context,in Input) error {return %s(ctx,s.tx,%s)}\n", recv, variant.name, call, variant.key)
		}
		want[recv+".Missing"] = policy.RuleSiblingInvariantMismatch
	}
	fixture.WriteString(`type GenericReceiver struct{tx transaction}
func(s *GenericReceiver) Guarded(ctx context.Context,in Input) error {return (writer[Receipt]{tx:s.tx}.apply)(ctx,in.IdempotencyKey)}
func(s *GenericReceiver) Missing(ctx context.Context,in Input) error {return (writer[Receipt]{tx:s.tx}.apply)(ctx,in.Other)}
`)
	want["GenericReceiver.Missing"] = policy.RuleSiblingInvariantMismatch
	checkPhase1b2ePost(t, fixture.String(), want)
}

func TestPostPhase1b2eReadOnlyWrapperCallbacks(t *testing.T) {
	for _, wrapper := range []string{"WithTxReadOnly", "WithTxRead_Only", "WithWriteTx"} {
		for _, receiver := range []string{"s", "readOnlyStore", "read_onlyStore"} {
			t.Run(wrapper+"/"+receiver, func(t *testing.T) {
				fixture := phase1b2eHeader
				for _, tc := range []struct{ name, body string }{
					{"PureQuery", `return tx.QueryRow(ctx,"SELECT owner FROM work_items WHERE ticket=$1",in.Other).Scan()`},
					{"WriteGuarded", `return persist(ctx,tx,in.IdempotencyKey)`},
					{"WriteMissing", `return persist(ctx,tx,in.Other)`},
				} {
					fixture += fmt.Sprintf("\nfunc (%s *Store) %s(ctx context.Context,in Input) error {return %s.tx.%s(ctx,func(tx transaction) error {%s})}\n", receiver, tc.name, receiver, wrapper, tc.body)
				}
				want := map[string]string{"Store.WriteMissing": policy.RuleSiblingInvariantMismatch}
				if wrapper == "WithWriteTx" {
					want["Store.PureQuery"] = policy.RuleSiblingInvariantMismatch
				}
				checkPhase1b2ePost(t, fixture, want)
			})
		}
	}
}

func TestPostPhase1b2eHelperCaptureViews(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"InitOverwrite", `key:=in.IdempotencyKey; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if key=in.Other; withinTx(ctx,s.tx,f)!=nil {return nil}; return nil`, true},
		{"InitGuard", `key:=in.Other; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if key=in.IdempotencyKey; withinTx(ctx,s.tx,f)!=nil {return nil}; return nil`, false},
		{"InitComparisonOverwrite", `key:=in.IdempotencyKey; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if key=in.Other; withinTx(ctx,s.tx,f)==nil {return nil}; return nil`, true},
		{"InitComparisonGuard", `key:=in.Other; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if key=in.IdempotencyKey; withinTx(ctx,s.tx,f)==nil {return nil}; return nil`, false},
		{"InitSiblingIsolation", `key:=in.Other; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if flag {if key=in.IdempotencyKey; flag {return nil}; return nil} else {return withinTx(ctx,s.tx,f)}`, true},
		{"InitSiblingPreservesGuard", `key:=in.IdempotencyKey; f:=func(transaction)error{return persist(ctx,s.tx,key)}; if flag {if key=in.Other; flag {return nil}; return nil} else {return withinTx(ctx,s.tx,f)}`, false},
		{"GlobalLatest", `f:=func(transaction)error{return persist(ctx,s.tx,capturedTicket)}; capturedTicket=in.IdempotencyKey; return withinTx(ctx,s.tx,f)`, false},
		{"GlobalOverwrite", `f:=func(transaction)error{return persist(ctx,s.tx,capturedTicket)}; capturedTicket=in.IdempotencyKey; capturedTicket="plain"; return withinTx(ctx,s.tx,f)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := phase1b2eHeader + "\nvar capturedTicket = \"\"\n"
			fixture += fmt.Sprintf("func(s *Store) Capture(ctx context.Context,in Input,flag bool)error {%s}\n", tc.body)
			want := map[string]string{}
			if tc.missing {
				want["Store.Capture"] = policy.RuleSiblingInvariantMismatch
			}
			checkPhase1b2ePost(t, fixture, want)
		})
	}
}

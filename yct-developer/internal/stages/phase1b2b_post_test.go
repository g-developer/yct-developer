package stages

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/yctca"
)

func TestPostDistinguishesMissAndIdempotentReadBack(t *testing.T) {
	const fixture = `package ledger

import (
  "context"
  "database/sql"
  "errors"
)

type Item struct { Label string; Units int }
var ErrIdempotencyConflict = errors.New("same key with different arguments")

type store interface {
  Exec(context.Context, string, ...any) (any, error)
  GetByItemKey(context.Context, string) (Item, error)
}

func findItem(ctx context.Context, db store, key string) (item Item, found bool, err error) {
  item, err = db.GetByItemKey(ctx, key)
  if errors.Is(err, sql.ErrNoRows) { return Item{}, false, nil }
  if err != nil { return Item{}, false, err }
  return item, true, nil
}

func silentItem(ctx context.Context, db store, key string) (Item, error) {
  item, err := db.GetByItemKey(ctx, key)
  if errors.Is(err, sql.ErrNoRows) { return Item{}, nil }
  return item, err
}

func broadFallback(ctx context.Context, db store, key string) (Item, bool, error) {
  item, err := db.GetByItemKey(ctx, key)
  if errors.Is(err, sql.ErrNoRows) || err != nil { return Item{}, false, nil }
  return item, true, nil
}

func saveChecked(ctx context.Context, db store, key string, input Item) (Item, error) {
  if _, err := db.Exec(ctx, "INSERT INTO items (idempotency_key, label, units) VALUES ($1, $2, $3) ON CONFLICT (idempotency_key) DO NOTHING", key, input.Label, input.Units); err != nil { return Item{}, err }
  existing, err := db.GetByItemKey(ctx, key)
  if err != nil { return Item{}, err }
  if existing.Label != input.Label || existing.Units != input.Units { return Item{}, ErrIdempotencyConflict }
  return existing, nil
}

func saveWrongKey(ctx context.Context, db store, key, other string, input Item) (Item, error) {
  if _, err := db.Exec(ctx, "INSERT INTO items (idempotency_key, label, units) VALUES ($1, $2, $3) ON CONFLICT (idempotency_key) DO NOTHING", key, input.Label, input.Units); err != nil { return Item{}, err }
  existing, err := db.GetByItemKey(ctx, other)
  if err != nil { return Item{}, err }
  if existing.Label != input.Label || existing.Units != input.Units { return Item{}, ErrIdempotencyConflict }
  return existing, nil
}

func savePartial(ctx context.Context, db store, key string, input Item) (Item, error) {
  if _, err := db.Exec(ctx, "INSERT INTO items (idempotency_key, label, units) VALUES ($1, $2, $3) ON CONFLICT (idempotency_key) DO NOTHING", key, input.Label, input.Units); err != nil { return Item{}, err }
  existing, err := db.GetByItemKey(ctx, key)
  if err != nil { return Item{}, err }
  if existing.Label != input.Label { return Item{}, ErrIdempotencyConflict }
  return existing, nil
}

func saveSilent(ctx context.Context, db store, key string, input Item) (Item, error) {
  _, err := db.Exec(ctx, "INSERT INTO items (idempotency_key, label, units) VALUES ($1, $2, $3) ON CONFLICT (idempotency_key) DO NOTHING", key, input.Label, input.Units)
  return input, err
}
`
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                   "module example.com/adapterfixture\n\ngo 1.25.0\n",
		".yct-dev/policy.yaml":     "mode: balanced\nretrieval:\n  qdrant_url: http://127.0.0.1:1\n",
		"internal/ledger/store.go": fixture,
	})
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil
	rep, err := RunPostFlight(context.Background(), repo, PostOptions{AuditAll: true, SkipExec: true, ReadOnly: true}, yctca.NewClient(), ret)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"silentItem": policy.RuleEmptyRowsSilentFallback, "broadFallback": policy.RuleEmptyRowsSilentFallback,
		"saveWrongKey": policy.RuleIdempotencyFallthrough, "savePartial": policy.RuleIdempotencyFallthrough, "saveSilent": policy.RuleIdempotencyFallthrough,
	}
	seen := make(map[string]bool)
	for _, issue := range rep.Issues {
		if issue.RuleID != policy.RuleEmptyRowsSilentFallback && issue.RuleID != policy.RuleIdempotencyFallthrough {
			continue
		}
		if want[issue.Symbol] != issue.RuleID {
			t.Errorf("unexpected Post issue: %+v", issue)
		}
		seen[issue.Symbol] = true
	}
	for sym, rule := range want {
		if !seen[sym] {
			t.Errorf("Post did not report %s for %s; got %+v", rule, sym, rep.Issues)
		}
	}
}

func TestPostGuardedConflictReadBack(t *testing.T) {
	const header = `package plans
import (
    "context"
    "errors"
    "time"
)

type row interface { Scan(...any) error }
type transaction interface {
    Exec(context.Context, string, ...any) (any, error)
    QueryRow(context.Context, string, ...any) row
}
type Store struct { tx transaction }
type Command struct {
    IdempotencyKey, PreviousIdempotencyKey string
    Tenant, Title, Kind, Budget, Currency string
    Start, End time.Time
}
type Plan struct {
    ID, Tenant, Title, Kind, Currency string
    Start, End time.Time
}
var ErrIdempotencyConflict = errors.New("key already used for a different plan")
func planIDFor(key string) string { return "plan:" + key }

func (r *Store) Rename(ctx context.Context, cmd Command) error {
    _, err := r.tx.Exec(ctx, "UPDATE demo.plans SET title=$1 WHERE plan_id=$2", cmd.Title, planIDFor(cmd.IdempotencyKey))
    return err
}
func (r *Store) Archive(ctx context.Context, IdempotencyKey string) error {
    _, err := r.tx.Exec(ctx, "UPDATE demo.plans SET status='ARCHIVED' WHERE plan_id=$1", planIDFor(IdempotencyKey))
    return err
}
func (r *Store) SkipGuard(ctx context.Context, IdempotencyKey string, cmd Command) error {
    // cmd.IdempotencyKey does not participate in this write.
    _, err := r.tx.Exec(ctx, "UPDATE demo.plans SET title=$1 WHERE plan_id=$2", cmd.Title, cmd.PreviousIdempotencyKey)
    return err
}
`
	const createPrefix = `
func (r *Store) Create(ctx context.Context, cmd Command) (Plan, error) {
    const insert = "INSERT INTO demo.plans (plan_id, tenant, title, kind, total_budget_amt, currency, start_date, end_date, status) VALUES ($1, $2, $3, $4, $5, $6, $7::date, $8::date, 'ACTIVE')"
    query := insert
    keyed := cmd.IdempotencyKey != ""
    if keyed { query += " ON CONFLICT (plan_id) DO NOTHING" }
    planID := planIDFor(cmd.IdempotencyKey)
    budget := cmd.Budget
    start := cmd.Start.Format(time.DateOnly)
    end := cmd.End.Format(time.DateOnly)
    _, err := r.tx.Exec(ctx, query, planID, cmd.Tenant, cmd.Title, cmd.Kind, budget, cmd.Currency, start, end)
    if err != nil { return Plan{}, err }
`
	const readBack = `    if keyed {
        var stored Plan
        var storedBudget string
        if err := r.tx.QueryRow(ctx, "SELECT p.plan_id, p.tenant, p.title, p.kind, p.total_budget_amt::text, p.currency, p.start_date, p.end_date FROM demo.plans AS p WHERE p.plan_id=$1", planID).Scan(&stored.ID, &stored.Tenant, &stored.Title, &stored.Kind, &storedBudget, &stored.Currency, &stored.Start, &stored.End); err != nil { return Plan{}, err }
        if stored.Tenant != cmd.Tenant || stored.Title != cmd.Title || stored.Kind != cmd.Kind || storedBudget != budget || stored.Currency != cmd.Currency || stored.Start.Format(time.DateOnly) != start || stored.End.Format(time.DateOnly) != end { return Plan{}, ErrIdempotencyConflict }
        return stored, nil
    }
`
	const create = createPrefix + readBack + `    return Plan{ID: planID}, nil
}
`
	var fixture strings.Builder
	fixture.WriteString(header)
	fixture.WriteString(create)
	want := map[string]string{"Store.SkipGuard": policy.RuleSiblingInvariantMismatch}
	for _, tc := range []struct{ name, old, replacement string }{
		{"Silent", readBack, ""},
		{"MissingBudget", " || storedBudget != budget", ""},
		{"OmitCurrency", " || stored.Currency != cmd.Currency", ""},
		{"OmitOwner", "stored.Tenant != cmd.Tenant || ", ""},
		{"SwallowConflict", "return Plan{}, ErrIdempotencyConflict", "return Plan{}, nil"},
		{"MissingEnd", " || stored.End.Format(time.DateOnly) != end", ""},
		{"OtherKey", "p.plan_id=$1", "p.tenant=$1"},
		{"OtherArg", ", planID).Scan", ", cmd.Tenant).Scan"},
		{"OtherTable", "FROM demo.plans AS", "FROM demo.old_plans AS"},
		{"OtherError", "return Plan{}, ErrIdempotencyConflict", `return Plan{}, errors.New("unexpected row")`},
		{"OtherGuard", "    if keyed {\n", "    if cmd.Tenant != \"\" {\n"},
		{"SwallowedScanError", "); err != nil { return Plan{}, err }", "); err != nil { return Plan{}, nil }"},
	} {
		mutant := strings.Replace(create, tc.old, tc.replacement, 1)
		if mutant == create {
			t.Fatalf("variant %s did not change the fixture", tc.name)
		}
		name := "Create" + tc.name
		fixture.WriteString(strings.Replace(mutant, " Create(", " "+name+"(", 1))
		want["Store."+name] = policy.RuleIdempotencyFallthrough
	}

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                  "module example.com/planfixture\n\ngo 1.25.0\n",
		".yct-dev/policy.yaml":    "mode: balanced\nretrieval:\n  qdrant_url: http://127.0.0.1:1\n",
		"internal/plans/store.go": fixture.String(),
	})
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil
	rep, err := RunPostFlight(context.Background(), repo, PostOptions{AuditAll: true, SkipExec: true, ReadOnly: true}, yctca.NewClient(), ret)
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range rep.Issues {
		if issue.RuleID != policy.RuleIdempotencyFallthrough && issue.RuleID != policy.RuleSiblingInvariantMismatch {
			continue
		}
		if want[issue.Symbol] != issue.RuleID {
			t.Errorf("unexpected Post issue: %+v", issue)
			continue
		}
		delete(want, issue.Symbol)
	}
	if len(want) > 0 {
		t.Errorf("missing Post issues: %v", want)
	}
}

func TestPostSiblingGuardValueFlow(t *testing.T) {
	const header = `package plans
import ("context"; "fmt"; "log"; "errors"; "strings"; "net/http"; "time"; "example.com/siblingfixture/domain")
type row interface { Scan(...any) error }
type transaction interface {
 Exec(context.Context, string, ...any) (any, error)
 QueryRow(context.Context, string, ...any) row
 RunAppTx(context.Context, func(transaction) error) error
 GetRecord(context.Context, string) (Command, error)
 Delegate(context.Context, Command) error
 CheckCharacters(string) bool
}
type Store struct { tx transaction; foreign transaction }
type Command struct { IdempotencyKey, PreviousIdempotencyKey, Title string; Headers http.Header }
type NaturalCommand struct { PlanID, Title string; Date time.Time }
type Batch struct { Items []Command }
type NaturalBatch struct { Items [1]*NaturalCommand }
type OpaqueBatch struct { Items []any }
var ErrIdempotencyConflict = errors.New("different payload")
func derive(key string) string { return fmt.Sprintf("plan:%s", key) }
func (s *Store) NaturalKey(ctx context.Context, cmd NaturalCommand) error {
 _, err := s.tx.Exec(ctx, "INSERT INTO snapshots (plan_id, title) VALUES ($1,$2) ON CONFLICT (plan_id) DO NOTHING", cmd.PlanID, cmd.Title)
 return err
}
func (s *Store) UnknownInput(ctx context.Context, cmd any) error {
 _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1", cmd)
 return err
}
func (s *Store) MissingBatchKey(ctx context.Context, cmd Batch) error {
 _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1", cmd.Items[0].Title)
 return err
}
func (s *Store) GuardedBatch(ctx context.Context, cmd Batch) error {
 return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)
}
func (s *Store) GuardedRange(ctx context.Context, cmd Batch) error {
 for _, item := range cmd.Items {
  if err := persist(ctx, s.tx, item.IdempotencyKey); err != nil { return err }
 }
 return nil
}
func (s *Store) NaturalBatchKey(ctx context.Context, cmd NaturalBatch) error {
 _, err := s.tx.Exec(ctx, "INSERT INTO snapshots (plan_id, title) VALUES ($1,$2) ON CONFLICT (plan_id) DO NOTHING", cmd.Items[0].PlanID, cmd.Items[0].Title)
 return err
}
func (s *Store) OpaqueBatchInput(ctx context.Context, cmd OpaqueBatch) error {
 _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1", cmd.Items[0])
 return err
}
func (s *Store) Direct(ctx context.Context, cmd Command) error {
 _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE idempotency_key=$2", cmd.Title, cmd.IdempotencyKey)
 return err
}
func (s *Store) ImportedInput(ctx context.Context, cmd domain.Command) error {
 return persist(ctx, s.tx, derive(cmd.IdempotencyKey))
}
func (s *Store) CreateNested(ctx context.Context, cmd Command) error {
 return s.tx.RunAppTx(ctx, func(tx transaction) error {
  id := fmt.Sprintf("plan:%s", derive(cmd.IdempotencyKey))
  _, err := tx.Exec(ctx, "INSERT INTO plans (plan_id, title) VALUES ($1,$2) ON CONFLICT (plan_id) DO NOTHING", id, cmd.Title)
  if err != nil { return err }
  var stored string
  if err := tx.QueryRow(ctx, "SELECT title FROM plans WHERE plan_id=$1", id).Scan(&stored); err != nil { return err }
  if stored != cmd.Title { return ErrIdempotencyConflict }
  return nil
 })
}
`
	const write = `_, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, cmd.PreviousIdempotencyKey); return err`
	var fixture strings.Builder
	fixture.WriteString(header)
	want := map[string]bool{"Store.UnknownInput": true, "Store.MissingBatchKey": true, "Store.OpaqueBatchInput": true}
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"MissingGuard", write, true},
		{"DiscardedSQL", `_ = "SELECT idempotency_key FROM plans"; ` + write, true},
		{"TraceOnly", `log.Printf("received request %s", cmd.IdempotencyKey); ` + write, true},
		{"LogLiteralOnly", `log.Printf("idempotency_key=%s", cmd.IdempotencyKey); ` + write, true},
		{"LogSQLAlias", `message := "UPDATE idempotency_key SET idempotency_key=%s"; log.Printf(message, cmd.IdempotencyKey); ` + write, true},
		{"DerivedLogOnly", `id := derive(cmd.IdempotencyKey); log.Print(id); ` + write, true},
		{"ValidateOnly", `if cmd.IdempotencyKey == "" || strings.ContainsRune(cmd.IdempotencyKey, 0) { return errors.New("invalid key") }; ` + write, true},
		{"PredicateOnly", `if !s.foreign.CheckCharacters(cmd.IdempotencyKey) { return errors.New("invalid key") }; ` + write, true},
		{"UnusedLocal", `key := cmd.IdempotencyKey; _ = key; ` + write, true},
		{"HelperTraceOnly", `noteKey(cmd); ` + write, true},
		{"HeaderGetOnly", `_ = cmd.Headers.Get(cmd.IdempotencyKey); ` + write, true},
		{"SwitchMissingGuard", `switch cmd.Title { case "saved": ` + write + `; default: return nil }`, true},
		{"SwitchGuarded", `switch cmd.Title { case "saved": _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, cmd.IdempotencyKey); return err; default: return nil }`, false},
		{"Overwrite", `key := cmd.IdempotencyKey; key = cmd.PreviousIdempotencyKey; _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, key); return err`, true},
		{"Shadow", `key := cmd.IdempotencyKey; { key := cmd.PreviousIdempotencyKey; _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, key); return err }; _ = key; return nil`, true},
		{"OtherField", `alias := cmd; key := alias.Title; _, err := s.tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, key); return err`, true},
		{"WrongHelperArgument", `return persist(ctx, s.tx, cmd.PreviousIdempotencyKey)`, true},
		{"PhantomParameter", `return namedKey(ctx, s.tx, cmd.Title)`, true},
		{"DelegatedMissing", `return unguarded(ctx, s.tx, cmd)`, true},
		{"ForeignCollision", `_, err := s.foreign.Exec(ctx, "UPDATE plans SET title=$1", cmd.Title); traceKey(cmd.IdempotencyKey); return err`, true},
		{"ForeignMethodCollision", `if err := s.foreign.Delegate(ctx, cmd); err != nil { return err }; ` + write, true},
		{"ConstantComparison", `if cmd.IdempotencyKey != "fixed" { return ErrIdempotencyConflict }; ` + write, true},
		{"SameRequestComparison", `if cmd.IdempotencyKey != cmd.PreviousIdempotencyKey { return ErrIdempotencyConflict }; ` + write, true},
		{"OverwrittenRead", `stored, _ := s.tx.GetRecord(ctx, cmd.Title); stored.IdempotencyKey = cmd.Title; if stored.IdempotencyKey != cmd.IdempotencyKey { return ErrIdempotencyConflict }; ` + write, true},
		{"LengthComparison", `stored, _ := s.tx.GetRecord(ctx, cmd.Title); if len(cmd.IdempotencyKey) != len(stored.IdempotencyKey) { return ErrIdempotencyConflict }; ` + write, true},
		{"UnusedClosure", `f := func() error { return persist(ctx, s.tx, cmd.IdempotencyKey) }; _ = f; ` + write, true},
		{"Alias", `alias := cmd; return persist(ctx, s.tx, derive(alias.IdempotencyKey))`, false},
		{"LocalPureFunction", `makeID := func(key string) string { return fmt.Sprintf("plan:%s", key) }; return persist(ctx, s.tx, makeID(cmd.IdempotencyKey))`, false},
		{"LocalWrongArgument", `makeID := func(IdempotencyKey string) string { return fmt.Sprintf("plan:%s", IdempotencyKey) }; return persist(ctx, s.tx, makeID(cmd.Title))`, true},
		{"Composite", `input := Command{IdempotencyKey: cmd.IdempotencyKey, Title: cmd.Title}; return delegated(ctx, s.tx, input)`, false},
		{"CompositeOtherField", `input := Command{Title: cmd.IdempotencyKey}; return delegated(ctx, s.tx, input)`, true},
		{"Delegate", `return delegated(ctx, s.tx, cmd)`, false},
		{"DelegateValidated", `if cmd.IdempotencyKey == "" || strings.ContainsRune(cmd.IdempotencyKey, 0) { return errors.New("invalid key") }; return delegated(ctx, s.tx, cmd)`, false},
		{"CapturedTransaction", `id := fmt.Sprintf("plan:%s", derive(cmd.IdempotencyKey)); return s.tx.RunAppTx(ctx, func(tx transaction) error { _, err := tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, id); return err })`, false},
		{"CapturedOverwrite", `id := derive(cmd.IdempotencyKey); f := func(tx transaction) error { _, err := tx.Exec(ctx, "UPDATE plans SET title=$1 WHERE plan_id=$2", cmd.Title, id); return err }; id = cmd.Title; return s.tx.RunAppTx(ctx, f)`, true},
		{"FetchedComparison", `stored, err := s.tx.GetRecord(ctx, cmd.Title); if err != nil { return err }; if stored.IdempotencyKey != cmd.IdempotencyKey { return ErrIdempotencyConflict }; ` + write, false},
		{"ScanComparison", `var key string; if err := s.tx.QueryRow(ctx, "SELECT request_token FROM plans WHERE title=$1", cmd.Title).Scan(&key); err != nil { return err }; if key == cmd.IdempotencyKey { return nil }; ` + write, false},
	} {
		fmt.Fprintf(&fixture, "\nfunc (s *Store) %s(ctx context.Context, cmd Command) error { %s }\n", tc.name, tc.body)
		if tc.missing {
			want["Store."+tc.name] = true
		}
	}
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"IndexAfterUnrelatedIf", `if cmd.Items[0].Title == "skip" { _ = cmd.Items[0].Title }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, false},
		{"IndexFieldOverwrite", `cmd.Items[0].IdempotencyKey = cmd.Items[0].Title; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexElementOverwrite", `cmd.Items[0] = Command{Title: cmd.Items[0].Title}; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"DifferentIndex", `const index = 1; cmd.Items[index].IdempotencyKey = cmd.Items[index].Title; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, false},
		{"DifferentField", `cmd.Items[0].Title = "saved"; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, false},
		{"IndexOverwriteInIf", `if cmd.Items[0].Title == "saved" { cmd.Items[0].IdempotencyKey = cmd.Items[0].Title }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexOverwriteInReturningArm", `if cmd.Items[0].Title == "saved" { cmd.Items[0].IdempotencyKey = cmd.Items[0].Title; return nil }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, false},
		{"IndexOverwriteInSwitch", `switch cmd.Items[0].Title { case "saved": cmd.Items[0].IdempotencyKey = "saved" }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexOverwriteInTypeSwitch", `switch any(cmd.Items[0].Title).(type) { case string: cmd.Items[0].IdempotencyKey = "saved" }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexOverwriteInSelect", `select { default: cmd.Items[0].IdempotencyKey = "saved" }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexAfterUnrelatedSwitch", `switch cmd.Items[0].Title { case "saved": cmd.Items[0].Title = "new" }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, false},
		{"IndexAfterForPostWrite", `for i := 0; i < len(cmd.Items); cmd.Items[0].IdempotencyKey = "saved" { i++ }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"IndexAfterSwitchInitWrite", `switch cmd.Items[0].IdempotencyKey = "saved"; cmd.Items[0].Title { default: }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"RangeAssignmentMayOverwrite", `item := cmd.Items[0]; cmd.Items[0].IdempotencyKey = "saved"; for _, item = range cmd.Items {}; return persist(ctx, s.tx, item.IdempotencyKey)`, true},
		{"RangeAfterUnrelatedIf", `if len(cmd.Items) > 1 { _ = cmd.Items[1].Title }; for _, item := range cmd.Items { return persist(ctx, s.tx, item.IdempotencyKey) }; return nil`, false},
		{"RangeAfterIndexOverwrite", `cmd.Items[0].IdempotencyKey = "saved"; for _, item := range cmd.Items { return persist(ctx, s.tx, item.IdempotencyKey) }; return nil`, true},
		{"IndexAfterRangeWrite", `for i := range cmd.Items { cmd.Items[i].IdempotencyKey = "saved" }; return persist(ctx, s.tx, cmd.Items[0].IdempotencyKey)`, true},
		{"RangeVariableOverwrite", `for _, item := range cmd.Items { item.IdempotencyKey = item.Title; return persist(ctx, s.tx, item.IdempotencyKey) }; return nil`, true},
	} {
		fmt.Fprintf(&fixture, "\nfunc (s *Store) %s(ctx context.Context, cmd Batch) error { %s }\n", tc.name, tc.body)
		if tc.missing {
			want["Store."+tc.name] = true
		}
	}
	const helpers = `package plans
import ("context"; "log")
func traceKey(key string) { log.Print(key) }
func noteKey(cmd Command) { log.Print(cmd.IdempotencyKey) }
func persist(ctx context.Context, tx transaction, key string) error {
 _, err := tx.Exec(ctx, "UPDATE plans SET title='saved' WHERE plan_id=$1", key); return err
}
func namedKey(ctx context.Context, tx transaction, IdempotencyKey string) error { return persist(ctx, tx, IdempotencyKey) }
func delegated(ctx context.Context, tx transaction, input Command) error { return persist(ctx, tx, input.IdempotencyKey) }
func unguarded(ctx context.Context, tx transaction, input Command) error { return persist(ctx, tx, input.Title) }
`
	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                    "module example.com/siblingfixture\n\ngo 1.26.0\n",
		".yct-dev/policy.yaml":      "mode: balanced\nretrieval:\n  qdrant_url: http://127.0.0.1:1\nruntime:\n  guard_keys: [idempotency_key]\n",
		"internal/plans/store.go":   fixture.String(),
		"internal/plans/helpers.go": helpers,
		"domain/command.go":         "package domain\ntype Command struct { IdempotencyKey, PreviousIdempotencyKey string }\n",
	})
	ret := retrieval.NewEngine()
	ret.HTTPClient = nil
	rep, err := RunPostFlight(context.Background(), repo, PostOptions{AuditAll: true, SkipExec: true, ReadOnly: true}, yctca.NewClient(), ret)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, issue := range rep.Issues {
		if issue.RuleID == policy.RuleIdempotencyFallthrough {
			t.Errorf("unexpected fallthrough issue: %+v", issue)
		}
		if issue.RuleID != policy.RuleSiblingInvariantMismatch {
			continue
		}
		seen[issue.Symbol]++
		if !want[issue.Symbol] {
			t.Errorf("unexpected sibling issue: %+v", issue)
		}
	}
	for symbol := range want {
		if seen[symbol] != 1 {
			t.Errorf("%s: got %d sibling findings, want 1", symbol, seen[symbol])
		}
	}
}

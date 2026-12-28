package fsm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
)

func TestPhase3FingerprintExtraction(t *testing.T) {
	const batch = "batch_n_plus_1_io"
	const cache = "cache_db_race_invalidation"
	const panicID = "goroutine_panic_isolation"
	const secret = "secret_or_auth_boundary"
	const precision = "precision_and_time_boundary"
	const silent = "silent_fail_closed_drop"

	for _, tc := range []struct {
		name, fingerprint, src string
		want                   bool
	}{
		{"batch", batch, `import dbsql "database/sql"
func load(db *dbsql.DB, ids []int) { for _, id := range ids {
	db.QueryRow("SELECT name FROM records WHERE id = $1", id)
}}`, true},
		{"batch-local-query", batch, `type local struct{}
func (local) QueryRow(string, int) {}
func load(db *local, ids []int) { for _, id := range ids { db.QueryRow("local", id) } }`, false},
		{"batch-fixed-array", batch, `import "database/sql"
func load(db *sql.DB, ids [1]int) { for _, id := range ids { db.QueryRow("SELECT a FROM b", id) } }`, false},
		{"unbounded", unboundedQueryFingerprint, `import "database/sql"
func list(db *sql.DB) (*sql.Rows, error) { return db.Query("SELECT id, value FROM records") }`, true},
		{"limit", unboundedQueryFingerprint, `import "database/sql"
func list(db *sql.DB) (*sql.Rows, error) { return db.Query("SELECT id FROM records LIMIT $1", 10) }`, false},
		{"dynamic-sql", unboundedQueryFingerprint, `import "database/sql"
func list(db *sql.DB, query string) (*sql.Rows, error) { return db.Query(query) }`, false},
		{"early-delete", cache, `import ("sync"; "database/sql")
func remove(c *sync.Map, db *sql.DB, id int) error {
	c.Delete(id)
	_, err := db.Exec("DELETE FROM records WHERE id = $1", id)
	return err
}`, true},
		{"other-key", cache, `import ("sync"; "database/sql")
func remove(c *sync.Map, db *sql.DB, id, other int) error {
	c.Delete(other)
	_, err := db.Exec("DELETE FROM records WHERE id = $1", id)
	return err
}`, false},
		{"late-delete", cache, `import ("sync"; "database/sql")
func remove(c *sync.Map, db *sql.DB, id int) error {
	_, err := db.Exec("DELETE FROM records WHERE id = $1", id)
	c.Delete(id)
	return err
}`, false},
		{"goroutine-panic", panicID, `func start() { go func() { panic("worker failure") }() }`, true},
		{"goroutine-recovered", panicID, `func start() { go func() {
	defer func(){ _ = recover() }()
	panic("worker failure")
}() }`, false},
		{"local-panic-name", panicID, `func start(panic func(string)) { go func() { panic("message") }() }`, false},
		{"secret-fallback", secret, `import env "os"
func jwtKey() string {
	key := env.Getenv("JWT_SECRET")
	if key == "" { key = "fixture-default" }
	return key
}`, true},
		{"configuration-fallback", secret, `import "os"
func region() string {
	key := os.Getenv("REGION")
	if key == "" { key = "fixture-default" }
	return key
}`, false},
		{"secret-required", secret, `import "os"
func jwtKey() string {
	key := os.Getenv("JWT_SECRET")
	if key == "" { panic("key required") }
	return key
}`, false},
		{"financial-float", precision, `func charge(amount float64) float64 { return amount * 1.01 }`, true},
		{"amount-ratio", precision, `func charge(amountRatio float64) float64 { return amountRatio * 1.01 }`, false},
		{"fixed-point", precision, `func charge(amount int64) int64 { return amount + 1 }`, false},
		{"silent-error", silent, `import "os"
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil { return nil, nil }
	return data, nil
}`, true},
		{"successful-empty", silent, `import "os"
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil { return nil, err }
	if len(data) == 0 { return nil, nil }
	return data, nil
}`, false},
		{"explicit-fallback", silent, `import "os"
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil { return []byte("documented fallback"), nil }
	return data, nil
}`, false},
		{"classified-empty", silent, `import ("os"; "errors")
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) { return nil, nil }
	return data, err
}`, false},
		{"wrong-error", silent, `import "os"
func read(path string, other error) ([]byte, error) {
	data, err := os.ReadFile(path)
	if other != nil { return nil, nil }
	return data, err
}`, false},
		{"wrapped-error", silent, `import ("os"; "fmt")
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil { return nil, fmt.Errorf("read: %w", err) }
	return data, nil
}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ExtractFileSites("sample.go", []byte("package sample\n"+tc.src))
			if res.ParseStatus != ParseStatusOK {
				t.Fatalf("parse status %s", res.ParseStatus)
			}
			found := false
			for _, site := range res.Sites {
				if site.Fingerprint == tc.fingerprint {
					found = true
					if site.Confidence != "medium" || site.RelPath != "sample.go" || site.QualifiedSymbol == "" {
						t.Fatalf("invalid scope or confidence: %+v", site)
					}
				}
			}
			if found != tc.want {
				t.Fatalf("want %s=%v, sites=%+v", tc.fingerprint, tc.want, res.Sites)
			}
		})
	}
	t.Run("sql", func(t *testing.T) {
		for _, tc := range []struct {
			sql, status string
			want        bool
		}{
			{"SELECT id FROM records; -- no limit", ParseStatusOK, true},
			{"SELECT id FROM records LIMIT 10;", ParseStatusOK, false},
			{"SELECT 'SELECT id FROM records';", ParseStatusOK, false},
			{"SELECT id FROM records; /* truncated", ParseStatusSyntaxError, false},
		} {
			res := ExtractFileSites("queries/list.sql", []byte(tc.sql))
			found := len(res.Sites) == 1 && res.Sites[0].Fingerprint == unboundedQueryFingerprint
			if res.ParseStatus != tc.status || found != tc.want {
				t.Fatalf("%q: %+v", tc.sql, res)
			}
		}
	})
}

func TestPhase3WireShapeComparison(t *testing.T) {
	const before = "package sample\ntype Record struct { Count int `json:\"count,omitempty,string\"` }"
	src := ExtractFileSites("api.go", []byte(before))
	for _, tc := range []struct {
		name, next string
		want       bool
	}{
		{"tag", "type Record struct { Count int `json:\"total,omitempty,string\"` }", true},
		{"type", "type Record struct { Count string `json:\"count,omitempty,string\"` }", true},
		{"renamed-type", "type Entry struct { Count int `json:\"total\"` }", false},
		{"renamed-field", "type Record struct { Total int `json:\"total\"` }", false},
		{"alias-type", "type Record = struct { Count int `json:\"total\"` }", false},
		{"equivalent-omission", "type Record struct { Count int `json:\"count,omitzero,string\"` }", false},
		{"tag-order", "type Record struct { Count int `json:\"count,string,omitempty\" validate:\"min=0\"` }", false},
		{"private-field", "type Record struct { count int `json:\"total\"` }", false},
		{"not-parsed", "type Record struct { Count int ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := ExtractFileSites("api.go", []byte("package sample\n"+tc.next))
			if len(next.Sites) != 0 {
				t.Fatalf("single blob produced a transition: %+v", next.Sites)
			}
			addWireTransitionSites("api.go", &next, &src, nil)
			found := len(next.Sites) == 1 && next.Sites[0].Fingerprint == wireFingerprintProducer.id
			if found != tc.want {
				t.Fatalf("want wire=%v, sites=%+v", tc.want, next.Sites)
			}
		})
	}
	t.Run("cache-reanchors-with-scope", func(t *testing.T) {
		cache := t.TempDir()
		public := ExtractFileSitesCached(cache, "repo", "api.go", []byte(before))
		private := ExtractFileSitesCached(cache, "repo", "internal/api.go", []byte(before))
		if public.WireShape == nil || private.WireShape != nil {
			t.Fatalf("cache mixed public and internal shapes: %+v / %+v", public, private)
		}
	})
}

func TestPhase3FingerprintStages(t *testing.T) {
	root := initTempGitRepo(t)
	eng, err := NewEngine(EngineOptions{RepoRoot: root, StateRoot: t.TempDir(), SnapshotPath: phase2SnapshotPath(t), StopMode: "enforce", StopModeExplicit: true})
	if err != nil {
		t.Fatal(err)
	}
	const before = "package api\ntype Record struct { Count int `json:\"count\"` }"
	const after = "package api\ntype Record struct { Count int `json:\"total\"` }\nfunc charge(amount float64) float64 {return amount * 1.01}"
	const wireCard = "card.contract.public_wire_backward_compat"
	const moneyCard = "card.performance.decimal_money_and_utc_clock"
	const session = "phase3-fingerprints"
	const rel = "api.go"
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, rel), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fire := func(event, id string) ProcessResult {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"hook_event_name": event, "session_id": session, "cwd": root,
			"tool_name": "Edit", "tool_use_id": id, "tool_input": map[string]string{"file_path": rel},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.HandleRawEvent(context.Background(), eventbus.HostClaude, "", raw)
		if err != nil {
			t.Fatalf("%s: %v", event, err)
		}
		return res
	}
	open := func(wire, money bool) {
		t.Helper()
		st, found, err := eng.Store().LoadReadOnly(eventbus.HostClaude, session, eng.RepoHash())
		if err != nil || !found {
			t.Fatalf("read session: %t %v", found, err)
		}
		cards := make(map[string]int)
		for _, inst := range st.RuleInstances {
			if inst.ObligationStatus == "open_required" {
				cards[inst.EntityID]++
			}
		}
		if (cards[wireCard] == 1) != wire || (cards[moneyCard] == 1) != money || cards[wireCard] > 1 || cards[moneyCard] > 1 {
			t.Fatalf("want wire=%v, money=%v; open: %+v", wire, money, st.RuleInstances)
		}
	}
	write(after)
	fire("PostToolUse", "no-baseline")
	open(false, true)
	write(before)
	fire("PreToolUse", "initial")
	write(after)
	fire("PostToolUse", "initial")
	open(true, true)

	// 未提供写前观测的后续事件与 S5 均不能用静态缺席证明恢复。
	fire("PostToolUse", "unpaired")
	fire("Stop", "")
	fire("Stop", "")
	open(true, true)

	// 写前已恢复，连续两次无关编辑均不能核销。
	write(before)
	fire("PreToolUse", "external-first")
	write(before + "\n// unrelated edit")
	fire("PostToolUse", "external-first")
	fire("PreToolUse", "external-second")
	write(before + "\n// another unrelated edit")
	fire("PostToolUse", "external-second")
	open(true, true)

	for _, id := range []string{"unparseable-first", "unparseable-second"} {
		write("package api\ntype Record struct {")
		fire("PreToolUse", id)
		write(before + "\n// " + id)
		fire("PostToolUse", id)
	}
	open(true, true)

	write(after)
	fire("PreToolUse", "restore")
	write(before)
	fire("PostToolUse", "restore")
	open(true, true)
	fire("Stop", "")
	open(false, false)
}

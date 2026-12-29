package sql_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
	"strings"
	"testing"
)

func TestSQLUpsertLongSetAndDualClockWhere(t *testing.T) {
	// >220B SET column list followed by dual-clock monotonic WHERE must be recognized as guarded.
	guarded := []byte(`
INSERT INTO market_snapshots (
	id, col_alpha, col_beta, col_gamma, col_delta, col_epsilon, col_zeta,
	col_eta, col_theta, col_iota, col_kappa, col_lambda, event_ts, seq
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (id) DO UPDATE SET
	col_alpha = EXCLUDED.col_alpha,
	col_beta = EXCLUDED.col_beta,
	col_gamma = EXCLUDED.col_gamma,
	col_delta = EXCLUDED.col_delta,
	col_epsilon = EXCLUDED.col_epsilon,
	col_zeta = EXCLUDED.col_zeta,
	col_eta = EXCLUDED.col_eta,
	col_theta = EXCLUDED.col_theta,
	col_iota = EXCLUDED.col_iota,
	col_kappa = EXCLUDED.col_kappa,
	col_lambda = EXCLUDED.col_lambda,
	event_ts = EXCLUDED.event_ts,
	seq = EXCLUDED.seq
WHERE (EXCLUDED.event_ts, EXCLUDED.seq) > (market_snapshots.event_ts, market_snapshots.seq)
   OR (EXCLUDED.event_ts = market_snapshots.event_ts AND EXCLUDED.seq > market_snapshots.seq);
`)
	for _, sig := range crosslang.AnalyzeInfraFile("upsert_long.sql", guarded) {
		if sig.SignalID == crosslang.SigPipeIdempotencyKeyOverwrite {
			t.Fatalf("expected >220B SET + dual-clock WHERE to be guarded, got %+v", sig)
		}
	}
}

func TestSQLUpsertSecondUnguardedAndBoundaries(t *testing.T) {
	sqlSrc := []byte(`
INSERT INTO first_tbl (id, v, version) VALUES (1, 'a', 1)
ON CONFLICT (id) DO UPDATE SET v = COALESCE(EXCLUDED.v, first_tbl.v) WHERE EXCLUDED.version > first_tbl.version;

-- 2nd unguarded upsert followed by RETURNING and a later SELECT ... WHERE
INSERT INTO second_tbl (id, v) VALUES (2, 'b')
ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v
RETURNING id;

SELECT id FROM third_tbl WHERE active = true;
`)
	var upserts []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeInfraFile("multi_upsert.sql", sqlSrc) {
		if sig.SignalID == crosslang.SigPipeIdempotencyKeyOverwrite {
			upserts = append(upserts, sig)
		}
	}
	if len(upserts) != 1 || upserts[0].LineStart != 7 {
		t.Fatalf("expected 1 upsert signal at line 7 (2nd unguarded upsert), got %+v", upserts)
	}
}

func TestSQLUpsertBypassesCTEPartialAndTautology(t *testing.T) {
	cases := []struct {
		name string
		sql  string
	}{
		{
			name: "cte_with_where_bypass",
			sql: `WITH src AS (SELECT id, v FROM staging WHERE active = true)
INSERT INTO target (id, v) SELECT id, v FROM src
ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v;`,
		},
		{
			name: "partial_index_on_conflict_where_bypass",
			sql: `INSERT INTO target (id, v) VALUES (1, 'x')
ON CONFLICT (id) WHERE deleted_at IS NULL
DO UPDATE SET v = EXCLUDED.v;`,
		},
		{
			name: "subquery_where_inside_set",
			sql: `INSERT INTO target (id, v) VALUES (1, 'x')
ON CONFLICT (id) DO UPDATE SET v = (SELECT s.v FROM src s WHERE s.id = 1);`,
		},
		{
			name: "or_true_tautology",
			sql: `INSERT INTO target (id, v, version) VALUES (1, 'x', 2)
ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v
WHERE EXCLUDED.version > target.version OR TRUE;`,
		},
		{
			name: "or_1_eq_1_tautology",
			sql: `INSERT INTO target (id, v, version) VALUES (1, 'x', 2)
ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v
WHERE (EXCLUDED.version > target.version OR 1 = 1);`,
		},
		{
			name: "semicolon_inside_string_then_unguarded",
			sql: `INSERT INTO target (id, note) VALUES (1, 'a; WHERE 1=1')
ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note;`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !hasSignal(crosslang.AnalyzeInfraFile("bypass.sql", []byte(tc.sql)), crosslang.SigPipeIdempotencyKeyOverwrite) {
				t.Fatalf("%s: expected unguarded upsert signal, got none", tc.name)
			}
		})
	}
}

func TestSQLSelectStarTokenizedStatements(t *testing.T) {
	// Multiline >4 lines with LIMIT must not trigger.
	safe := []byte(`
SELECT *
FROM orders o
JOIN customers c
  ON c.id = o.customer_id
ORDER BY o.created_at DESC
LIMIT 50;
-- SELECT * FROM ignored_comment;
SELECT 'SELECT * FROM ignored_string';
`)
	for _, sig := range crosslang.AnalyzeInfraFile("select_safe.sql", safe) {
		if sig.Capability == "sql-unbounded-select-star" {
			t.Fatalf("unexpected unbounded select* on >4-line bounded query or comment/string: %+v", sig)
		}
	}

	// 2nd query unbounded; comment after semicolon must NOT suppress it.
	bad := []byte(`
SELECT * FROM bounded WHERE id = 1;
SELECT * FROM unbounded_tbl; -- WHERE id = 1
`)
	var hits []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeInfraFile("select_bad.sql", bad) {
		if sig.Capability == "sql-unbounded-select-star" {
			hits = append(hits, sig)
		}
	}
	if len(hits) != 1 || hits[0].SectionOrSymbol != "table:unbounded_tbl" {
		t.Fatalf("expected 1 select* hit for unbounded_tbl, got %+v", hits)
	}
}

func TestSQLLateEventTokenizedStatements(t *testing.T) {
	// 1st query has INTERVAL lookback, 2nd multiline query does not, and grace_enabled after AND must not mask it.
	sqlSrc := []byte(`
SELECT id FROM ok_events WHERE event_time >= NOW() - INTERVAL '15 minutes';
SELECT id
FROM bad_events
WHERE tenant_id = $1
  AND event_ts >= CURRENT_TIMESTAMP
  AND grace_enabled = true;
SELECT 'interval';
`)
	var hits []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeInfraFile("late_events.sql", sqlSrc) {
		if sig.SignalID == crosslang.SigPipeLateOutOfOrderData {
			hits = append(hits, sig)
		}
	}
	if len(hits) != 1 || hits[0].LineStart != 6 {
		t.Fatalf("expected 1 late-event hit at line 6, got %+v", hits)
	}
}

func TestSQLCreateIndexSkipsCreatedTablesInSameMigration(t *testing.T) {
	migSame := []byte(`
CREATE TABLE orders (
	id BIGINT PRIMARY KEY,
	user_id BIGINT NOT NULL
);
CREATE INDEX idx_orders_user_id ON orders (user_id);

CREATE TABLE IF NOT EXISTS app.ledger_entries (
	id BIGINT PRIMARY KEY,
	account_id BIGINT NOT NULL
);
CREATE UNIQUE INDEX idx_ledger_account ON app.ledger_entries (account_id);
`)
	for _, sig := range crosslang.AnalyzeInfraFile("db/migrations/001_init.sql", migSame) {
		if sig.SignalID == crosslang.SigSQLMigrationIndex {
			t.Fatalf("unexpected blocking index alert for table created in same migration: %+v", sig)
		}
	}

	migExisting := []byte(`
CREATE INDEX idx_existing_orders_user ON existing_orders (user_id);
CREATE INDEX CONCURRENTLY idx_existing_orders_ok ON existing_orders (created_at);
`)
	var indexHits []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeInfraFile("db/migrations/002_add_index.sql", migExisting) {
		if sig.SignalID == crosslang.SigSQLMigrationIndex {
			indexHits = append(indexHits, sig)
		}
	}
	if len(indexHits) != 1 || indexHits[0].LineStart != 2 {
		t.Fatalf("expected 1 blocking index alert on existing table at line 2, got %+v", indexHits)
	}
}

func TestGoUpsertWhereGuardsAndBypasses(t *testing.T) {
	bypasses := []string{
		`WITH src AS (SELECT id, v FROM s WHERE version > 0) INSERT INTO t (id, v) SELECT id, v FROM src ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v`,
		`INSERT INTO t (id, v) VALUES ($1, $2) ON CONFLICT (id) WHERE deleted_at IS NULL DO UPDATE SET v = EXCLUDED.v`,
		`INSERT INTO t (id, v) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET v = (SELECT x.v FROM ref x WHERE x.version > t.version)`,
		`INSERT INTO t (id, v, version) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE EXCLUDED.version > t.version OR TRUE`,
		`INSERT INTO t (id, v, version) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE EXCLUDED.version > t.version OR 1 = 1`,
		`INSERT INTO t (id, v, version) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE EXCLUDED.version > 0`,
	}
	for _, stmt := range bypasses {
		if sql.HasPreciseUpsertVersionGuard(stmt) {
			t.Fatalf("expected bypass statement to be rejected: %s", stmt)
		}
		if _, guarded := sql.UpsertStatementHasGuard(stmt); guarded {
			t.Fatalf("expected upsertStatementHasGuard=false for: %s", stmt)
		}
	}

	valid := []string{
		`INSERT INTO t (id, v, version) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE EXCLUDED.version > t.version`,
		`INSERT INTO t (id, v, event_ts, seq) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE (EXCLUDED.event_ts, EXCLUDED.seq) > (t.event_ts, t.seq)`,
		`INSERT INTO t (id, v, event_ts, seq) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE EXCLUDED.event_ts > t.event_ts OR (EXCLUDED.event_ts = t.event_ts AND EXCLUDED.seq > t.seq)`,
	}
	for _, stmt := range valid {
		if !sql.HasPreciseUpsertVersionGuard(stmt) {
			t.Fatalf("expected monotonic WHERE guard to pass: %s", stmt)
		}
	}
}

func TestGoUpsertAndOwnershipAddAssignConcatTypes(t *testing.T) {
	// 1. Sequential += folds guarded upsert -> no upsert alert; shadowed inner q does not break outer q.
	srcGuarded := []byte(`package store
import (
	"context"
	"database/sql"
)

func upsertGuarded(ctx context.Context, db *sql.DB, flag bool) error {
	q := "INSERT INTO orders (id, val, version) VALUES ($1, $2, $3) "
	if flag {
		q := "SELECT 1"
		_ = q
	}
	q += "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val "
	q += "WHERE EXCLUDED.version > orders.version"
	_, err := db.ExecContext(ctx, q, 1, "ok", 2)
	return err
}
`)
	for _, sig := range crosslang.AnalyzeGoFile("internal/orders/store.go", srcGuarded) {
		if sig.SignalID == crosslang.SigPipeIdempotencyKeyOverwrite {
			t.Fatalf("unexpected upsert overwrite on linearly folded guarded += query: %+v", sig)
		}
	}

	// 2. Sequential += folds unguarded upsert -> emits upsert alert.
	srcUnguarded := []byte(`package store
import (
	"context"
	"database/sql"
)

func upsertUnguarded(ctx context.Context, db *sql.DB) error {
	q := "INSERT INTO orders (id, val) VALUES ($1, $2) "
	q += "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"
	_, err := db.ExecContext(ctx, q, 1, "bad")
	return err
}
`)
	if !hasSignal(crosslang.AnalyzeGoFile("internal/orders/store.go", srcUnguarded), crosslang.SigPipeIdempotencyKeyOverwrite) {
		t.Fatalf("expected upsert overwrite when += constructs unguarded upsert")
	}

	// 3. Branched += where WHERE guard is only conditional -> conservative: still emits upsert alert.
	srcBranched := []byte(`package store
import (
	"context"
	"database/sql"
)

func upsertConditionalGuard(ctx context.Context, db *sql.DB, strict bool) error {
	q := "INSERT INTO orders (id, val, version) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"
	if strict {
		q += " WHERE EXCLUDED.version > orders.version"
	}
	_, err := db.ExecContext(ctx, q, 1, "x", 2)
	return err
}
`)
	if !hasSignal(crosslang.AnalyzeGoFile("internal/orders/store.go", srcBranched), crosslang.SigPipeIdempotencyKeyOverwrite) {
		t.Fatalf("expected branched conditional WHERE += to remain flagged conservatively")
	}

	// 4. Table ownership += folding with types.Object + shadowing + conservative branch handling.
	linearWriter := ownershipFile("internal/alpha/store.go", `import ("context"; "database/sql")
func write(ctx context.Context, db *sql.DB, cond bool) {
	q := "UPDATE priv_samplevault."
	if cond {
		q := "SELECT 1"
		_ = q
	}
	q += "records SET state = 1"
	_, _ = db.ExecContext(ctx, q)
}`)
	branchedWriter := ownershipFile("internal/beta/store.go", `import ("context"; "database/sql")
func writeBranched(ctx context.Context, db *sql.DB, cond bool) {
	q := "INSERT INTO priv_samplevault."
	if cond {
		q += "records VALUES (1)"
	}
	_, _ = db.ExecContext(ctx, q)
}`)
	idx := crosslang.BuildTableOwnershipIndexFromFiles([]crosslang.WorkspaceSourceFile{linearWriter, branchedWriter})
	writers := idx.WritersByTable["priv_samplevault.records"]
	if !writers["alpha"] {
		t.Fatalf("expected linear += writer alpha to be indexed, got %+v", writers)
	}
	if writers["beta"] {
		t.Fatalf("branched += must not falsely fold post-branch into writer beta, got %+v", writers)
	}
}

func TestGoExecContextSQLArgExtraction(t *testing.T) {
	// Read-only ExecContext(ctx, "SELECT ...") must not trigger multi-write isolation.
	readOnly := []byte(`package repo
import (
	"context"
	"database/sql"
)

func readOnlyContextCalls(ctx context.Context, db *sql.DB) {
	_, _ = db.ExecContext(ctx, "SELECT 1")
	_, _ = db.ExecContext(ctx, "SELECT 2")
}
`)
	for _, sig := range crosslang.AnalyzeGoFile("readonly_ctx.go", readOnly) {
		if sig.SignalID == crosslang.SigPipeDirtyWriteIsolation {
			t.Fatalf("read-only ExecContext(ctx, SELECT) triggered write isolation: %+v", sig)
		}
	}

	// Write ExecContext(ctx, "INSERT ...") + ExecContext(ctx, "UPDATE ...") must produce proven GoPipeline evidence.
	writes := []byte(`package repo
import (
	"context"
	"database/sql"
)

func multiWriteContextCalls(ctx context.Context, db *sql.DB) {
	_, _ = db.ExecContext(ctx, "INSERT INTO items (id) VALUES ($1)", 1)
	_, _ = db.ExecContext(ctx, "UPDATE items SET name = $1 WHERE id = $2", "x", 1)
}
`)
	var found *crosslang.HighLevelSignal
	for i := range crosslang.AnalyzeGoFile("writes_ctx.go", writes) {
		sig := crosslang.AnalyzeGoFile("writes_ctx.go", writes)[i]
		if sig.Capability == "go-write-isolation" {
			found = &sig
			break
		}
	}
	if found == nil || found.GoPipeline == nil || found.GoPipeline.ExecCount != 2 {
		t.Fatalf("expected go-write-isolation with ExecCount=2 for ExecContext writes, got %+v", found)
	}
}

func TestGoLoopAddAssignRequiresStringType(t *testing.T) {
	src := []byte(`package loopcheck
import "strings"

func countBytes(xs []string) int {
	n := 0
	for _, x := range xs {
		n += len("abc") + len(x)
	}
	return n
}

func concatStrings(xs []string) string {
	var out string
	for _, x := range xs {
		out += "abc" + strings.TrimSpace(x)
	}
	return out
}
`)
	var concatHits []crosslang.HighLevelSignal
	for _, sig := range crosslang.AnalyzeGoFile("loop_add_assign.go", src) {
		if sig.Capability == "go-quadratic-string-accumulation" {
			concatHits = append(concatHits, sig)
		}
	}
	if len(concatHits) != 1 || concatHits[0].SectionOrSymbol != "concatStrings" {
		t.Fatalf("expected only concatStrings to emit string-add-assign (not integer n += len(\"abc\")), got %+v", concatHits)
	}
}

func TestSQLUpsertDoesNotMisclassifyProseContainingKeywords(t *testing.T) {
	// Ensure prose with "OR TRUE" inside a string literal does not break statement or cause false positives.
	sqlSrc := []byte(`SELECT 'ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v WHERE v > 0 OR TRUE' AS doc;`)
	for _, sig := range crosslang.AnalyzeInfraFile("prose.sql", sqlSrc) {
		if sig.SignalID == crosslang.SigPipeIdempotencyKeyOverwrite || strings.Contains(sig.Detail, "ON CONFLICT") {
			t.Fatalf("unexpected upsert signal from string literal: %+v", sig)
		}
	}
}

func hasSignal(signals []crosslang.HighLevelSignal, sigID string) bool {
	for _, s := range signals {
		if s.SignalID == sigID {
			return true
		}
	}
	return false
}

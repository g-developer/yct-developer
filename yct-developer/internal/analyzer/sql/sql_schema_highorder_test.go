package sql_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func TestSQLSchemaDriftPrecisionSRFsAndBalancedDDL(t *testing.T) {
	repo := t.TempDir()
	migDir := filepath.Join(repo, "migrations")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Clean DDL exercising: double-quoted identifiers, same-line columns, multiline PK/UNIQUE,
	// inline CHECK/DEFAULT/GENERATED ALWAYS AS, expression UNIQUE(lower(col)), NULLS NOT DISTINCT,
	// COLLATE, inline -- comments, nested /* */ comments, and $body$ dollar-quoted PL/pgSQL blocks.
	cleanSQL := `
DO $body$
BEGIN
    CREATE TEMP TABLE tmp_ignored (x INT, PRIMARY KEY (missing_in_dollar));
END
$body$;

CREATE TABLE "public"."ledger_rows" ("asset_id" TEXT NOT NULL, "row_key" TEXT NOT NULL,
    email TEXT COLLATE "C", -- inline ); comment
    /* nested /* comment */ PRIMARY KEY (bogus_col) */
    status TEXT DEFAULT ('OPEN') CHECK (status IN ('OPEN', 'CLOSED')),
    norm_email TEXT GENERATED ALWAYS AS (lower(email)) STORED,
    CONSTRAINT "pk_ledger_rows" PRIMARY KEY (
        "asset_id",
        "row_key"
    ),
    UNIQUE NULLS NOT DISTINCT (lower(email), "row_key" COLLATE "C")
);

ALTER TABLE "public"."ledger_rows" ADD COLUMN IF NOT EXISTS "extra_tag" TEXT;
`
	if err := os.WriteFile(filepath.Join(migDir, "001_clean.sql"), []byte(cleanSQL), 0o644); err != nil {
		t.Fatal(err)
	}

	cleanGo := `package repo
import "database/sql"
func load(db *sql.DB) {
	_, _ = db.Query("SELECT k FROM jsonb_object_keys(payload) AS k")
	_, _ = db.Query("SELECT e.key, e.value FROM ledger_rows r CROSS JOIN LATERAL jsonb_each_text(r.meta) AS e")
	_, _ = db.Query("SELECT * FROM jsonb_array_elements_text($1)")
	_, _ = db.Query("SELECT * FROM custom_schema.my_tvf($1) AS t")
	_, _ = db.Query("SELECT asset_id, row_key FROM public.ledger_rows")
}
`
	if err := os.WriteFile(filepath.Join(repo, "clean.go"), []byte(cleanGo), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range analyzer.AnalyzeSQLMigrationsAndGo(repo, []string{"migrations/001_clean.sql"}, []string{"clean.go"}) {
		if f.RuleID == policy.RuleSQLSchemaDrift {
			t.Fatalf("unexpected sql_schema_drift false positive: %+v", f)
		}
	}

	// Negative controls: truly undeclared constraint col in DDL & truly missing table in Go.
	badSQL := `CREATE TABLE bad_tbl (
    id TEXT NOT NULL,
    CONSTRAINT pk_bad PRIMARY KEY (id, ghost_col)
);
`
	if err := os.WriteFile(filepath.Join(migDir, "002_bad.sql"), []byte(badSQL), 0o644); err != nil {
		t.Fatal(err)
	}
	badGo := `package repo
import "database/sql"
func loadBad(db *sql.DB) {
	_, _ = db.Query("SELECT id FROM nonexistent_table")
}
`
	if err := os.WriteFile(filepath.Join(repo, "bad.go"), []byte(badGo), 0o644); err != nil {
		t.Fatal(err)
	}
	badFindings := analyzer.AnalyzeSQLMigrationsAndGo(repo, []string{"migrations/002_bad.sql"}, []string{"bad.go"})
	gotSyms := map[string]bool{}
	for _, f := range badFindings {
		if f.RuleID == policy.RuleSQLSchemaDrift {
			gotSyms[f.Symbol] = true
		}
	}
	if !gotSyms["bad_tbl.ghost_col"] || !gotSyms["nonexistent_table"] {
		t.Fatalf("expected negative controls bad_tbl.ghost_col and nonexistent_table, got %+v", badFindings)
	}
}

func TestSQLRepeatableReadStaleLockAndDoubleRounding(t *testing.T) {
	rt := policy.DefaultPolicy().Runtime

	// SQL positive + negative checks.
	posSQL := `
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT balance FROM accounts WHERE id = 1 FOR SHARE;
COMMIT;

SELECT id FROM settlements WHERE ROUND((amount / fx_rate), 2) = expected_amt;
`
	faPos, err := analyzer.AnalyzeNonGoFileWithClassification("queries/pos.sql", []byte(posSQL), analyzer.FileClassification{File: "queries/pos.sql", Classification: analyzer.FileClassFirstParty})
	if err != nil {
		t.Fatal(err)
	}
	gotRules := map[string]bool{}
	for _, f := range faPos.Findings {
		gotRules[f.RuleID] = true
	}
	if !gotRules[policy.RuleSQLRepeatableReadStaleLock] || !gotRules[policy.RuleDecimalSQLDoubleRounding] {
		t.Fatalf("expected both SQL high-order rules, got %+v", faPos.Findings)
	}

	negSQL := `
BEGIN ISOLATION LEVEL READ COMMITTED;
SELECT balance FROM accounts WHERE id = 1 FOR SHARE;
COMMIT;

BEGIN ISOLATION LEVEL SERIALIZABLE;
SELECT balance FROM accounts WHERE id = 1 FOR SHARE;
COMMIT;

SELECT ROUND(created_at, 'DAY') AS d, ROUND(10 / 2, 0) AS n FROM events WHERE id = 1;
UPDATE settlements SET ratio = ROUND((amount / fx_rate), 2) WHERE id = $1;
`
	faNeg, err := analyzer.AnalyzeNonGoFileWithClassification("queries/neg.sql", []byte(negSQL), analyzer.FileClassification{File: "queries/neg.sql", Classification: analyzer.FileClassFirstParty})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range faNeg.Findings {
		if f.RuleID == policy.RuleSQLRepeatableReadStaleLock || f.RuleID == policy.RuleDecimalSQLDoubleRounding {
			t.Fatalf("unexpected false positive in clean SQL: %+v", f)
		}
	}

	// Go positive + negative checks.
	goSrc := `package store
import (
	"context"
	"database/sql"
)
func BadRRAndRound(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, _ = tx.QueryContext(ctx, "SELECT id FROM orders WHERE id = $1 FOR UPDATE", 1)
	_, _ = tx.QueryContext(ctx, "SELECT qty FROM inventory WHERE order_id = $1", 1)
	_, _ = tx.QueryContext(ctx, "SELECT id FROM ledger WHERE ROUND((amount / rate), 2) <> $1", 1)
	return tx.Commit()
}
func CleanSerializableAndReadCommitted(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, _ = tx.QueryContext(ctx, "SELECT id FROM orders WHERE id = $1 FOR SHARE", 1)
	return tx.Commit()
}
`
	faGo, err := analyzer.AnalyzeGoFile("store/tx.go", []byte(goSrc), rt)
	if err != nil {
		t.Fatal(err)
	}
	goRules := map[string]bool{}
	for _, f := range faGo.Findings {
		if f.Symbol == "BadRRAndRound" {
			goRules[f.RuleID] = true
		}
		if f.Symbol == "CleanSerializableAndReadCommitted" &&
			(f.RuleID == policy.RuleSQLRepeatableReadStaleLock || f.RuleID == policy.RuleDecimalSQLDoubleRounding) {
			t.Fatalf("unexpected false positive in CleanSerializableAndReadCommitted: %+v", f)
		}
	}
	if !goRules[policy.RuleSQLRepeatableReadStaleLock] || !goRules[policy.RuleDecimalSQLDoubleRounding] {
		t.Fatalf("expected both Go high-order rules on BadRRAndRound, got %+v", faGo.Findings)
	}
}

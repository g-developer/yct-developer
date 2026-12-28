package stages

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestHookInHighOrderFiltersSQLAndNonGoBaseline(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	ctx := context.Background()
	ca, ret := newTestClients()

	t.Run("sql_edit_6_funcs_with_3_out_of_hunk_violations_exits_0", func(t *testing.T) {
		baseSQL := strings.Join([]string{
			"CREATE INDEX idx_orders_uid ON existing_orders(user_id);",
			"CREATE UNIQUE INDEX idx_orders_ext ON existing_orders(ext_id);",
			"INSERT INTO orders(id, user_id, ext_id, note) VALUES (1, 10, 'e1', 'ok')",
			"ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note;",
			"",
			"CREATE OR REPLACE FUNCTION fn_1() RETURNS INT AS $$ BEGIN RETURN 1; END; $$ LANGUAGE plpgsql;",
			"CREATE OR REPLACE FUNCTION fn_2() RETURNS INT AS $$ BEGIN RETURN 2; END; $$ LANGUAGE plpgsql;",
			"CREATE OR REPLACE FUNCTION fn_3() RETURNS INT AS $$ BEGIN RETURN 3; END; $$ LANGUAGE plpgsql;",
			"CREATE OR REPLACE FUNCTION fn_4() RETURNS INT AS $$ BEGIN RETURN 4; END; $$ LANGUAGE plpgsql;",
			"CREATE OR REPLACE FUNCTION fn_5() RETURNS INT AS $$ BEGIN RETURN 5; END; $$ LANGUAGE plpgsql;",
			"CREATE OR REPLACE FUNCTION fn_6() RETURNS INT AS $$ BEGIN RETURN 6; END; $$ LANGUAGE plpgsql;",
		}, "\n") + "\n"

		editedSQL := baseSQL
		for _, oldRet := range []struct{ old, repl string }{
			{"RETURN 1;", "RETURN 11;"},
			{"RETURN 2;", "RETURN 12;"},
			{"RETURN 3;", "RETURN 13;"},
			{"RETURN 4;", "RETURN 14;"},
			{"RETURN 5;", "RETURN 15;"},
			{"RETURN 6;", "RETURN 16;"},
		} {
			editedSQL = strings.Replace(editedSQL, oldRet.old, oldRet.repl, 1)
		}

		repo := initTempGitRepo(t, map[string]string{
			"migrations/001_funcs.sql": baseSQL,
		})

		rep, err := RunInFlightWithOptions(ctx, repo, HookOptions{
			TargetFile: "migrations/001_funcs.sql",
			HookEvent:  "PreToolUse",
			ReadOnly:   true,
			Mutations: []FileMutation{{
				Op:         MutationUpdate,
				TargetFile: "migrations/001_funcs.sql",
				Content:    []byte(editedSQL),
				HasContent: true,
			}},
		}, ca, ret)
		if err != nil {
			t.Fatalf("RunInFlightWithOptions failed: %v", err)
		}
		if rep.ExitCode != 0 || rep.Counts.Block != 0 || rep.Counts.AuditRequired != 0 {
			t.Fatalf("expected hook exit 0 with zero blocks/audits on out-of-hunk SQL baseline, got exit=%d status=%s counts=%+v issues=%+v",
				rep.ExitCode, rep.Status, rep.Counts, rep.Issues)
		}
		if len(rep.HighOrderIssues) != 0 {
			t.Fatalf("expected 0 diff HighOrderIssues, got %+v", rep.HighOrderIssues)
		}
		baselineCount := 0
		for _, iss := range rep.Issues {
			if iss.Severity == policy.SeverityBlock {
				t.Fatalf("leaked block issue on untouched SQL baseline: %+v", iss)
			}
			if iss.Scope == "baseline" && iss.Waived {
				baselineCount++
			}
		}
		if baselineCount < 3 {
			t.Fatalf("expected >= 3 waived baseline issues recorded for the 3 out-of-hunk SQL violations, got %d (%+v)", baselineCount, rep.Issues)
		}

		// Counterexample: adding a new CREATE INDEX without CONCURRENTLY in the edited hunk must be flagged in diff.
		withNewIndex := editedSQL + "CREATE INDEX idx_orders_new ON orders(note);\n"
		repNew, err := RunInFlightWithOptions(ctx, repo, HookOptions{
			TargetFile: "migrations/001_funcs.sql",
			HookEvent:  "PreToolUse",
			ReadOnly:   true,
			Mutations: []FileMutation{{
				Op:         MutationUpdate,
				TargetFile: "migrations/001_funcs.sql",
				Content:    []byte(withNewIndex),
				HasContent: true,
			}},
		}, ca, ret)
		if err != nil {
			t.Fatalf("RunInFlightWithOptions new index failed: %v", err)
		}
		issNew, okNew := findRuleIssue(repNew, crosslang.SigSQLMigrationIndex)
		if !okNew || issNew.Scope != "diff" || issNew.Waived {
			t.Fatalf("expected newly added CREATE INDEX flagged in diff, got ok=%v iss=%+v (all=%+v)", okNew, issNew, repNew.Issues)
		}
	})

	t.Run("non_go_and_go_enforce_mode_never_blocks_untouched_baseline_high_order", func(t *testing.T) {
		baseTS := strings.Join([]string{
			"export function legacyCheck(status: string) {",
			"  return status === 'PENDING';",
			"}",
			"export function helper(x: number) { return x + 1; }",
		}, "\n") + "\n"
		editedTS := strings.Replace(baseTS, "return x + 1;", "return x + 2;", 1)

		basePy := strings.Join([]string{
			"def legacy_upsert(cur, val):",
			"    cur.execute('INSERT INTO t(id, v) VALUES (1, %s) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v', (val,))",
			"",
			"def helper(x):",
			"    return x + 1",
		}, "\n") + "\n"
		editedPy := strings.Replace(basePy, "return x + 1", "return x + 2", 1)

		baseGo := strings.Join([]string{
			"package httpserver",
			"const legacySQL = `SELECT id FROM orders`",
			"func helper(x int) int { return x + 1 }",
		}, "\n") + "\n"
		editedGo := strings.Replace(baseGo, "return x + 1", "return x + 2", 1)

		repo := initTempGitRepo(t, map[string]string{
			".yct-dev/policy.yaml":   "runtime:\n  stop_mode: enforce\n",
			"go.mod":                 "module example.com/hookenforce\n\ngo 1.25.0\n",
			"application/service.go": "package application\n",
			"web/check.ts":           baseTS,
			"jobs/sync.py":           basePy,
			"httpserver/handler.go":  baseGo,
		})

		for _, tc := range []struct {
			file, content string
		}{
			{"web/check.ts", editedTS},
			{"jobs/sync.py", editedPy},
			{"httpserver/handler.go", editedGo},
		} {
			rep, err := RunInFlightWithOptions(ctx, repo, HookOptions{
				TargetFile: tc.file,
				HookEvent:  "PreToolUse",
				ReadOnly:   true,
				Mutations: []FileMutation{{
					Op:         MutationUpdate,
					TargetFile: tc.file,
					Content:    []byte(tc.content),
					HasContent: true,
				}},
			}, ca, ret)
			if err != nil {
				t.Fatalf("%s hook failed: %v", tc.file, err)
			}
			if rep.ExitCode != 0 || rep.Counts.Block != 0 || rep.Counts.AuditRequired != 0 {
				t.Fatalf("%s: expected exit 0 under stop_mode=enforce when only untouched baseline lines have high-order findings, got exit=%d issues=%+v",
					tc.file, rep.ExitCode, rep.Issues)
			}
		}
	})
}

func TestPostDiffSQLAuditChecksBaselineVsNew(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	ctx := context.Background()
	ca, ret := newTestClients()

	baseMigration := strings.Join([]string{
		"CREATE TABLE legacy_items (",
		"    id INT,",
		"    PRIMARY KEY (missing_legacy_col)",
		");",
		"",
		"CREATE TABLE valid_base (",
		"    id INT PRIMARY KEY",
		");",
	}, "\n") + "\n"

	baseGo := strings.Join([]string{
		"package repo",
		"type DB interface{ Query(string) }",
		"func LegacyRead(db DB) { db.Query(\"SELECT id FROM missing_legacy_tbl\") }",
		"func CleanRead(db DB) { db.Query(\"SELECT id FROM valid_base\") }",
	}, "\n") + "\n"

	repo := initTempGitRepo(t, map[string]string{
		"go.mod":                   "module example.com/sqldiff\n\ngo 1.25.0\n",
		"migrations/001_items.sql": baseMigration,
		"repo/q.go":                baseGo,
		"repo/q_test.go":           "package repo\nimport \"testing\"\nfunc TestClean(t *testing.T) {}\n",
	})

	// 1. Edit only the bottom of migrations/001_items.sql with a valid table -> pre-existing line 3 drift must NOT block.
	cleanAddition := baseMigration + "\nCREATE TABLE orders (id INT PRIMARY KEY);\n"
	if err := os.WriteFile(filepath.Join(repo, "migrations/001_items.sql"), []byte(cleanAddition), 0o600); err != nil {
		t.Fatal(err)
	}
	repCleanSQL, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight clean SQL edit failed: %v", err)
	}
	if repCleanSQL.ExitCode != 0 || repCleanSQL.Counts.Block != 0 {
		t.Fatalf("expected pre-existing out-of-hunk SQL DDL issue waived as baseline (exit 0), got exit=%d issues=%+v",
			repCleanSQL.ExitCode, repCleanSQL.Issues)
	}
	issBase, okBase := findRuleIssue(repCleanSQL, policy.RuleSQLSchemaDrift)
	if !okBase || issBase.Scope != "baseline" || !issBase.Waived {
		t.Fatalf("expected pre-existing SQL schema drift recorded as waived baseline, got ok=%v iss=%+v", okBase, issBase)
	}

	// 2. Add a NEW invalid table in migrations/001_items.sql -> newly added SQL issue MUST block.
	badAddition := cleanAddition + "CREATE TABLE bad_new (id INT, PRIMARY KEY (missing_new_col));\n"
	if err := os.WriteFile(filepath.Join(repo, "migrations/001_items.sql"), []byte(badAddition), 0o600); err != nil {
		t.Fatal(err)
	}
	repBadSQL, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight bad SQL edit failed: %v", err)
	}
	if repBadSQL.ExitCode != 2 {
		t.Fatalf("expected newly added SQL schema drift to block (exit 2), got exit=%d issues=%+v", repBadSQL.ExitCode, repBadSQL.Issues)
	}
	sawNewDiff := false
	for _, iss := range repBadSQL.Issues {
		if iss.RuleID == policy.RuleSQLSchemaDrift && iss.Symbol == "bad_new.missing_new_col" && iss.Scope == "diff" && !iss.Waived && (iss.Severity == policy.SeverityBlock || iss.Severity == policy.SeverityAuditRequired) {
			sawNewDiff = true
		}
		if iss.RuleID == policy.RuleSQLSchemaDrift && iss.Symbol == "legacy_items.missing_legacy_col" && (iss.Scope != "baseline" || !iss.Waived) {
			t.Fatalf("pre-existing SQL issue leaked as non-baseline: %+v", iss)
		}
	}
	if !sawNewDiff {
		t.Fatalf("expected bad_new.missing_new_col flagged as diff blocker, got %+v", repBadSQL.Issues)
	}

	// 3. Revert SQL file; edit CleanRead() in repo/q.go cleanly -> untouched LegacyRead() SQL drift stays baseline.
	if err := os.WriteFile(filepath.Join(repo, "migrations/001_items.sql"), []byte(baseMigration), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanGoEdit := strings.Replace(baseGo, "SELECT id FROM valid_base", "SELECT id FROM valid_base WHERE id = 1", 1)
	if err := os.WriteFile(filepath.Join(repo, "repo/q.go"), []byte(cleanGoEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	repCleanGo, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight clean Go edit failed: %v", err)
	}
	if repCleanGo.ExitCode != 0 {
		t.Fatalf("expected untouched LegacyRead() SQL drift waived as baseline, got exit=%d issues=%+v", repCleanGo.ExitCode, repCleanGo.Issues)
	}

	// 4. Add SQL drift inside CleanRead() -> blocks with exit 2.
	badGoEdit := strings.Replace(baseGo, "SELECT id FROM valid_base", "SELECT id FROM missing_go_tbl", 1)
	if err := os.WriteFile(filepath.Join(repo, "repo/q.go"), []byte(badGoEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	repBadGo, err := RunPostFlight(ctx, repo, PostOptions{SkipExec: true, SkipPlanCheck: true, Strict: true}, ca, ret)
	if err != nil {
		t.Fatalf("RunPostFlight bad Go edit failed: %v", err)
	}
	if repBadGo.ExitCode != 2 {
		t.Fatalf("expected newly added Go SQL drift to block (exit 2), got exit=%d issues=%+v", repBadGo.ExitCode, repBadGo.Issues)
	}
}

func TestPostAuditStrictFailOnNewOnlyBaselineVsRegression(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	ctx := context.Background()
	ca, ret := newTestClients()

	repo := initTempGitRepo(t, map[string]string{
		"go.mod": "module example.com/auditfailnew\n\ngo 1.25.0\n",
		"legacy/debt.go": `package legacy
import (
	"errors"
	"net/http"
)
func fail() error { return errors.New("boom") }
func Run() {
	_ = fail()
	_, _ = http.Get("https://example.com")
}
`,
		"legacy/debt_test.go": "package legacy\nimport \"testing\"\nfunc TestRun(t *testing.T) {}\n",
		"migrations/001_debt.sql": strings.Join([]string{
			"CREATE TABLE debt_tbl (id INT, PRIMARY KEY (missing_col));",
			"CREATE INDEX idx_debt ON debt_tbl(id);",
		}, "\n") + "\n",
		"app/ok.go":      "package app\nfunc Add(a, b int) int { return a + b }\n",
		"app/ok_test.go": "package app\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n",
	})

	// 1. Legacy `--audit --strict` (without --fail-on-new-only) MUST still exit 2 on baseline debt.
	repLegacy, err := RunPostFlight(ctx, repo, PostOptions{
		AuditAll: true, Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("legacy audit strict failed: %v", err)
	}
	if repLegacy.ExitCode != 2 || repLegacy.BaselineCounts != nil || repLegacy.AddedCounts != nil {
		t.Fatalf("expected legacy --audit --strict exit 2 with nil FailOnNewOnly counts, got exit=%d base=%+v added=%+v",
			repLegacy.ExitCode, repLegacy.BaselineCounts, repLegacy.AddedCounts)
	}

	// 2. Clean diff + `--audit --strict --fail-on-new-only` reports full repo baseline debt yet exits 0.
	if err := os.WriteFile(filepath.Join(repo, "app/ok.go"), []byte("package app\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repPass, err := RunPostFlight(ctx, repo, PostOptions{
		AuditAll: true, Strict: true, FailOnNewOnly: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("audit fail-on-new-only clean failed: %v", err)
	}
	if repPass.ExitCode != 0 || repPass.Status != StatusPass {
		t.Fatalf("expected exit 0 / pass when diff adds zero issues, got exit=%d status=%s counts=%+v issues=%+v",
			repPass.ExitCode, repPass.Status, repPass.Counts, repPass.Issues)
	}
	if repPass.BaselineCounts == nil || repPass.BaselineCounts.Total < 3 || repPass.AddedCounts == nil || repPass.AddedCounts.Total != 0 {
		t.Fatalf("expected full repo baseline debt reported and 0 added issues, got baseline=%+v added=%+v",
			repPass.BaselineCounts, repPass.AddedCounts)
	}

	// 3. Committed regression checked via BaseRef + `--audit --strict --fail-on-new-only` exits 2.
	gitRun := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=t@example.com",
		)
		if out, gErr := cmd.CombinedOutput(); gErr != nil {
			t.Fatalf("git %v: %v\n%s", args, gErr, out)
		}
	}
	gitRun("checkout", "-b", "feature/regression")
	if err := os.WriteFile(filepath.Join(repo, "app/ok.go"), []byte("package app\nimport \"net/http\"\nfunc Fetch() (*http.Response, error) { return http.Get(\"https://example.com\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "app/ok.go")
	gitRun("commit", "-m", "add http.Get without timeout")

	repReg, err := RunPostFlight(ctx, repo, PostOptions{
		BaseRef: "HEAD~1", AuditAll: true, Strict: true, FailOnNewOnly: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true,
	}, ca, ret)
	if err != nil {
		t.Fatalf("audit fail-on-new-only regression failed: %v", err)
	}
	if repReg.ExitCode != 2 {
		t.Fatalf("expected exit 2 when diff adds regression, got exit=%d status=%s added=%+v issues=%+v",
			repReg.ExitCode, repReg.Status, repReg.AddedCounts, repReg.Issues)
	}
	if repReg.BaselineCounts == nil || repReg.BaselineCounts.Total < 3 || repReg.AddedCounts == nil || repReg.AddedCounts.Total == 0 {
		t.Fatalf("expected baseline>=3 and added>=1, got baseline=%+v added=%+v", repReg.BaselineCounts, repReg.AddedCounts)
	}
}

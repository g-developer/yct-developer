package stages

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestInFlightGoSQLUsesOwnershipAndProposalDiff(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	const target = "internal/catalog/pub/query.go"
	const before = "package pub\nconst guard = true\nconst query = `UPDATE pub_records.entries\nSET state = 1`\n"
	for _, tc := range []struct {
		name, candidate string
		otherWriter     bool
		wantBlock       bool
	}{
		{"alias_schema", strings.Replace(before, "state = 1", "state = 2", 1), false, false},
		{"stock_foreign_write", strings.Replace(before, "guard = true", "guard = false", 1), true, false},
		{"edited_foreign_write", strings.Replace(before, "state = 1", "state = 2", 1), true, true},
		{"new_foreign_write", before + "const extra = `DELETE FROM pub_records.entries`\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"go.mod": "module example.invalid/project\n\ngo 1.26.0\n", target: before}
			if tc.otherWriter {
				files["internal/storage/pub/query.go"] = "package pub\nconst insert = `INSERT INTO pub_records.entries VALUES (1)`\n"
			}
			root := initTempGitRepo(t, files)
			ca, ret := newTestClients()
			rep, err := RunInFlightWithOptions(t.Context(), root, HookOptions{
				TargetFile: target, HookEvent: "PreToolUse", ReadOnly: true,
				Mutations: []FileMutation{{Op: MutationUpdate, TargetFile: target, Content: []byte(tc.candidate), HasContent: true}},
			}, ca, ret)
			if err != nil {
				t.Fatal(err)
			}
			iss, found := findRuleIssue(rep, crosslang.SigArchCrossLayerCoupling)
			if tc.wantBlock {
				wantLine := 3
				if tc.name == "new_foreign_write" {
					wantLine = 5
				}
				if !found || iss.Severity != policy.SeverityBlock || iss.File != target || iss.Line != wantLine || rep.ExitCode != 2 {
					t.Fatalf("expected block at SQL evidence line %d, exit=%d issues=%+v", wantLine, rep.ExitCode, rep.Issues)
				}
			} else if found || rep.ExitCode != 0 {
				t.Fatalf("no changed foreign write: exit=%d issues=%+v", rep.ExitCode, rep.Issues)
			}
		})
	}
}

// Exercise the same working tree through candidate edits, a file-only hook, and Git review.
func TestArchitectureBoundaryAcrossHookAndReview(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	const alpha = "internal/alpha/api/query.go"
	const beta = "internal/beta/api/query.go"
	const gamma = "internal/gamma/api/import.go"
	const query = "package api\nconst guard = true\nconst query = `UPDATE pub_records.entries\nSET state = 1\nWHERE id = 1\n`\n"
	const betaSrc = "package api\nimport _ \"example.invalid/project/internal/alpha/api\"\nconst other = `INSERT INTO pub_records.entries VALUES (1)`\n"
	const gammaSrc = "package api\nimport _ \"example.invalid/project/internal/beta/api\"\n"
	root := initTempGitRepo(t, map[string]string{
		"go.mod":                      "module example.invalid/project\n\ngo 1.26.0\n",
		"internal/beta/store/data.go": "package store\n",
		alpha:                         query, beta: betaSrc, gamma: gammaSrc,
	})
	ca, ret := newTestClients()
	hook := func(t *testing.T, file string, mutations ...FileMutation) GateReport {
		t.Helper()
		rep, err := RunInFlightWithOptions(t.Context(), root, HookOptions{
			TargetFile: file, HookEvent: "PreToolUse", ReadOnly: true, Mutations: mutations,
		}, ca, ret)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	review := func(t *testing.T) GateReport {
		t.Helper()
		rep, err := RunPostFlight(t.Context(), root, PostOptions{BaseRef: "HEAD", Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true}, ca, ret)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	write := func(t *testing.T, file, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, file), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", root}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	update := func(file, src string) FileMutation {
		return FileMutation{Op: MutationUpdate, TargetFile: file, Content: []byte(src), HasContent: true}
	}
	check := func(t *testing.T, rep GateReport, want map[string]int) {
		t.Helper()
		got := make(map[string]int)
		for _, issue := range rep.Issues {
			if issue.RuleID != crosslang.SigArchCrossLayerCoupling {
				continue
			}
			if issue.Severity != policy.SeverityBlock || want[issue.File] != issue.Line || got[issue.File] != 0 {
				t.Errorf("%s: unexpected coupling issue: %+v", rep.Stage, issue)
			}
			got[issue.File] = issue.Line
		}
		for file, line := range want {
			if got[file] != line {
				t.Errorf("%s: missing coupling block at %s:%d (issues=%+v)", rep.Stage, file, line, rep.Issues)
			}
		}
		if len(want) != 0 && rep.ExitCode != 2 {
			t.Errorf("%s: expected exit 2, got %d", rep.Stage, rep.ExitCode)
		}
	}

	withoutWhere := strings.Replace(query, "WHERE id = 1\n", "", 1)
	for _, tc := range []struct {
		name, content string
		want          map[string]int
	}{
		{"stock SQL after guard replacement", strings.Replace(query, "guard = true", "guard = false", 1), nil},
		{"stock SQL after guard deletion", strings.Replace(query, "const guard = true\n", "", 1), nil},
		{"pure deletion inside SQL", withoutWhere, map[string]int{alpha: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, hook(t, alpha, update(alpha, tc.content)), tc.want)
			write(t, alpha, tc.content)
			check(t, review(t), tc.want)
			write(t, alpha, query)
		})
	}
	t.Run("deleted writer is absent from candidate ownership", func(t *testing.T) {
		check(t, hook(t, alpha, update(alpha, withoutWhere), FileMutation{Op: MutationDelete, TargetFile: beta}), nil)
	})
	t.Run("two first writes in one candidate patch", func(t *testing.T) {
		const a = "internal/alpha/api/first.go"
		const b = "internal/beta/api/first.go"
		const first = "package api\nconst fresh = `INSERT INTO pub_records.fresh VALUES (1)`\n"
		check(t, hook(t, a,
			FileMutation{Op: MutationAdd, TargetFile: a, Content: []byte(first), HasContent: true},
			FileMutation{Op: MutationAdd, TargetFile: b, Content: []byte(first), HasContent: true},
		), map[string]int{a: 2, b: 2})
	})
	t.Run("R100 moves an import edge only across packages", func(t *testing.T) {
		const samePackage = "internal/gamma/api/renamed.go"
		const otherPackage = "internal/alpha/api/moved.go"
		git(t, "mv", "--", gamma, samePackage)
		check(t, review(t), nil)
		git(t, "mv", "--", samePackage, otherPackage)
		check(t, review(t), map[string]int{otherPackage: 2})
		git(t, "mv", "--", otherPackage, gamma)
	})
	t.Run("file-only hook checks untracked and staged new files", func(t *testing.T) {
		const loose = "internal/alpha/api/loose.go"
		write(t, loose, "package api\nconst loose = `DELETE FROM pub_records.entries`\n")
		check(t, hook(t, loose), map[string]int{loose: 2})
		git(t, "add", "--", loose)
		check(t, hook(t, loose), map[string]int{loose: 2})
		const foreignImport = "internal/alpha/api/loose_import.go"
		write(t, foreignImport, "package api\nimport _ \"example.invalid/project/internal/beta/store\"\n")
		check(t, hook(t, foreignImport), map[string]int{foreignImport: 2})
	})
	t.Run("missing tracked blob is not a new file", func(t *testing.T) {
		blob := git(t, "rev-parse", "HEAD:"+alpha)
		if len(blob) < 3 {
			t.Fatalf("invalid fixture object ID %q", blob)
		}
		looseObject := filepath.Join(root, ".git", "objects", blob[:2], blob[2:])
		if err := os.Rename(looseObject, filepath.Join(t.TempDir(), "unavailable-blob")); err != nil {
			t.Fatal(err)
		}
		rep := hook(t, alpha)
		check(t, rep, nil)
		for _, gap := range rep.HighOrderGaps {
			if gap.File == alpha {
				return
			}
		}
		t.Fatalf("expected a coverage gap for an unreadable tracked baseline, got %+v", rep.HighOrderGaps)
	})
}

func TestGitArchitectureAndSiblingBoundarySequence(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	clearCIEnv(t)
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(file, source string) {
		t.Helper()
		full := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const alpha = "internal/alpha/api/查询.go"
	const edge = "internal/alpha/api/导入.go"
	const beta = "internal/beta/api/b.go"
	const store = "internal/alpha/api/storage.go"
	const batch = "internal/snapshots/store.go"
	const sql = `package api
const guard = true
const query = ("UPDATE pub_records.entries " +
  ("SET state=1 WHERE id=1"))
`
	const closeCycle = "package api\nimport _ \"example.invalid/boundary/internal/beta/api\"\n"
	const storeImport = "package api\n//line source.go:500\nimport _ \"example.invalid/boundary/internal/beta/support\"\n"
	const batchSource = `package snapshots

type Tx interface { Exec(string, ...any) (any, error) }
type Store struct { tx Tx }
type Item struct { IdempotencyKey, Title string }
type Batch struct { Items []Item }

func persist(tx Tx, key string) error {
 _, err := tx.Exec("UPDATE records SET state=1 WHERE id=$1", key)
 return err
}
func (s *Store) SaveIndex(cmd Batch) error {
 if len(cmd.Items) > 0 { _ = cmd.Items[0].Title }
 return persist(s.tx, cmd.Items[0].IdempotencyKey)
}
func (s *Store) SaveRange(cmd Batch) error {
 for _, item := range cmd.Items { if err := persist(s.tx, item.IdempotencyKey); err != nil { return err } }
 return nil
}
func (s *Store) SaveOverwritten(cmd Batch) error {
 cmd.Items[0].IdempotencyKey = cmd.Items[0].Title
 return persist(s.tx, cmd.Items[0].IdempotencyKey)
}
`
	git("init", "-q", "-b", "main", "--template=")
	git("config", "diff.noprefix", "true")
	git("config", "core.quotePath", "true")
	write("go.mod", "module example.invalid/boundary\n\ngo 1.26.0\n")
	write(".yct-dev/policy.yaml", "runtime:\n  guard_keys: [idempotency_key]\n")
	write(alpha, sql)
	write(edge, closeCycle)
	write(beta, "package api\nimport _ \"example.invalid/boundary/internal/alpha/api\"\nconst other = `INSERT INTO pub_records.entries VALUES (1)`\n")
	foreignStorage := strings.Replace(storeImport, "/beta/support", "/beta/store", 1)
	write(store, foreignStorage)
	write("internal/beta/store/data.go", "package store\n")
	write("internal/beta/support/data.go", "package support\n")
	write(batch, batchSource)
	git("add", ".")

	ca, ret := newTestClients()
	type site struct {
		file string
		line int
	}
	check := func(rep GateReport, want ...site) {
		t.Helper()
		expected, got := map[site]int{}, map[site]int{}
		for _, s := range want {
			expected[s]++
		}
		for _, issue := range rep.Issues {
			if issue.RuleID == crosslang.SigArchCrossLayerCoupling {
				if issue.Severity != policy.SeverityBlock {
					t.Errorf("unexpected coupling severity: %+v", issue)
				}
				got[site{issue.File, issue.Line}]++
			}
		}
		wantExit := 0
		if len(want) > 0 {
			wantExit = 2
		}
		if !maps.Equal(got, expected) || rep.ExitCode != wantExit {
			t.Errorf("%s: coupling sites=%v, want %v; exit=%d, want %d; gaps=%+v", rep.Stage, got, expected, rep.ExitCode, wantExit, rep.HighOrderGaps)
		}
	}
	review := func(base string) GateReport {
		t.Helper()
		rep, err := RunPostFlight(t.Context(), root, PostOptions{BaseRef: base, Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true}, ca, ret)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	hook := func(file, proposed string) GateReport {
		t.Helper()
		var mutations []FileMutation
		if proposed != "" {
			mutations = []FileMutation{{Op: MutationUpdate, TargetFile: file, Content: []byte(proposed), HasContent: true}}
		}
		rep, err := RunInFlightWithOptions(t.Context(), root, HookOptions{
			TargetFile: file, HookEvent: "PreToolUse", ReadOnly: true, Mutations: mutations,
		}, ca, ret)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	// The first review has no HEAD, and every file is staged.
	initial := review("")
	check(initial, site{alpha, 3}, site{edge, 2}, site{beta, 3}, site{store, 3})
	check(hook(alpha, ""), site{alpha, 3})
	var mismatches []string
	for _, issue := range initial.Issues {
		if issue.RuleID == policy.RuleSiblingInvariantMismatch && issue.File == batch {
			mismatches = append(mismatches, issue.Symbol)
		}
	}
	if len(mismatches) != 1 || mismatches[0] != "Store.SaveOverwritten" {
		t.Errorf("sibling mismatches=%v, want only the overwritten input", mismatches)
	}

	// Commit an acyclic baseline that still has the existing foreign SQL.
	write(edge, "package api\n")
	write(store, storeImport)
	git("add", ".")
	git("-c", "user.name=Tester", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "baseline")
	guardOnly := strings.Replace(sql, "guard = true", "guard = false", 1)
	check(hook(alpha, guardOnly))
	write(alpha, guardOnly)
	check(review("HEAD"))
	write(alpha, sql)
	withoutWhere := strings.Replace(sql, " WHERE id=1", "", 1)
	check(hook(alpha, withoutWhere), site{alpha, 3})
	check(hook(store, foreignStorage), site{store, 3})
	write(alpha, withoutWhere)
	write(edge, closeCycle)
	write(store, foreignStorage)
	for _, tc := range []struct{ name, noPrefix, quotePath string }{
		{"no prefix", "true", "false"},
		{"quoted paths", "false", "true"},
		{"both Git settings", "true", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git("config", "diff.noprefix", tc.noPrefix)
			git("config", "core.quotePath", tc.quotePath)
			check(review("HEAD"), site{alpha, 3}, site{edge, 2}, site{store, 3})
		})
	}
}

func TestReviewGoPackageCycleUsesChangedImportWitness(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	clearCIEnv(t)
	const left = "internal/alpha/api/a.go"
	const right = "internal/beta/api/b.go"
	const duplicate = "internal/alpha/api/z.go"
	const empty = "package api\n"
	const leftImports = empty + "import _ \"example.invalid/project/internal/beta/api\"\n"
	const rightImports = empty + "import _ \"example.invalid/project/internal/alpha/api\"\n"
	for _, tc := range []struct {
		name, leftBefore, rightBefore, edit, proposal string
		wantBlock                                     bool
	}{
		{"unconnected_package_directions", empty + "import _ \"example.invalid/project/internal/beta/support\"\n", empty + "import _ \"example.invalid/project/internal/alpha/support\"\n", left, empty + "import _ \"example.invalid/project/internal/beta/support\"\nconst a = 1\n", false},
		{"untouched_old_cycle", leftImports, rightImports, "internal/alpha/support/support.go", "package support\nconst a = 1\n", false},
		{"unrelated_line_in_cycle_file", leftImports, rightImports, left, leftImports + "const a = 1\n", false},
		{"changed_non_display_edge", empty, rightImports, left, leftImports, true},
		{"new_additional_import_site", leftImports, rightImports, duplicate, leftImports, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := initTempGitRepo(t, map[string]string{
				"go.mod":                            "module example.invalid/project\n\ngo 1.26.0\n",
				"internal/alpha/support/support.go": "package support\n",
				"internal/beta/support/support.go":  "package support\n",
				left:                                tc.leftBefore, right: tc.rightBefore,
			})
			if err := os.WriteFile(filepath.Join(root, tc.edit), []byte(tc.proposal), 0o600); err != nil {
				t.Fatal(err)
			}
			ca, ret := newTestClients()
			rep, err := RunPostFlight(t.Context(), root, PostOptions{BaseRef: "HEAD", Strict: true, SkipExec: true, SkipPlanCheck: true, ReadOnly: true}, ca, ret)
			if err != nil {
				t.Fatal(err)
			}
			iss, found := findRuleIssue(rep, crosslang.SigArchCrossLayerCoupling)
			if tc.wantBlock {
				if !found || iss.Severity != policy.SeverityBlock || iss.File != tc.edit || iss.Line != 2 || rep.ExitCode != 2 {
					t.Fatalf("expected block at changed import %s:2, exit=%d issues=%+v", tc.edit, rep.ExitCode, rep.Issues)
				}
			} else if found || rep.ExitCode != 0 {
				t.Fatalf("no changed cycle edge: exit=%d issues=%+v", rep.ExitCode, rep.Issues)
			}
		})
	}
}

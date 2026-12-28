package worktree

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Call the portable probe directly so Darwin's Pathconf cannot satisfy the test.
func TestPortableMigrationCaseProbe(t *testing.T) {
	root := t.TempDir()
	writeTest(t, root, "CaseWitness", "fixture\n")
	actual, err := os.Stat(filepath.Join(root, "CaseWitness"))
	if err != nil {
		t.Fatal(err)
	}
	want := migrationCaseSensitive
	label := "sensitive"
	if alias, err := os.Stat(filepath.Join(root, "casewitness")); err == nil && os.SameFile(actual, alias) {
		want, label = migrationCaseFolding, "folding"
	} else if !os.IsNotExist(err) {
		t.Fatalf("cannot identify fixture case behavior: %v", err)
	}
	dir := filepath.Join(root, "123", "456")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	fold, comparable, err := migrationCasefoldFlag(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fold {
		want, label = migrationCaseFolding, "directory casefold"
	} else if !comparable {
		want, label = migrationCaseUnknown, "unverifiable"
	}
	if mode, err := migrationPortableCaseMode(ctx, root, dir, migrationCasefoldFlag); err != nil || mode != want {
		t.Fatalf("portable probe on empty %s directory: mode=%v err=%v", label, mode, err)
	}
	t.Logf("portable empty-directory probe matches %s volume (Darwin shortcut bypassed)", label)
}

func TestPortableMigrationCaseProbeStopsAtRootUnlessDirectoryFolds(t *testing.T) {
	parent := t.TempDir()
	writeTest(t, parent, "CaseWitness", "outside the worktree\n")
	root := filepath.Join(parent, "123")
	dir := filepath.Join(root, "456")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		fold bool
		want migrationCaseMode
	}{
		{"no_directory_flag", false, migrationCaseUnknown},
		{"native_directory_casefold", true, migrationCaseFolding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, err := migrationPortableCaseMode(context.Background(), root, dir, func(current string) (bool, bool, error) {
				if current != dir && (tc.fold || current != root) {
					t.Fatalf("looked above the applicable directory: %q", current)
				}
				return tc.fold, true, nil
			})
			if err != nil || mode != tc.want {
				t.Fatalf("mode=%v err=%v, want %v", mode, err, tc.want)
			}
		})
	}
}

func TestMissingHistoricalCaseCandidate(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "migrations"), 0700); err != nil {
		t.Fatal(err)
	}
	const historical = "migrations/V0001_init.sql"
	const lower = "migrations/v0001_init.sql"
	for _, tc := range []struct {
		name string
		mode migrationCaseMode
		path string
		want bool
	}{
		{"exact_name_is_protected", migrationCaseSensitive, historical, true},
		{"sensitive_variant_is_independent", migrationCaseSensitive, lower, false},
		{"unknown_variant_is_protected", migrationCaseUnknown, lower, true},
		{"folded_variant_is_protected", migrationCaseFolding, lower, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := migrationAliasMatches(context.Background(), root, historical+"\x00", []migrationCasePath{{path: tc.path}},
				func(context.Context, string, string) (migrationCaseMode, error) { return tc.mode, nil })
			if err != nil || found != tc.want {
				t.Fatalf("protected=%v err=%v, want %v", found, err, tc.want)
			}
		})
	}
}

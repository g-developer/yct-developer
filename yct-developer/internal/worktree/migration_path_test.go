package worktree

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationTargetKeepsAddressedLinkEntries(t *testing.T) {
	for _, tc := range []struct {
		name, raw, physical string
		links               map[string]string
		dirs                []string
		entries             []string
		unaddressed         string
	}{
		{
			name: "directory_then_leaf", raw: "linked_dir/V0001_init.sql", physical: "draft.txt",
			links:   map[string]string{"linked_dir": "migrations", "migrations/V0001_init.sql": "../draft.txt"},
			entries: []string{"linked_dir/V0001_init.sql", "migrations/V0001_init.sql", "draft.txt"},
		},
		{
			name: "directory_after_parent", raw: "tmp/../migrations/V1.sql", physical: "scratch/V1.sql",
			links: map[string]string{"migrations": "scratch"}, dirs: []string{"tmp"},
			entries: []string{"migrations/V1.sql", "scratch/V1.sql"},
		},
		{
			name: "contract_leaf_after_parent", raw: "tmp/../contracts/new.json", physical: "draft.txt",
			links: map[string]string{"contracts/new.json": "../draft.txt"}, dirs: []string{"tmp"},
			entries: []string{"contracts/new.json", "draft.txt"},
		},
		{
			name: "no_lexical_shadow", raw: "linked_nested/../V0001_init.sql", physical: "src/V0001_init.sql",
			links: map[string]string{"linked_nested": "src/nested"}, dirs: []string{"src/nested"},
			entries: []string{"src/V0001_init.sql"}, unaddressed: "V0001_init.sql",
		},
		{
			name: "directory_alias_after_parent_existing_leaf", raw: "tmp/../migrations/nested/../V0001_init.sql", physical: "scratch/V0001_init.sql",
			links: map[string]string{"migrations": "scratch"}, dirs: []string{"tmp", "scratch/nested"},
			entries: []string{"migrations/V0001_init.sql", "scratch/V0001_init.sql"},
		},
		{
			name: "contract_directory_alias_after_parent_leaf_symlink", raw: "contracts/nested/../new.json", physical: "draft.txt",
			links:   map[string]string{"contracts": "scratch", "scratch/new.json": "../draft.txt"},
			dirs:    []string{"scratch/nested"},
			entries: []string{"contracts/new.json", "scratch/new.json", "draft.txt"},
		},
		{
			name: "inner_symlink_parent_does_not_reattribute_outer_dir", raw: "contracts/sub/../new.json", physical: "other/new.json",
			links:       map[string]string{"contracts": "scratch", "scratch/sub": "../other/deep"},
			dirs:        []string{"other/deep"},
			entries:     []string{"other/new.json"},
			unaddressed: "contracts/new.json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTest(t, root, tc.physical, "fixture\n")
			for _, dir := range tc.dirs {
				if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for name, dest := range tc.links {
				link := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dest, link); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{tc.raw, root + "/" + tc.raw} {
				target := ResolveMigrationTarget(context.Background(), root, name)
				if target.err != nil || target.ResolvedPath() != tc.physical {
					t.Fatalf("resolve %q: got %q, err=%v", name, target.ResolvedPath(), target.err)
				}
				for _, entry := range tc.entries {
					if target.MatchingPath(func(path string) bool { return path == entry }) == "" {
						t.Errorf("%q lost the addressed entry %q", name, entry)
					}
				}
				if tc.unaddressed != "" && target.MatchingPath(func(path string) bool { return path == tc.unaddressed }) != "" {
					t.Errorf("%q invented the lexical entry %q", name, tc.unaddressed)
				}
			}
		})
	}
}

func TestMigrationHistoryRejectsMixedHEAD(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	gitTest(t, root, "branch", "-M", "main")
	gitTest(t, root, "switch", "--quiet", "-c", "feature/draft")
	const migration = "migrations/V1.sql"
	writeTest(t, root, migration, "SELECT 1;\n")
	gitTest(t, root, "add", "--", migration)
	gitTest(t, root, "commit", "--quiet", "-m", "Feature migration")
	gitTest(t, root, "tag", "v1-preview")
	feature := gitTest(t, root, "rev-parse", "HEAD")
	gitTest(t, root, "switch", "--quiet", "-c", "release/v1")
	gitTest(t, root, "commit", "--quiet", "--allow-empty", "-m", "Untagged release descendant")
	release := gitTest(t, root, "rev-parse", "HEAD")
	if gitTest(t, root, "rev-parse", "HEAD^") != feature || gitTest(t, root, "tag", "--points-at", release) != "" {
		t.Fatal("release must descend from the tagged feature without carrying its tag")
	}
	gitTest(t, root, "switch", "--quiet", "feature/draft")
	ctx := context.Background()
	target := ResolveMigrationTarget(ctx, root, migration)
	switched := false
	read := func(ctx context.Context, repo string, args ...string) (string, error) {
		out, err := runMigrationGit(ctx, repo, args...)
		if !switched && err == nil && len(args) == 3 && args[0] == "symbolic-ref" && args[2] == "HEAD" {
			// Return the old name, then let every subsequent Git read see the release.
			gitTest(t, root, "switch", "--quiet", "release/v1")
			switched = true
		}
		return out, err
	}
	if protected := target.isBaselineCommitted(ctx, target.historyPaths(nil), read); !switched || !protected {
		t.Fatalf("mixed tagged feature / untagged release: switched=%t protected=%t", switched, protected)
	}

	t.Run("oid_moves_without_branch_change", func(t *testing.T) {
		gitTest(t, root, "switch", "--quiet", "-c", "feature/untagged", release)
		if target.IsBaselineCommitted(ctx) {
			t.Fatal("the stable untagged feature must be eligible for the exemption")
		}
		moved := false
		read := func(ctx context.Context, repo string, args ...string) (string, error) {
			out, err := runMigrationGit(ctx, repo, args...)
			if !moved && err == nil && len(args) > 0 && args[0] == "merge-base" {
				gitTest(t, root, "update-ref", "refs/heads/feature/untagged", feature, release)
				moved = true
			}
			return out, err
		}
		if protected := target.isBaselineCommitted(ctx, target.historyPaths(nil), read); !moved || !protected {
			t.Fatalf("moved=%t protected=%t", moved, protected)
		}
	})

	t.Run("bidirectional_branch_switch_across_show_ref", func(t *testing.T) {
		gitTest(t, root, "switch", "--quiet", "feature/untagged")
		switched := 0
		read := func(ctx context.Context, repo string, args ...string) (string, error) {
			if len(args) > 0 && args[0] == "show-ref" {
				if switched == 0 {
					// Switch feature/untagged -> release/v1 before show-ref, then let sameHEAD race back.
					gitTest(t, root, "switch", "--quiet", "release/v1")
					switched = 1
				} else if switched == 1 {
					switched = 2
				}
			}
			out, err := runMigrationGit(ctx, repo, args...)
			if switched == 2 && len(args) == 3 && args[0] == "symbolic-ref" && args[2] == "HEAD" {
				gitTest(t, root, "switch", "--quiet", "feature/untagged")
				switched = 3
			}
			return out, err
		}
		if protected := target.isBaselineCommitted(ctx, target.historyPaths(nil), read); !protected || switched == 0 {
			t.Fatalf("bidirectional ABA switch: switched=%d protected=%t", switched, protected)
		}
	})
}

func TestResolveMigrationTargetReentryAlias(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	if err := os.MkdirAll(filepath.Join(root, "migrations"), 0o700); err != nil {
		t.Fatal(err)
	}
	const migration = "migrations/V1.sql"
	writeTest(t, root, migration, "SELECT 1;\n")
	if err := os.Symlink("../repo/"+migration, filepath.Join(root, "alias.sql")); err != nil {
		t.Fatal(err)
	}
	target := ResolveMigrationTarget(context.Background(), root, "alias.sql")
	if target.Err() != nil || target.ResolvedPath() != migration {
		t.Fatalf("existing reentry symlink: got resolved=%q err=%v", target.ResolvedPath(), target.Err())
	}
	if target.MatchingPath(func(p string) bool { return p == migration }) != migration {
		t.Fatalf("reentry symlink lost resolved candidate %q", migration)
	}

	if err := os.Symlink("../repo/migrations/V2_dangling.sql", filepath.Join(root, "alias_dangling.sql")); err != nil {
		t.Fatal(err)
	}
	dangling := ResolveMigrationTarget(context.Background(), root, "alias_dangling.sql")
	if dangling.Err() != nil || dangling.ResolvedPath() != "migrations/V2_dangling.sql" {
		t.Fatalf("dangling reentry symlink: got resolved=%q err=%v", dangling.ResolvedPath(), dangling.Err())
	}

	if err := os.Symlink("../outside/migrations/V1.sql", filepath.Join(root, "alias_outside.sql")); err != nil {
		t.Fatal(err)
	}
	outside := ResolveMigrationTarget(context.Background(), root, "alias_outside.sql")
	if outside.Err() == nil || outside.ResolvedPath() != "" {
		t.Fatalf("outside relative symlink must fail closed: resolved=%q err=%v", outside.ResolvedPath(), outside.Err())
	}
}

func TestMigrationBaselineCheckSharesBaselineAcrossBatch(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	gitTest(t, root, "branch", "-M", "main")
	const histA = "migrations/V1_a.sql"
	const histB = "migrations/V2_b.sql"
	writeTest(t, root, histA, "SELECT 1;\n")
	writeTest(t, root, histB, "SELECT 2;\n")
	gitTest(t, root, "add", "--", histA, histB)
	gitTest(t, root, "commit", "--quiet", "-m", "Baseline migrations")
	gitTest(t, root, "switch", "--quiet", "-c", "feature/batch")
	gitTest(t, root, "commit", "--quiet", "--allow-empty", "-m", "Feature branch head")

	mergeBaseCalls := 0
	check := newMigrationBaselineCheckWithReader(context.Background(), root, func(ctx context.Context, repo string, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "merge-base" {
			mergeBaseCalls++
		}
		return runMigrationGit(ctx, repo, args...)
	})
	defer check.Close()

	match := func(p string) bool { return filepath.Ext(p) == ".sql" }
	tA := ResolveMigrationTarget(context.Background(), root, histA)
	tB := ResolveMigrationTarget(context.Background(), root, histB)
	if !check.IsMatchingCommitted(tA, match) || !check.IsMatchingCommitted(tB, match) {
		t.Fatal("expected both committed migrations to be protected")
	}
	if mergeBaseCalls != 1 {
		t.Fatalf("expected shared baseline discovery across batch (merge-base calls=%d, want 1)", mergeBaseCalls)
	}
}

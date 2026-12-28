package worktree

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestBaselineCommittedMigration(t *testing.T) {
	const historical = "migrations/0001_baseline.sql"
	const draft = "migrations/0002_draft.sql"
	const upstream = "migrations/0003_upstream.sql"
	const feature = "feature/migration-draft"
	ctx := context.Background()
	newRepo := func(t *testing.T, branch string) string {
		t.Helper()
		root := isolatedRepo(t, "sha1")
		gitTest(t, root, "branch", "-M", branch)
		return root
	}
	commitMigration := func(t *testing.T, root, path string) {
		t.Helper()
		writeTest(t, root, path, "CREATE TABLE sample (id int);\n")
		gitTest(t, root, "add", "--", path)
		gitTest(t, root, "commit", "--quiet", "-m", "Migration fixture")
	}
	check := func(t *testing.T, ctx context.Context, root, path string, want bool) {
		t.Helper()
		if got := IsBaselineCommittedMigration(ctx, root, path); got != want {
			t.Errorf("IsBaselineCommittedMigration(%q) = %t, want %t", path, got, want)
		}
	}
	for _, branch := range []string{"main", "master"} {
		t.Run(branch+"_only", func(t *testing.T) {
			root := newRepo(t, branch)
			commitMigration(t, root, historical)
			check(t, ctx, root, historical, true)
			writeTest(t, root, draft, "CREATE TABLE draft (id int);\n")
			check(t, ctx, root, draft, false)
			gitTest(t, root, "add", "--", draft)
			check(t, ctx, root, draft, false)
		})
	}
	t.Run("linked_feature_with_advanced_origin_main", func(t *testing.T) {
		root := newRepo(t, "main")
		commitMigration(t, root, historical)
		linked := filepath.Join(t.TempDir(), "linked")
		gitTest(t, root, "worktree", "add", "--quiet", "-b", feature, linked)
		gitTest(t, root, "switch", "--quiet", "--detach")
		commitMigration(t, root, upstream)
		gitTest(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
		commitMigration(t, linked, draft)
		gitTest(t, linked, "rm", "--quiet", "--", historical)
		gitTest(t, linked, "commit", "--quiet", "-m", "Delete historical migration on feature")
		writeTest(t, linked, historical, "CREATE TABLE rewritten (id int);\n")
		if IsCommittedPath(ctx, linked, historical) || !IsCommittedPath(ctx, linked, draft) {
			t.Fatal("HEAD-only lookup must miss the removed file and see the feature commit")
		}
		check(t, ctx, linked, upstream, true)
		check(t, ctx, linked, historical, true)
		check(t, ctx, linked, draft, false)
		if err := os.Mkdir(filepath.Join(linked, "migrations", "nested"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("migrations/nested", filepath.Join(linked, "linked_nested")); err != nil {
			t.Fatal(err)
		}
		rootAlias := filepath.Join(t.TempDir(), "workspace-alias")
		if err := os.Symlink(linked, rootAlias); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rootAlias, filepath.Join(linked, "linked_root")); err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{"linked_nested/../", linked + "/linked_nested/../", rootAlias + "/linked_nested/../", "linked_root/migrations/nested/../"} {
			check(t, ctx, linked, prefix+filepath.Base(historical), true)
			check(t, ctx, linked, prefix+filepath.Base(draft), false)
			check(t, ctx, linked, prefix+"../../outside.sql", true)
		}

		if err := os.Remove(filepath.Join(linked, historical)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Base(draft), filepath.Join(linked, historical)); err != nil {
			t.Fatal(err)
		}
		for _, prefix := range []string{"linked_nested/../", linked + "/linked_nested/../"} {
			target := ResolveMigrationTarget(ctx, linked, prefix+filepath.Base(historical))
			if target.ResolvedPath() != draft || !target.IsBaselineCommitted(ctx) {
				t.Errorf("historical leaf must stay protected while resolving %q to %q", prefix+filepath.Base(historical), draft)
			}
			check(t, ctx, linked, prefix+filepath.Base(draft), false)
		}

		// History queries must ignore an inherited common directory and pathspec
		// mode, even when HEAD and its linked worktree are otherwise correct.
		t.Setenv("GIT_COMMON_DIR", filepath.Join(t.TempDir(), "absent"))
		t.Setenv("GIT_LITERAL_PATHSPECS", "1")
		check(t, ctx, linked, upstream, true)
		check(t, ctx, linked, draft, false)
	})
	t.Run("feature_at_main_behind_origin_main", func(t *testing.T) {
		root := newRepo(t, "main")
		gitTest(t, root, "switch", "--quiet", "--detach")
		commitMigration(t, root, upstream)
		gitTest(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
		gitTest(t, root, "switch", "--quiet", "-c", feature, "main")
		if IsCommittedPath(ctx, root, upstream) {
			t.Fatal("the migration must exist only on the advanced canonical tip")
		}
		check(t, ctx, root, upstream, true)
		check(t, ctx, root, draft, false)
		gitTest(t, root, "switch", "--quiet", "-c", "release/v1")
		check(t, ctx, root, upstream, true)
	})
	t.Run("selected_baseline_tree_failure_is_not_head_absence", func(t *testing.T) {
		root := newRepo(t, "main")
		commitMigration(t, root, historical)
		base := gitTest(t, root, "rev-parse", "HEAD")
		tree := gitTest(t, root, "rev-parse", "HEAD^{tree}")
		gitTest(t, root, "switch", "--quiet", "-c", feature)
		gitTest(t, root, "rm", "--quiet", "--", historical)
		gitTest(t, root, "commit", "--quiet", "-m", "Delete migration on feature")
		// Fault injection in the isolated fixture: leave both commits and the
		// HEAD tree intact, but make the selected baseline tree unreadable.
		gitDir := gitTest(t, root, "rev-parse", "--absolute-git-dir")
		if err := os.Remove(filepath.Join(gitDir, "objects", tree[:2], tree[2:])); err != nil {
			t.Fatal(err)
		}
		if _, err := migrationPathInTrees(ctx, root, []string{historical}, base); err == nil {
			t.Fatal("expected a failed baseline ls-tree, not an empty listing")
		}
		if listed := gitTest(t, root, "ls-tree", "HEAD", "--", historical); listed != "" {
			t.Fatalf("HEAD must be readable and have no matching path: %s", listed)
		}
		check(t, ctx, root, historical, true)
	})
	t.Run("origin_main_without_origin_head_or_local_default", func(t *testing.T) {
		root := newRepo(t, feature)
		commitMigration(t, root, historical)
		gitTest(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
		commitMigration(t, root, draft)
		check(t, ctx, root, historical, true)
		check(t, ctx, root, draft, false)
	})
	t.Run("custom_default_and_secondary_remote", func(t *testing.T) {
		root := newRepo(t, "trunk")
		gitTest(t, root, "switch", "--quiet", "-c", "upstream-fixture")
		commitMigration(t, root, upstream)
		gitTest(t, root, "update-ref", "refs/remotes/origin/master", "HEAD")
		gitTest(t, root, "switch", "--quiet", "trunk")
		commitMigration(t, root, historical)
		gitTest(t, root, "update-ref", "refs/remotes/origin/trunk", "HEAD")
		gitTest(t, root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
		commitMigration(t, root, draft)
		check(t, ctx, root, draft, true)
		gitTest(t, root, "switch", "--quiet", "-c", feature)
		check(t, ctx, root, historical, true)
		check(t, ctx, root, upstream, true)
		check(t, ctx, root, draft, false)
	})
	t.Run("path_only_at_merge_base", func(t *testing.T) {
		root := newRepo(t, "main")
		commitMigration(t, root, historical)
		gitTest(t, root, "switch", "--quiet", "-c", feature)
		commitMigration(t, root, draft)
		gitTest(t, root, "rm", "--quiet", "--", historical)
		gitTest(t, root, "commit", "--quiet", "-m", "Remove migration on feature")
		gitTest(t, root, "switch", "--quiet", "main")
		gitTest(t, root, "rm", "--quiet", "--", historical)
		gitTest(t, root, "commit", "--quiet", "-m", "Remove migration on main")
		gitTest(t, root, "switch", "--quiet", feature)
		check(t, ctx, root, historical, true)
		check(t, ctx, root, draft, false)
	})
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, string)
	}{
		{"detached_head", func(t *testing.T, root string) {
			gitTest(t, root, "switch", "--quiet", "--detach")
		}},
		{"no_canonical_ref", func(t *testing.T, root string) {
			gitTest(t, root, "branch", "-d", "main")
		}},
		{"release_branch", func(t *testing.T, root string) {
			gitTest(t, root, "branch", "-m", "release/v1")
		}},
		{"tagged_head", func(t *testing.T, root string) {
			gitTest(t, root, "tag", "-a", "v1.0.0", "-m", "Release fixture")
		}},
		{"head_reachable_from_canonical_tip", func(t *testing.T, root string) {
			gitTest(t, root, "switch", "--quiet", "-c", "upstream-fixture")
			gitTest(t, root, "commit", "--quiet", "--allow-empty", "-m", "Published successor")
			gitTest(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
			gitTest(t, root, "switch", "--quiet", feature)
		}},
		{"corrupt_git_config", func(t *testing.T, root string) {
			writeTest(t, root, ".git/config", "[broken\n")
		}},
		{"corrupt_canonical_ref", func(t *testing.T, root string) {
			writeTest(t, root, ".git/refs/remotes/origin/main", "invalid-ref\n")
		}},
		{"non_symbolic_origin_head", func(t *testing.T, root string) {
			gitTest(t, root, "update-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newRepo(t, "main")
			gitTest(t, root, "switch", "--quiet", "-c", feature)
			commitMigration(t, root, draft)
			tc.setup(t, root)
			check(t, ctx, root, draft, true)
		})
	}
	t.Run("canceled_context", func(t *testing.T) {
		root := newRepo(t, "main")
		gitTest(t, root, "switch", "--quiet", "-c", feature)
		commitMigration(t, root, draft)
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		check(t, canceled, root, draft, true)
	})
}

func TestBaselineCommittedMigrationCaseOnlyRename(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	const oldPath = "migrations/V0001_init.sql"
	const newPath = "migrations/v0001_init.sql"
	gitTest(t, root, "branch", "-M", "main")
	writeTest(t, root, oldPath, "CREATE TABLE initial (id int);\n")
	gitTest(t, root, "add", "--", oldPath)
	gitTest(t, root, "commit", "--quiet", "-m", "Published migration")
	gitTest(t, root, "switch", "--quiet", "-c", "feature/case-name")
	gitTest(t, root, "mv", "--", oldPath, "migrations/intermediate.sql")
	gitTest(t, root, "mv", "--", "migrations/intermediate.sql", newPath)
	gitTest(t, root, "commit", "--quiet", "-m", "Change migration spelling")

	wantProtected := false
	if old, err := os.Lstat(filepath.Join(root, oldPath)); err == nil {
		current, err := os.Lstat(filepath.Join(root, newPath))
		if err != nil || !os.SameFile(old, current) {
			t.Fatalf("expected an actual case alias after rename: %v", err)
		}
		wantProtected = true
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// A stale core.ignorecase setting must not override either volume behavior.
	gitTest(t, root, "config", "core.ignorecase", strconv.FormatBool(!wantProtected))
	ctx := context.Background()
	if got := IsBaselineCommittedMigration(ctx, root, newPath); got != wantProtected {
		t.Fatalf("protect renamed migration = %v, same file on worktree volume = %v", got, wantProtected)
	}

	gitTest(t, root, "rm", "--quiet", "--", newPath)
	gitTest(t, root, "commit", "--quiet", "-m", "Remove the historical migration directory")
	if _, err := os.Stat(filepath.Join(root, "migrations")); !os.IsNotExist(err) {
		t.Fatalf("expected the migration directory to be absent: %v", err)
	}
	for _, path := range []string{newPath, "MIGRATIONS/v0001_init.SQL"} {
		if got := IsBaselineCommittedMigration(ctx, root, path); got != wantProtected {
			t.Errorf("protect missing %q = %v, same spelling on worktree volume = %v", path, got, wantProtected)
		}
	}
	if IsBaselineCommittedMigration(ctx, root, "migrations/V0002_new.sql") {
		t.Error("blocked a new name without a historical case variant")
	}
	migrationDir := filepath.Join(root, "migrations")
	if err := os.Mkdir(migrationDir, 0700); err != nil {
		t.Fatal(err)
	}
	if got := IsBaselineCommittedMigration(ctx, root, newPath); got != wantProtected {
		t.Errorf("protect case variant in an empty migration directory = %v, want %v", got, wantProtected)
	}
	if !IsBaselineCommittedMigration(ctx, root, oldPath) {
		t.Error("the exact historical name must be protected in the empty directory")
	}
	if err := os.Remove(migrationDir); err != nil {
		t.Fatal(err)
	}

	// A lexical migration directory can be a link on the feature branch. Its
	// case variants still compare against the published directory spelling.
	writeTest(t, root, "scratch/probe.txt", "case probe witness\n")
	if err := os.Symlink("scratch", filepath.Join(root, "migrations")); err != nil {
		t.Fatal(err)
	}
	if got := IsBaselineCommittedMigration(ctx, root, "MIGRATIONS/v0001_init.SQL"); got != wantProtected {
		t.Errorf("protect a missing migration below a directory link = %v, want %v", got, wantProtected)
	}
}

func TestBaselineCommittedMigrationBeforeFirstCommit(t *testing.T) {
	const migration = "migrations/V0001_init.sql"
	ctx := context.Background()
	for _, branch := range []string{"main", "master", "trunk"} {
		t.Run(branch, func(t *testing.T) {
			root := initIsolatedRepo(t, "sha1")
			gitTest(t, root, "symbolic-ref", "HEAD", "refs/heads/"+branch)
			if IsBaselineCommittedMigration(ctx, root, migration) {
				t.Fatal("new migration before the first commit was blocked")
			}
			writeTest(t, root, migration, "CREATE TABLE initial (id int);\n")
			gitTest(t, root, "add", "--", migration)
			if IsBaselineCommittedMigration(ctx, root, migration) {
				t.Fatal("staged first migration was blocked")
			}
			gitTest(t, root, "commit", "--quiet", "-m", "First commit")
			if !IsBaselineCommittedMigration(ctx, root, migration) {
				t.Fatal("committed migration was not protected")
			}
		})
	}
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, string) context.Context
	}{
		{"orphan_with_baseline", func(t *testing.T, root string) context.Context {
			gitTest(t, root, "commit", "--quiet", "--allow-empty", "-m", "Published baseline")
			gitTest(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
			gitTest(t, root, "symbolic-ref", "HEAD", "refs/heads/orphan")
			return ctx
		}},
		{"prior_head_reflog_without_refs", func(t *testing.T, root string) context.Context {
			gitTest(t, root, "config", "core.logAllRefUpdates", "true")
			gitTest(t, root, "commit", "--quiet", "--allow-empty", "-m", "Prior commit")
			gitTest(t, root, "symbolic-ref", "HEAD", "refs/heads/fresh")
			gitTest(t, root, "update-ref", "-d", "refs/heads/main")
			gitTest(t, root, "reflog", "exists", "HEAD")
			return ctx
		}},
		{"broken_head_ref", func(t *testing.T, root string) context.Context {
			writeTest(t, root, ".git/refs/heads/main", "not-an-object-id\n")
			return ctx
		}},
		{"broken_config", func(t *testing.T, root string) context.Context {
			writeTest(t, root, ".git/config", "[broken\n")
			return ctx
		}},
		{"canceled", func(t *testing.T, root string) context.Context {
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			return canceled
		}},
		{"deadline_exceeded", func(t *testing.T, root string) context.Context {
			expired, cancel := context.WithTimeout(ctx, 0)
			cancel()
			return expired
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := initIsolatedRepo(t, "sha1")
			gitTest(t, root, "symbolic-ref", "HEAD", "refs/heads/main")
			if !IsBaselineCommittedMigration(tc.setup(t, root), root, migration) {
				t.Fatal("uncertain history was treated as an empty repository")
			}
		})
	}
}

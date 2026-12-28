package worktree

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestMigrationBaselineCheckTimeoutBudget3s(t *testing.T) {
	root := isolatedRepo(t, "sha1")
	const migPath = "migrations/0001_init.sql"
	gitTest(t, root, "branch", "-M", "main")
	writeTest(t, root, migPath, "CREATE TABLE t (id int);\n")
	gitTest(t, root, "add", "--", migPath)
	gitTest(t, root, "commit", "--quiet", "-m", "baseline")
	gitTest(t, root, "switch", "--quiet", "-c", "feature/budget")

	target := ResolveMigrationTarget(context.Background(), root, "migrations/0002_new.sql")
	var calls atomic.Int32
	slowReader := func(ctx context.Context, dir string, args ...string) (string, error) {
		// Sleep 600ms on first read to prove the 500ms timeout was raised to 3s.
		if calls.Add(1) == 1 {
			select {
			case <-time.After(600 * time.Millisecond):
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return runMigrationGit(ctx, dir, args...)
	}
	check := newMigrationBaselineCheckWithReader(context.Background(), root, slowReader)
	defer check.Close()

	if check.IsMatchingCommitted(target, func(string) bool { return true }) {
		t.Fatal("expected uncommitted draft on feature branch to succeed within 3s budget instead of failing closed at 500ms")
	}
}

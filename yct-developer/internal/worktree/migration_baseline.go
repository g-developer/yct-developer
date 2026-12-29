package worktree

import (
	"context"
	"path/filepath"
	"sync"
	"time"
)

// IsBaselineCommittedMigration reports whether S2 must protect relPath. Only a
// feature branch with a verifiable baseline can edit its committed drafts.
func IsBaselineCommittedMigration(ctx context.Context, repoRoot, relPath string) bool {
	return ResolveMigrationTarget(ctx, repoRoot, relPath).IsBaselineCommitted(ctx)
}

// IsBaselineCommitted reports whether this target needs the S2 history guard.
func (p MigrationTarget) IsBaselineCommitted(ctx context.Context) bool {
	return p.isBaselineCommitted(ctx, p.historyPaths(nil), runMigrationGit)
}

// IsMatchingBaselineCommitted checks only entries that match the migration
// policy, with their own disk spellings. An unrelated link is not history proof.
func (p MigrationTarget) IsMatchingBaselineCommitted(ctx context.Context, match func(string) bool) bool {
	paths := p.historyPaths(match)
	if len(paths) == 0 {
		return false
	}
	check := NewMigrationBaselineCheck(ctx, p.root)
	defer check.Close()
	return check.isCommittedPaths(p, paths)
}

type migrationGitRead func(context.Context, string, ...string) (string, error)

// MigrationBaselineCheck caches the resolved repository baseline and enforces a
// single shared timeout budget across multiple migration targets in one event.
type MigrationBaselineCheck struct {
	root     string
	ctx      context.Context
	cancel   context.CancelFunc
	read     migrationGitRead
	once     sync.Once
	baseline *migrationBaseline
	err      error
}

// NewMigrationBaselineCheck constructs a single-event baseline checker sharing one timeout budget.
func NewMigrationBaselineCheck(ctx context.Context, repoRoot string) *MigrationBaselineCheck {
	return newMigrationBaselineCheckWithReader(ctx, repoRoot, runMigrationGit)
}

func canonicalMigrationRoot(repoRoot string) string {
	if repoRoot == "" {
		return ""
	}
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return repoRoot
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

func newMigrationBaselineCheckWithReader(ctx context.Context, repoRoot string, read migrationGitRead) *MigrationBaselineCheck {
	budgetCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	return &MigrationBaselineCheck{
		root:   canonicalMigrationRoot(repoRoot),
		ctx:    budgetCtx,
		cancel: cancel,
		read:   read,
	}
}

// Close releases the shared baseline timeout timer.
func (c *MigrationBaselineCheck) Close() {
	if c != nil && c.cancel != nil {
		c.cancel()
	}
}

// IsMatchingCommitted checks target entries matching match against the cached baseline.
func (c *MigrationBaselineCheck) IsMatchingCommitted(target MigrationTarget, match func(string) bool) bool {
	paths := target.historyPaths(match)
	if len(paths) == 0 {
		return false
	}
	return c.isCommittedPaths(target, paths)
}

func (c *MigrationBaselineCheck) git(args ...string) (string, error) {
	return c.read(c.ctx, c.root, args...)
}

func (c *MigrationBaselineCheck) loadBaseline() (*migrationBaseline, error) {
	c.once.Do(func() {
		c.baseline, c.err = migrationBaselineTrees(c.git)
	})
	return c.baseline, c.err
}

func (c *MigrationBaselineCheck) isCommittedPaths(p MigrationTarget, paths []string) bool {
	if p.err != nil || c.ctx.Err() != nil || len(paths) == 0 {
		return true
	}
	if p.root != "" && c.root != "" && p.root != c.root {
		return true
	}
	baseline, err := c.loadBaseline()
	if err != nil {
		return true
	}
	found, err := migrationPathInTrees(c.ctx, p.root, paths, baseline.trees...)
	if err != nil {
		// Only a positively verified unborn HEAD can exempt a failed tree read.
		return baseline.headOID != "" || !isUnbornMigrationRepository(c.ctx, p.root)
	}
	if found || c.ctx.Err() != nil {
		return true
	}
	// An exemption needs the same branch and commit used for the tag and
	// canonical-history decision, not a mixture across a checkout.
	return !baseline.sameHEAD(c.git) || c.ctx.Err() != nil
}

func (p MigrationTarget) isBaselineCommitted(ctx context.Context, paths []string, read migrationGitRead) bool {
	if p.err != nil || ctx.Err() != nil || len(paths) == 0 {
		return true
	}
	check := newMigrationBaselineCheckWithReader(ctx, p.root, read)
	defer check.Close()
	return check.isCommittedPaths(p, paths)
}

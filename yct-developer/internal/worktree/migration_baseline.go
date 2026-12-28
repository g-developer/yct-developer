package worktree

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/gitindex"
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

// isUnbornMigrationRepository verifies a valid branch target, no refs, and no HEAD reflog.
func isUnbornMigrationRepository(ctx context.Context, repoRoot string) bool {
	head, err := runMigrationGit(ctx, repoRoot, "symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		return false
	}
	ref := strings.TrimSuffix(head, "\n")
	if !strings.HasPrefix(ref, "refs/heads/") {
		return false
	}
	if _, err := runMigrationGit(ctx, repoRoot, "check-ref-format", ref); err != nil {
		return false
	}
	if _, err := runMigrationGit(ctx, repoRoot, "show-ref", "--head"); !gitNoMatch(err) {
		return false
	}
	_, err = runMigrationGit(ctx, repoRoot, "reflog", "exists", "HEAD")
	return gitNoMatch(err) && ctx.Err() == nil
}

type migrationBaseline struct {
	trees   []string
	headRef string
	headOID string
}

func migrationHEADRef(git func(...string) (string, error)) (string, error) {
	ref, err := git("symbolic-ref", "--quiet", "HEAD")
	if gitNoMatch(err) {
		return "", nil // Detached HEAD.
	}
	return strings.TrimSpace(ref), err
}

func (b migrationBaseline) sameHEAD(git func(...string) (string, error)) bool {
	if b.headOID == "" {
		return false // It was unborn; only the explicit unborn check can exempt it.
	}
	if !b.sameHEADTarget(git) {
		return false
	}
	ref, err := migrationHEADRef(git)
	return err == nil && ref == b.headRef
}

func (b migrationBaseline) sameHEADTarget(git func(...string) (string, error)) bool {
	if b.headRef == "" {
		oid, err := git("rev-parse", "--verify", "HEAD")
		return err == nil && strings.TrimSpace(oid) == b.headOID
	}
	refBefore, err := migrationHEADRef(git)
	if err != nil || refBefore != b.headRef {
		return false
	}
	out, err := git("show-ref", "--head", "--", b.headRef)
	if err != nil {
		return false
	}
	commits, err := parseMigrationRefCommits(out, 2)
	return err == nil && commits["HEAD"] == b.headOID && commits[b.headRef] == b.headOID
}

func isCanonicalMigrationBranch(headRef string) (string, bool, bool) {
	const localPrefix = "refs/heads/"
	branch, local := strings.CutPrefix(headRef, localPrefix)
	protected := !local || branch == "" || branch == "main" || branch == "master" || strings.HasPrefix(branch, "release/")
	return branch, local, protected
}

func appendDefaultCanonicalRefs(refs []string, originHead string) []string {
	for _, ref := range []string{"refs/remotes/origin/main", "refs/remotes/origin/master", "refs/heads/main", "refs/heads/master"} {
		if ref != originHead {
			refs = append(refs, ref)
		}
	}
	return refs
}

func migrationCanonicalRefs(git func(...string) (string, error), headRef string) (refs []string, originHead string, protectHEAD bool, err error) {
	branch, _, protectHEAD := isCanonicalMigrationBranch(headRef)
	const originHeadRef = "refs/remotes/origin/HEAD"
	rawOriginHead, err := git("symbolic-ref", "--quiet", originHeadRef)
	if err != nil && !gitNoMatch(err) {
		return nil, "", false, err
	}
	originHead = strings.TrimSpace(rawOriginHead)
	if originHead != "" {
		protectHEAD = protectHEAD || originHead == "refs/heads/"+branch || originHead == "refs/remotes/origin/"+branch
		refs = append(refs, originHead)
	}
	return appendDefaultCanonicalRefs(refs, originHead), originHead, protectHEAD, nil
}

func parseMigrationRefCommits(out string, capacity int) (map[string]string, error) {
	commits := make(map[string]string, capacity)
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		oid, ref, ok := strings.Cut(line, " ")
		if !ok || !GitTreeShaRe.MatchString(oid) || ref == "" {
			return nil, fmt.Errorf("unexpected Git reference listing for migration baselines")
		}
		commits[ref] = oid
	}
	return commits, nil
}

func migrationCollectBaselineTrees(git func(...string) (string, error), refs []string, commits map[string]string, head string, protectHEAD bool) ([]string, error) {
	var trees []string
	seenBases := make(map[string]bool, len(refs))
	for _, ref := range refs {
		base := commits[ref]
		if base == "" || seenBases[base] {
			continue
		}
		seenBases[base] = true
		trees = append(trees, base)
		if base == head {
			protectHEAD = true
			continue
		}
		common, err := git("merge-base", "--all", head, base)
		if gitNoMatch(err) {
			protectHEAD = true // No merge base does not invalidate the canonical tip.
			continue
		}
		if err != nil {
			return nil, err
		}
		forks := strings.Fields(common)
		if len(forks) == 0 {
			return nil, fmt.Errorf("Git returned no migration merge base")
		}
		protectHEAD = protectHEAD || slices.Contains(forks, head)
		trees = append(trees, forks...)
	}
	if len(trees) == 0 || protectHEAD {
		trees = append(trees, head)
	}
	return trees, nil
}

func shouldProtectMigrationHEAD(git func(...string) (string, error), head, originHead, originHeadCommit string, initial bool) (bool, error) {
	if initial || (originHead == "" && originHeadCommit != "") {
		return true, nil
	}
	tags, err := git("tag", "--points-at", head)
	if err != nil {
		return false, err
	}
	return tags != "", nil
}

func resolveConsistentHEADCommit(commits map[string]string, headRef string) (string, error) {
	head := commits["HEAD"]
	if head == "" {
		return "", fmt.Errorf("canonical migration references exist without a readable HEAD")
	}
	if headRef != "" && commits[headRef] != head {
		return "", fmt.Errorf("HEAD moved during migration baseline resolution")
	}
	return head, nil
}

func showMigrationBaselineRefs(git func(...string) (string, error), refs []string, headRef, originHead, originHeadRef string) (map[string]string, bool, error) {
	args := append([]string{"show-ref", "--head", "--"}, refs...)
	if headRef != "" && !slices.Contains(refs, headRef) {
		args = append(args, headRef)
	}
	if originHead == "" {
		// A missing origin/HEAD and a non-symbolic one share the same exit code.
		args = append(args, originHeadRef)
	}
	out, err := git(args...)
	if gitNoMatch(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	commits, err := parseMigrationRefCommits(out, len(refs)+2)
	return commits, false, err
}

// migrationBaselineTrees keeps canonical trees independent of HEAD protection.
// Use resolved commit IDs so subsequent tree reads do not follow moving refs.
func migrationBaselineTrees(git func(...string) (string, error)) (*migrationBaseline, error) {
	const originHeadRef = "refs/remotes/origin/HEAD"
	headRef, err := migrationHEADRef(git)
	if err != nil {
		return nil, err
	}
	refs, originHead, protectHEAD, err := migrationCanonicalRefs(git, headRef)
	if err != nil {
		return nil, err
	}
	commits, unborn, err := showMigrationBaselineRefs(git, refs, headRef, originHead, originHeadRef)
	if err != nil {
		return nil, err
	}
	if unborn {
		return &migrationBaseline{trees: []string{"HEAD"}}, nil // Potential first commit; verify on a failed HEAD tree read.
	}
	head, err := resolveConsistentHEADCommit(commits, headRef)
	if err != nil {
		return nil, err
	}
	protectHEAD, err = shouldProtectMigrationHEAD(git, head, originHead, commits[originHeadRef], protectHEAD)
	if err != nil {
		return nil, err
	}
	trees, err := migrationCollectBaselineTrees(git, refs, commits, head, protectHEAD)
	if err != nil {
		return nil, err
	}
	return &migrationBaseline{trees: trees, headRef: headRef, headOID: head}, nil
}

func migrationPathInTrees(ctx context.Context, repoRoot string, paths []string, trees ...string) (bool, error) {
	seen := make(map[string]bool, len(trees))
	unique := make([]string, 0, len(trees))
	for _, tree := range trees {
		if seen[tree] {
			continue
		}
		seen[tree] = true
		unique = append(unique, tree)
		// An absent path is a successful listing with no entry. A Git error
		// must not be mistaken for absence (as with cat-file -e).
		args := append([]string{"--literal-pathspecs", "ls-tree", "--full-tree", "-z", tree, "--"}, paths...)
		out, err := runMigrationGit(ctx, repoRoot, args...)
		if err != nil || out != "" {
			return out != "", err
		}
	}
	return migrationCaseAliasInTrees(ctx, repoRoot, paths, unique)
}

// runMigrationGit pins linked worktrees via --git-dir=.git / --work-tree=. and strips
// inherited GIT_* variables so hooks inspect the target repo root rather than caller context.
func runMigrationGit(ctx context.Context, root string, args ...string) (string, error) {
	cmd := gitindex.Command(ctx, root, "", append([]string{"--git-dir=.git", "--work-tree=."}, args...)...)
	cmd.Env = slices.DeleteFunc(cmd.Env, func(entry string) bool {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX",
			"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE",
			"GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
			"GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS":
			return true
		}
		return false
	})
	cmd.Env = append(cmd.Env, "GIT_NO_LAZY_FETCH=1")
	return readGitOutput(ctx, cmd, args)
}

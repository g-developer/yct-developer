package worktree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/gitindex"
)

// GitTreeShaRe validates both SHA-1 (40 hex chars) and SHA-256 (64 hex chars) Git tree hashes
// per RFC-001 v1.2.1 §4.2.1 GitTreeShaV2 and Spike S-5.
var GitTreeShaRe = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)

var ErrNotGitRepository = errors.New("not a Git repository")

// DirtyChange records one modified/untracked/deleted file in the working tree.
type DirtyChange struct {
	Status  string `json:"status"`
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
}

// ComputeWorktreeTreeSHA implements the RFC-001 v1.2.1 §4.2.1 / Spike S-5 temporary-index
// write-tree primitive. Stage the worktree in a copy of the index, excluding obligations.
func ComputeWorktreeTreeSHA(ctx context.Context, repoRoot string) (string, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", fmt.Errorf("worktree: empty repoRoot")
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("worktree: resolve repoRoot: %w", err)
	}

	treeOut, err := gitindex.WithCopy(ctx, absRoot, func(index string) (string, error) {
		if _, err := runGit(ctx, absRoot, index, "add", "-A", "--", ".", ":!.yct-dev/obligations"); err != nil {
			return "", err
		}
		return runGit(ctx, absRoot, index, "write-tree")
	})
	if err != nil {
		return "", fmt.Errorf("worktree: compute worktree tree: %w", err)
	}
	sha := strings.TrimSpace(treeOut)
	if !GitTreeShaRe.MatchString(sha) {
		return "", fmt.Errorf("worktree: invalid tree sha %q (expected 40-hex SHA-1 or 64-hex SHA-256)", sha)
	}
	return sha, nil
}

// ComputeStagedTreeSHA computes the tree SHA from a copy of the staged index for Git pre-commit.
// Unlike ComputeWorktreeTreeSHA, unstaged edits and untracked files are intentionally excluded.
func ComputeStagedTreeSHA(ctx context.Context, repoRoot string) (string, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", fmt.Errorf("worktree: empty repoRoot")
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("worktree: resolve repoRoot: %w", err)
	}
	treeOut, err := gitindex.WithCopy(ctx, absRoot, func(index string) (string, error) {
		return runGit(ctx, absRoot, index, "write-tree")
	})
	if err != nil {
		return "", fmt.Errorf("worktree: staged write-tree: %w", err)
	}
	sha := strings.TrimSpace(treeOut)
	if !GitTreeShaRe.MatchString(sha) {
		return "", fmt.Errorf("worktree: invalid staged tree sha %q", sha)
	}
	return sha, nil
}

// ReadStagedFile returns the exact bytes staged in the Git index for relPath (for partial-staging pre-commit audits).
func ReadStagedFile(ctx context.Context, repoRoot, relPath string) ([]byte, error) {
	return readGitBlob(ctx, repoRoot, ":", relPath)
}

// CommittedTreeSHA pins the checked-out commit for pre-push and CI review.
func CommittedTreeSHA(ctx context.Context, repoRoot string) (string, error) {
	return CommitTreeSHA(ctx, repoRoot, "HEAD")
}

func CommitTreeSHA(ctx context.Context, repoRoot, commit string) (string, error) {
	if commit != "HEAD" && !GitTreeShaRe.MatchString(commit) {
		return "", fmt.Errorf("invalid commit object id")
	}
	out, err := runGit(ctx, repoRoot, "", "rev-parse", "--verify", commit+"^{commit}^{tree}")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(out)
	if !GitTreeShaRe.MatchString(sha) {
		return "", fmt.Errorf("worktree: invalid committed tree sha %q", sha)
	}
	return sha, nil
}

// ListTreeFiles lists the immutable subject, including files absent from the worktree.
func ListTreeFiles(ctx context.Context, repoRoot, treeSHA string) ([]string, error) {
	if !GitTreeShaRe.MatchString(treeSHA) {
		return nil, fmt.Errorf("worktree: invalid tree sha %q", treeSHA)
	}
	out, err := runGit(ctx, repoRoot, "", "ls-tree", "-r", "-z", treeSHA)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, record := range strings.Split(out, "\x00") {
		meta, path, ok := strings.Cut(record, "\t")
		if ok && (strings.HasPrefix(meta, "100644 blob ") || strings.HasPrefix(meta, "100755 blob ")) {
			files = append(files, path)
		}
	}
	return files, nil
}

func isTreeMetadataFile(rel string) bool {
	base := filepath.Base(rel)
	inNodeModules := strings.HasPrefix(rel, "node_modules/") || strings.Contains(rel, "/node_modules/")
	return rel == ".gitattributes" || rel == ".yct-dev/policy.yaml" ||
		rel == "vendor/modules.txt" || strings.HasSuffix(rel, "/vendor/modules.txt") ||
		(inNodeModules && (base == "package.json" || base == ".package-lock.json")) ||
		base == "pyvenv.cfg" || base == "activate" || base == "python.exe"
}

func validateTreeMemberPath(rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(filepath.Separator)) ||
		clean == ".git" || strings.HasPrefix(clean, ".git"+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid tree member path %q", rel)
	}
	return clean, nil
}

// TreeClassificationRoot supplies the existing classifier with metadata from the audited tree.
// 所有成员已由树确认跟踪，不再套用工作树索引或未跟踪文件的忽略规则。
func TreeClassificationRoot(ctx context.Context, repoRoot, treeSHA string, files []string) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	root, err := os.MkdirTemp("", "yct-tree-review-*")
	if err != nil {
		return "", nil, err
	}
	removeRoot := func() error {
		if err := os.RemoveAll(root); err != nil {
			return fmt.Errorf("remove tree classification directory %s: %w", root, err)
		}
		return nil
	}
	cleanup := func() {
		if err := removeRoot(); err != nil {
			log.Print(err)
		}
	}
	fail := func(err error) (string, func(), error) {
		return "", nil, errors.Join(err, removeRoot())
	}
	for _, rel := range files {
		if err := copyTreeMemberForClassify(ctx, repoRoot, treeSHA, root, rel); err != nil {
			return fail(err)
		}
	}
	return root, cleanup, nil
}

func copyTreeMemberForClassify(ctx context.Context, repoRoot, treeSHA, dstRoot, rel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	clean, err := validateTreeMemberPath(rel)
	if err != nil {
		return err
	}
	full := filepath.Join(dstRoot, clean)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	if !isTreeMetadataFile(rel) {
		return nil
	}
	src, err := ReadTreeFile(ctx, repoRoot, treeSHA, rel)
	if err != nil {
		return err
	}
	return writeDurableTreeFile(full, src)
}

// ReadTreeFile reads the same immutable object whose SHA is reported by the gate.
func ReadTreeFile(ctx context.Context, repoRoot, treeSHA, relPath string) ([]byte, error) {
	if !GitTreeShaRe.MatchString(treeSHA) {
		return nil, fmt.Errorf("worktree: invalid tree sha %q", treeSHA)
	}
	return readGitBlob(ctx, repoRoot, treeSHA+":", relPath)
}

func readGitBlob(ctx context.Context, repoRoot, prefix, relPath string) ([]byte, error) {
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	cmd := gitindex.Command(ctx, repoRoot, "", "cat-file", "blob", prefix+rel)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = errors.Join(err, ctxErr)
		}
		return nil, fmt.Errorf("git cat-file %s%s: %w (%s)", prefix, rel, err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

// ListStagedFiles returns repository-relative paths currently staged in the Git index.
func ListStagedFiles(ctx context.Context, repoRoot string) ([]string, error) {
	out, err := runGit(ctx, repoRoot, "", "diff", "--cached", "--name-only", "-z")
	if err != nil {
		return nil, err
	}
	var files []string
	for _, rec := range strings.Split(out, "\x00") {
		rec = strings.TrimSpace(rec)
		if rec != "" {
			files = append(files, filepath.ToSlash(rec))
		}
	}
	sort.Strings(files)
	return files, nil
}

// ListWorktreeChanges runs a bounded `git status --porcelain -z` scan (RFC Table 4-1 & 4-3b: <=maxFiles, <=timeout).
// Returns changes, truncated flag, and error. Excludes .yct-dev/obligations.
func parsePorcelainChanges(out string, maxFiles int) ([]DirtyChange, bool) {
	if out == "" {
		return nil, false
	}
	tokens := strings.Split(out, "\x00")
	var changes []DirtyChange
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 4 {
			continue
		}
		status := tok[:2]
		pathA := filepath.ToSlash(tok[3:])
		oldPath := ""
		if isRenameOrCopyStatus(status) && i+1 < len(tokens) {
			i++
			oldPath = filepath.ToSlash(tokens[i])
		}
		if strings.HasPrefix(pathA, ".yct-dev/obligations") {
			continue
		}
		if len(changes) >= maxFiles {
			return changes, true
		}
		changes = append(changes, DirtyChange{Status: status, Path: pathA, OldPath: oldPath})
	}
	return changes, false
}

func isRenameOrCopyStatus(status string) bool {
	return status[0] == 'R' || status[0] == 'C' || status[1] == 'R' || status[1] == 'C'
}

func ListWorktreeChanges(ctx context.Context, repoRoot string, maxFiles int, timeout time.Duration) ([]DirtyChange, bool, error) {
	if maxFiles <= 0 {
		maxFiles = 50
	}
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := runGit(scanCtx, repoRoot, "", "status", "--porcelain=v1", "-z", "--untracked-files=all")
	if err != nil {
		return nil, false, err
	}
	changes, truncated := parsePorcelainChanges(out, maxFiles)
	return changes, truncated, nil
}

// IsCommittedPath reports whether relPath exists in HEAD (used to enforce NEG-09:
// only committed historical migrations are hard_blocked in S2, never brand-new uncommitted migrations).
func IsCommittedPath(ctx context.Context, repoRoot, relPath string) bool {
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	if rel == "" {
		return false
	}
	cmd := gitindex.Command(ctx, repoRoot, "", "cat-file", "-e", "HEAD:"+rel)
	return cmd.Run() == nil
}

func writeDurableTreeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wt-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		return errors.Join(err, tmp.Close(), os.Remove(tmpName))
	}
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(err, tmp.Close(), os.Remove(tmpName))
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close(), os.Remove(tmpName))
	}
	if err := tmp.Close(); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	return nil
}

func gitNoMatch(err error) bool {
	var exit *exec.ExitError
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
		errors.As(err, &exit) && exit.ExitCode() == 1 && len(exit.Stderr) == 0
}

func runGit(ctx context.Context, dir, index string, args ...string) (string, error) {
	return readGitOutput(ctx, gitindex.Command(ctx, dir, index, args...), args)
}

func readGitOutput(ctx context.Context, cmd *exec.Cmd, args []string) (string, error) {
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	stdout, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		var stderr string
		if errors.As(err, &exit) {
			stderr = strings.TrimSpace(string(exit.Stderr))
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = errors.Join(err, ctxErr)
		} else if strings.HasPrefix(stderr, "fatal: not a git repository (") {
			err = errors.Join(err, ErrNotGitRepository)
		}
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, stderr)
	}
	return string(stdout), nil
}

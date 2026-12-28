package worktree

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckLocalExcludeTarget is read-only. Existing entries require no write, even
// when Git uses shared metadata in a linked worktree.
func CheckLocalExcludeTarget(ctx context.Context, root, entry string) error {
	path, err := resolveExcludePath(ctx, root)
	if err != nil || path == "" {
		return err
	}
	if hasExcludeEntry(path, entry) {
		return nil
	}
	if err := checkExcludeReadError(path); err != nil {
		return err
	}
	return verifyPathWithinRoot(root, path, entry)
}

func resolveExcludePath(ctx context.Context, root string) (string, error) {
	out, err := runGit(ctx, root, "", "-C", root, "rev-parse", "--git-path", "info/exclude")
	if errors.Is(err, ErrNotGitRepository) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(out)
	if p == "" {
		return "", fmt.Errorf("Git returned an empty info/exclude path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	return p, nil
}

func hasExcludeEntry(path, entry string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == entry {
			return true
		}
	}
	return false
}

func checkExcludeReadError(path string) error {
	_, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func verifyPathWithinRoot(root, path, entry string) error {
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	ancestor := path
	for {
		resolved, e := filepath.EvalSymlinks(ancestor)
		if e == nil {
			tail, e := filepath.Rel(ancestor, path)
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(canonicalRoot, filepath.Join(resolved, tail))
			if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("Git info/exclude is shared or outside project: %s; add %s manually", path, entry)
			}
			return nil
		}
		if !os.IsNotExist(e) {
			return e
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return fmt.Errorf("cannot resolve Git exclude target %s", path)
		}
		ancestor = parent
	}
}

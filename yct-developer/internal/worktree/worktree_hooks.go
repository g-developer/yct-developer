package worktree

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/gitindex"
)

// HookManagerKind identifies the active Git hooks manager detected via `git rev-parse --git-path hooks`.
type HookManagerKind string

const (
	HookManagerNative        HookManagerKind = "native"
	HookManagerCoreHooksPath HookManagerKind = "core_hooks_path"
	HookManagerHuskyV9       HookManagerKind = "husky_v9"
	HookManagerLefthook      HookManagerKind = "lefthook"
	HookManagerWorktree      HookManagerKind = "worktree"
)

// ResolvedHooksDir describes the authoritative Git hooks path and manager metadata.
type ResolvedHooksDir struct {
	RepoRoot            string          `json:"repo_root"`
	HooksDir            string          `json:"hooks_dir"`     // absolute path returned by git rev-parse --git-path hooks
	HooksDirRaw         string          `json:"hooks_dir_raw"` // raw output of git rev-parse --git-path hooks
	CoreHooksPath       string          `json:"core_hooks_path,omitempty"`
	Manager             HookManagerKind `json:"manager"`
	EffectivePreCommit  string          `json:"effective_pre_commit"` // file that Git actually executes (or husky target)
	IsLinkedWorktree    bool            `json:"is_linked_worktree"`
	HasLefthookConfig   bool            `json:"has_lefthook_config,omitempty"`
	HasLefthookHookFile bool            `json:"has_lefthook_hook_file,omitempty"`
}

func detectWorktreeAndLefthook(absRoot, preCommitPath string) (isWorktree, hasCfg, hasHook bool, err error) {
	if info, sErr := os.Lstat(filepath.Join(absRoot, ".git")); sErr == nil && !info.IsDir() {
		isWorktree = true
	} else if sErr != nil && !os.IsNotExist(sErr) {
		return false, false, false, fmt.Errorf("inspect Git worktree: %w", sErr)
	}
	for _, name := range []string{"lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml"} {
		if _, sErr := os.Stat(filepath.Join(absRoot, name)); sErr == nil {
			hasCfg = true
			break
		} else if !os.IsNotExist(sErr) {
			return false, false, false, fmt.Errorf("inspect Lefthook configuration: %w", sErr)
		}
	}
	if rawPre, rErr := os.ReadFile(preCommitPath); rErr == nil {
		low := strings.ToLower(string(rawPre))
		hasHook = strings.Contains(low, "lefthook")
	} else if !os.IsNotExist(rErr) {
		return false, false, false, fmt.Errorf("inspect pre-commit hook: %w", rErr)
	}
	return isWorktree, hasCfg, hasHook, nil
}

func resolveHookManagerKind(coreHooksPath string, hasLefthook, isWorktree bool) HookManagerKind {
	normCore := strings.TrimSuffix(filepath.ToSlash(coreHooksPath), "/")
	if normCore == ".husky/_" || strings.HasSuffix(normCore, "/.husky/_") {
		return HookManagerHuskyV9
	}
	if hasLefthook {
		return HookManagerLefthook
	}
	if coreHooksPath != "" {
		return HookManagerCoreHooksPath
	}
	if isWorktree {
		return HookManagerWorktree
	}
	return HookManagerNative
}

// ResolveGitHooksPath dynamically resolves Git hooks directory using `git rev-parse --git-path hooks`
// per Spike S-5 & PM-20, detecting native Git, core.hooksPath, Husky v9, Lefthook, and linked worktrees.
func ResolveGitHooksPath(ctx context.Context, repoRoot string) (ResolvedHooksDir, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return ResolvedHooksDir{}, fmt.Errorf("resolve repository root: %w", err)
	}
	rawHooks, err := runGit(ctx, absRoot, "", "rev-parse", "--git-path", "hooks")
	if err != nil {
		return ResolvedHooksDir{}, fmt.Errorf("resolve git hooks path: %w", err)
	}
	rawHooks = strings.TrimSpace(rawHooks)
	if rawHooks == "" {
		return ResolvedHooksDir{}, errors.New("git returned an empty hooks path")
	}
	absHooks := rawHooks
	if !filepath.IsAbs(absHooks) {
		absHooks = filepath.Join(absRoot, rawHooks)
	}
	absHooks = filepath.Clean(absHooks)

	coreHooksPath, err := runGit(ctx, absRoot, "", "config", "--get", "core.hooksPath")
	if err != nil && !gitNoMatch(err) {
		return ResolvedHooksDir{}, fmt.Errorf("read core.hooksPath: %w", err)
	}
	coreHooksPath = strings.TrimSpace(coreHooksPath)
	preCommitPath := filepath.Join(absHooks, "pre-commit")
	isWorktree, hasLefthookCfg, hasLefthookHook, err := detectWorktreeAndLefthook(absRoot, preCommitPath)
	if err != nil {
		return ResolvedHooksDir{}, err
	}
	manager := resolveHookManagerKind(coreHooksPath, hasLefthookCfg || hasLefthookHook, isWorktree)
	effectivePreCommit := preCommitPath
	if manager == HookManagerHuskyV9 {
		effectivePreCommit = filepath.Join(filepath.Dir(absHooks), "pre-commit")
	}
	return ResolvedHooksDir{
		RepoRoot:            absRoot,
		HooksDir:            absHooks,
		HooksDirRaw:         rawHooks,
		CoreHooksPath:       coreHooksPath,
		Manager:             manager,
		EffectivePreCommit:  effectivePreCommit,
		IsLinkedWorktree:    isWorktree,
		HasLefthookConfig:   hasLefthookCfg,
		HasLefthookHookFile: hasLefthookHook,
	}, nil
}

// CheckGitIgnored reports whether relPath is ignored by Git (`git check-ignore -q`).
func CheckGitIgnored(ctx context.Context, repoRoot, relPath string) bool {
	cmd := gitindex.Command(ctx, repoRoot, "", "check-ignore", "-q", "--", relPath)
	return cmd.Run() == nil
}

func hasGitRepositoryRoot(ctx context.Context, repoRoot string) (bool, error) {
	_, err := runGit(ctx, repoRoot, "", "rev-parse", "--git-dir")
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrNotGitRepository) {
		return false, nil
	}
	return false, err
}

func resolveGitInfoExcludePath(ctx context.Context, repoRoot string) (string, error) {
	out, err := runGit(ctx, repoRoot, "", "rev-parse", "--git-path", "info/exclude")
	if err != nil {
		return "", fmt.Errorf("resolve git info/exclude: %w", err)
	}
	excludePath := strings.TrimSpace(out)
	if excludePath == "" {
		return "", errors.New("git returned an empty info/exclude path")
	}
	if !filepath.IsAbs(excludePath) {
		excludePath = filepath.Join(repoRoot, excludePath)
	}
	return excludePath, nil
}

func writeAtomicExcludeFile(excludePath string, data []byte) error {
	dir := filepath.Dir(excludePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create Git exclude directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".yct-exclude-*")
	if err != nil {
		return fmt.Errorf("create temp Git exclude file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	_, writeErr := tmp.Write(data)
	syncErr := tmp.Sync()
	chmodErr := tmp.Chmod(0o644)
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, chmodErr, closeErr); err != nil {
		return fmt.Errorf("write temp Git exclude file %s: %w", excludePath, err)
	}
	if err := os.Rename(tmpPath, excludePath); err != nil {
		return fmt.Errorf("rename Git exclude file %s: %w", excludePath, err)
	}
	cleanup = false
	return nil
}

// EnsureGitInfoExclude ensures relPath is excluded via `.git/info/exclude` (never modifying team `.gitignore`).
func EnsureGitInfoExclude(ctx context.Context, repoRoot, relPath string) (bool, error) {
	inRepo, err := hasGitRepositoryRoot(ctx, repoRoot)
	if err != nil || !inRepo {
		return false, err
	}
	excludePath, err := resolveGitInfoExcludePath(ctx, repoRoot)
	if err != nil {
		return false, err
	}
	existing, err := os.ReadFile(excludePath)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read Git exclude file %s: %w", excludePath, err)
	}
	entry := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(relPath), "./"))
	if hasExcludeLine(existing, entry) {
		return false, nil
	}
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		entry = "\n" + entry
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	updated := make([]byte, 0, len(existing)+len(entry)+1)
	updated = append(updated, existing...)
	updated = append(updated, entry...)
	updated = append(updated, '\n')
	if err := writeAtomicExcludeFile(excludePath, updated); err != nil {
		return false, err
	}
	return true, nil
}

func hasExcludeLine(existing []byte, entry string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(string(existing), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == entry {
			return true
		}
	}
	return false
}

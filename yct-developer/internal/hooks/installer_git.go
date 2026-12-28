package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

func buildGitManagedBlock(snapshotArgs ...string) string {
	snapshot := firstSnapshotArg(snapshotArgs)
	command := `yct-developer event --host git --event pre-commit --root "$(GIT_OPTIONAL_LOCKS=0 git --no-optional-locks rev-parse --show-toplevel)"`
	if strings.TrimSpace(snapshot) != "" {
		command += " --snapshot " + shellQuote(snapshot)
	}
	return strings.Join([]string{
		GitManagedBlockStart,
		command,
		`yct_rc=$?`,
		`if [ "$yct_rc" -ne 0 ]; then`,
		`  exit "$yct_rc"`,
		`fi`,
		GitManagedBlockEnd,
	}, "\n") + "\n"
}

func gitManagedRange(content string) (int, int, error) {
	start, end := strings.Index(content, GitManagedBlockStart), strings.Index(content, GitManagedBlockEnd)
	if start < 0 && end < 0 {
		return -1, -1, nil
	}
	if start < 0 || end < start || strings.Count(content, GitManagedBlockStart) != 1 || strings.Count(content, GitManagedBlockEnd) != 1 {
		return 0, 0, fmt.Errorf("incomplete, reversed or duplicate Git managed markers; preserve third-party text and merge the managed block manually")
	}
	return start, end + len(GitManagedBlockEnd), nil
}

func stripGitManagedBlock(content string) (string, bool) {
	startIdx, absEnd, err := gitManagedRange(content)
	if err != nil || startIdx < 0 {
		return content, false
	}
	if absEnd < len(content) && content[absEnd] == '\n' {
		absEnd++
	}
	return content[:startIdx] + content[absEnd:], true
}

func applyGit(ctx context.Context, opts Options) (HostActionResult, error) {
	resolved, err := worktree.ResolveGitHooksPath(ctx, opts.RepoRoot)
	if err != nil {
		return HostActionResult{}, err
	}
	if err := validateProjectHookTarget(opts.RepoRoot, resolved.EffectivePreCommit); err != nil {
		return HostActionResult{}, err
	}
	if resolved.Manager == worktree.HookManagerLefthook {
		return applyLefthookGit(opts, resolved)
	}
	return applyNativePreCommitGit(opts, resolved)
}

func applyLefthookGit(opts Options, resolved worktree.ResolvedHooksDir) (HostActionResult, error) {
	if !opts.Trust.AllowLefthookLocal {
		eff := false
		return HostActionResult{
			Host: "git", TargetPath: resolved.EffectivePreCommit, Action: "refused",
			GitHookEffective: &eff, GitHookManager: string(resolved.Manager),
			Detail: "lefthook detected; refusing blind write to .git/hooks/pre-commit (git_hook_effective=false)",
		}, nil
	}
	lhTarget := filepath.Join(opts.RepoRoot, "lefthook-local.yml")
	if err := validateProjectHookTarget(opts.RepoRoot, lhTarget); err != nil {
		return HostActionResult{}, err
	}
	existing, exists, beforeSHA, err := readFileAndSHA(lhTarget)
	if err != nil {
		return HostActionResult{}, err
	}
	if exists && string(existing) != lefthookLocalContent {
		eff := false
		return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "refused", GitHookEffective: &eff, GitHookManager: string(resolved.Manager), Detail: "lefthook-local.yml is not an exact managed file; preserved without changes"}, nil
	}
	if opts.isUninstall() {
		return uninstallLefthookGit(opts, lhTarget, resolved.Manager, existing, exists, beforeSHA)
	}
	if opts.isDryRun() {
		return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "dry_run", SanitizedDiff: "+++ " + lhTarget + "\n" + lefthookLocalContent}, nil
	}
	bak, err := writeWithDriftLockAndBackup(lhTarget, exists, existing, beforeSHA, []byte(lefthookLocalContent), opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	eff := true
	return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "installed", BackupPath: bak, GitHookEffective: &eff, GitHookManager: string(resolved.Manager)}, nil
}

func uninstallLefthookGit(opts Options, lhTarget string, manager worktree.HookManagerKind, existing []byte, exists bool, beforeSHA string) (HostActionResult, error) {
	if !exists {
		eff := false
		return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "skipped", GitHookEffective: &eff, GitHookManager: string(manager)}, nil
	}
	if opts.isDryRun() {
		return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "dry_run", SanitizedDiff: "--- " + lhTarget + "\n- (remove yct-developer lefthook-local.yml)\n"}, nil
	}
	if _, err := writeWithDriftLockAndBackup(lhTarget, exists, existing, beforeSHA, nil, opts.BeforeWriteHook); err != nil {
		return HostActionResult{}, err
	}
	eff := false
	return HostActionResult{Host: "git", TargetPath: lhTarget, Action: "uninstalled", GitHookEffective: &eff, GitHookManager: string(manager)}, nil
}

func applyNativePreCommitGit(opts Options, resolved worktree.ResolvedHooksDir) (HostActionResult, error) {
	target := resolved.EffectivePreCommit
	existing, exists, beforeSHA, err := readFileAndSHA(target)
	if err != nil {
		return HostActionResult{}, err
	}
	if _, _, err := gitManagedRange(string(existing)); err != nil {
		return HostActionResult{Host: "git", TargetPath: target, Action: "refused", GitHookManager: string(resolved.Manager), Detail: err.Error()}, err
	}
	if opts.isUninstall() {
		return uninstallNativePreCommitGit(opts, target, resolved.Manager, existing, exists, beforeSHA)
	}
	baseContent, _ := stripGitManagedBlock(string(existing))
	if strings.TrimSpace(baseContent) == "" {
		baseContent = "#!/usr/bin/env sh\nset -e\n"
	} else if !strings.HasSuffix(baseContent, "\n") {
		baseContent += "\n"
	}
	block := buildGitManagedBlock(opts.SnapshotPath)
	diff := fmt.Sprintf("+++ %s [managed block]\n%s", target, block)
	if opts.isDryRun() {
		eff := true
		return HostActionResult{Host: "git", TargetPath: target, Action: "dry_run", SanitizedDiff: diff, GitHookEffective: &eff, GitHookManager: string(resolved.Manager)}, nil
	}
	bak, err := writeExecutableWithDriftLockAndBackup(target, exists, existing, beforeSHA, []byte(baseContent+"\n"+block), opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	eff := true
	return HostActionResult{Host: "git", TargetPath: target, Action: "installed", BackupPath: bak, SanitizedDiff: diff, GitHookEffective: &eff, GitHookManager: string(resolved.Manager)}, nil
}

func uninstallNativePreCommitGit(opts Options, target string, manager worktree.HookManagerKind, existing []byte, exists bool, beforeSHA string) (HostActionResult, error) {
	stripped, had := stripGitManagedBlock(string(existing))
	if !had {
		eff := false
		return HostActionResult{Host: "git", TargetPath: target, Action: "skipped", GitHookEffective: &eff, GitHookManager: string(manager)}, nil
	}
	diff := fmt.Sprintf("--- %s\n- (removed yct-developer managed block)\n", target)
	if opts.isDryRun() {
		return HostActionResult{Host: "git", TargetPath: target, Action: "dry_run", SanitizedDiff: diff, GitHookManager: string(manager)}, nil
	}
	bak, err := writeExecutableWithDriftLockAndBackup(target, exists, existing, beforeSHA, []byte(stripped), opts.BeforeWriteHook)
	if err != nil {
		return HostActionResult{}, err
	}
	eff := false
	return HostActionResult{Host: "git", TargetPath: target, Action: "uninstalled", BackupPath: bak, GitHookEffective: &eff, GitHookManager: string(manager)}, nil
}

func checkClaudeWorkspaceTrust(repoRoot, overridePath string) (bool, string) {
	if strings.TrimSpace(os.Getenv("CLAUDE_CODE_IGNORE_PERSISTED_TRUST")) == "1" {
		return false, "CLAUDE_CODE_IGNORE_PERSISTED_TRUST=1"
	}
	cfgPath := strings.TrimSpace(overridePath)
	if cfgPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return false, "cannot resolve home dir"
		}
		cfgPath = filepath.Join(home, ".claude.json")
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, "claude user config absent or unreadable"
	}
	var partial struct {
		Projects map[string]struct {
			HasTrustDialogAccepted bool `json:"hasTrustDialogAccepted"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &partial); err != nil {
		return false, "failed to parse projects trust map"
	}
	if len(partial.Projects) == 0 {
		return false, "no trusted projects recorded"
	}
	return hasAcceptedTrustAncestor(repoRoot, partial.Projects)
}

func hasAcceptedTrustAncestor(repoRoot string, projects map[string]struct {
	HasTrustDialogAccepted bool `json:"hasTrustDialogAccepted"`
}) (bool, string) {
	candidates := []string{filepath.Clean(repoRoot)}
	if eval, err := filepath.EvalSymlinks(repoRoot); err == nil && filepath.Clean(eval) != candidates[0] {
		candidates = append(candidates, filepath.Clean(eval))
	}
	for _, start := range candidates {
		for cur := start; ; {
			if proj, ok := projects[cur]; ok && proj.HasTrustDialogAccepted {
				return true, "hasTrustDialogAccepted=true"
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	return false, "project not trusted in ~/.claude.json"
}

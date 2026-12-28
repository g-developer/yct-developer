package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// RuntimeStateDir returns an out-of-repository cache directory for ephemeral runtime
// state (saved Pre-Flight plans, session dedup & scope caches) scoped to repoRoot.
// Keeping runtime state outside <repoRoot>/.yct-dev/ avoids polluting `git status`.
//
// Resolution order:
//  1. YCT_DEV_STATE_DIR env var (if non-empty): <YCT_DEV_STATE_DIR>/repos/<repo-hash>
//  2. XDG_CACHE_HOME env var (if non-empty): <XDG_CACHE_HOME>/yct-developer/repos/<repo-hash>
//  3. ~/.cache/yct-developer/repos/<repo-hash> (via os.UserHomeDir)
//  4. <os.TempDir()>/yct-developer-cache/repos/<repo-hash>
func RuntimeStateDir(repoRoot string) string {
	canon := canonicalRepoRoot(repoRoot)
	sum := sha256.Sum256([]byte(canon))
	repoKey := hex.EncodeToString(sum[:8])

	if custom := strings.TrimSpace(os.Getenv("YCT_DEV_STATE_DIR")); custom != "" {
		return filepath.Join(custom, "repos", repoKey)
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "yct-developer", "repos", repoKey)
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".cache", "yct-developer", "repos", repoKey)
	}
	return filepath.Join(os.TempDir(), "yct-developer-cache", "repos", repoKey)
}

func canonicalRepoRoot(repoRoot string) string {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		trimmed = "."
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		abs = filepath.Clean(trimmed)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

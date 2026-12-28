//go:build !linux

package worktree

func migrationCasefoldFlag(string) (fold, comparable bool, err error) {
	return false, true, nil // No Linux per-directory casefold flag.
}

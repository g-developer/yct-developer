//go:build !darwin

package worktree

func migrationNativeCaseMode(string) (migrationCaseMode, error) {
	return migrationCaseUnknown, nil // Use the portable probe with any OS casefold flag.
}

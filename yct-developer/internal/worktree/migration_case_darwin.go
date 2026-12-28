package worktree

import (
	"errors"
	"syscall"
)

func migrationNativeCaseMode(dir string) (migrationCaseMode, error) {
	const pcCaseSensitive = 11 // _PC_CASE_SENSITIVE in Darwin sys/unistd.h
	mode, err := syscall.Pathconf(dir, pcCaseSensitive)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return migrationCaseUnknown, nil
	}
	if err != nil {
		return migrationCaseUnknown, err
	}
	switch mode {
	case 0:
		return migrationCaseFolding, nil
	case 1:
		return migrationCaseSensitive, nil
	default:
		return migrationCaseUnknown, nil
	}
}

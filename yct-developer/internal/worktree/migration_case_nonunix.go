//go:build !unix

package worktree

import "os"

func sameMigrationDevice(os.FileInfo, os.FileInfo) bool { return false }

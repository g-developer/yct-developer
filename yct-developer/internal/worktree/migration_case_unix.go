//go:build unix

package worktree

import (
	"os"
	"syscall"
)

func sameMigrationDevice(a, b os.FileInfo) bool {
	as, aOK := a.Sys().(*syscall.Stat_t)
	bs, bOK := b.Sys().(*syscall.Stat_t)
	return aOK && bOK && as.Dev == bs.Dev
}

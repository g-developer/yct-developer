//go:build darwin

package state

import (
	"os"
	"syscall"
)

const darwinFBarrierFsync = 85

// 按 RFC-001 v1.2.1 §4.3.3 同步会话文件，避免 Darwin File.Sync 的 F_FULLFSYNC 开销。
// 写屏障不等于全介质刷新；不支持屏障时仅回退到 fsync。
func SyncSessionFile(f *os.File) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var syncErr error
	if err := conn.Control(func(fd uintptr) {
		for {
			_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, darwinFBarrierFsync, 0)
			if errno == syscall.EINTR {
				continue
			}
			if errno == 0 {
				return
			}
			if errno != syscall.ENOTSUP && errno != syscall.EINVAL && errno != syscall.ENOSYS {
				syncErr = errno
				return
			}
			for {
				syncErr = syscall.Fsync(int(fd))
				if syncErr != syscall.EINTR {
					return
				}
			}
		}
	}); err != nil {
		return err
	}
	return syncErr
}

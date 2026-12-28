package worktree

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func migrationCasefoldFlag(dir string) (fold, comparable bool, err error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	flags, err := unix.IoctlGetInt(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	return linuxMigrationCasefold(flags, err, func() (uint32, error) {
		var fs unix.Statfs_t
		err := unix.Fstatfs(int(f.Fd()), &fs)
		return uint32(fs.Type), err
	})
}

func linuxMigrationCasefold(flags int, flagErr error, fsType func() (uint32, error)) (fold, comparable bool, err error) {
	const fsCasefold = 0x40000000 // FS_CASEFOLD_FL in Linux uapi/linux/fs.h
	if flagErr == nil {
		return flags&fsCasefold != 0, true, nil
	}
	if !errors.Is(flagErr, unix.ENOTTY) && !errors.Is(flagErr, unix.EOPNOTSUPP) && !errors.Is(flagErr, unix.ENOSYS) && !errors.Is(flagErr, unix.EINVAL) {
		return false, false, flagErr
	}
	kind, err := fsType()
	if err != nil {
		return false, false, err
	}
	switch kind {
	case unix.TMPFS_MAGIC, unix.RAMFS_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC:
		// Without a directory flag on these local filesystems, an ancestor
		// on the same device can provide a case witness.
		return false, true, nil
	default:
		// Overlay, FUSE and remote servers can delegate name lookup to a
		// different policy per directory. A mount type alone cannot prove it.
		return false, false, nil
	}
}

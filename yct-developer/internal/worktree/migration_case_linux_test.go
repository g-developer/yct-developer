package worktree

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxMigrationCasefoldEvidence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		flags      int
		flagErr    error
		kind       uint32
		statErr    error
		fold       bool
		comparable bool
		wantErr    error
	}{
		{name: "native_casefold", flags: 0x40000000, fold: true, comparable: true},
		{name: "native_nonfolding", comparable: true},
		{name: "tmpfs_without_ioctl", flagErr: unix.ENOTTY, kind: unix.TMPFS_MAGIC, comparable: true},
		{name: "ramfs_without_ioctl", flagErr: unix.ENOSYS, kind: unix.RAMFS_MAGIC, comparable: true},
		{name: "btrfs_without_ioctl", flagErr: unix.EOPNOTSUPP, kind: unix.BTRFS_SUPER_MAGIC, comparable: true},
		{name: "xfs_without_ioctl", flagErr: unix.EINVAL, kind: unix.XFS_SUPER_MAGIC, comparable: true},
		{name: "overlay_is_unproven", flagErr: unix.ENOTTY, kind: unix.OVERLAYFS_SUPER_MAGIC},
		{name: "fuse_is_unproven", flagErr: unix.ENOTTY, kind: unix.FUSE_SUPER_MAGIC},
		{name: "nfs_is_unproven", flagErr: unix.ENOTTY, kind: unix.NFS_SUPER_MAGIC},
		{name: "statfs_failure", flagErr: unix.ENOTTY, statErr: unix.EIO, wantErr: unix.EIO},
		{name: "ioctl_failure", flagErr: unix.EACCES, wantErr: unix.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fold, comparable, err := linuxMigrationCasefold(tc.flags, tc.flagErr, func() (uint32, error) {
				if tc.flagErr == nil || tc.flagErr == unix.EACCES {
					t.Fatal("unexpected filesystem type lookup")
				}
				return tc.kind, tc.statErr
			})
			if fold != tc.fold || comparable != tc.comparable || !errors.Is(err, tc.wantErr) {
				t.Fatalf("fold=%t comparable=%t err=%v; want %t %t %v", fold, comparable, err, tc.fold, tc.comparable, tc.wantErr)
			}
		})
	}
}

//go:build !darwin

package state

import "os"

func SyncSessionFile(f *os.File) error {
	return f.Sync()
}

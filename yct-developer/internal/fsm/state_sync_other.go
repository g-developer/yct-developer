//go:build !darwin

package fsm

import "os"

func syncSessionFile(f *os.File) error {
	return f.Sync()
}

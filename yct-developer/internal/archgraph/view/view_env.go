package view

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// GoEnvSource is an in-memory proof for the scoped read and its later recheck.
type GoEnvSource struct {
	path    string
	present bool
	sum     [sha256.Size]byte
}

func wrapGoEnvError(ctx context.Context, err error) (GoEnvSource, error) {
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return GoEnvSource{}, NewVerificationError("go_env_source", err)
}

func ReadGoEnvSource(ctx context.Context, path string) (GoEnvSource, error) {
	if err := ctx.Err(); err != nil {
		return wrapGoEnvError(ctx, err)
	}
	if path == "off" {
		return GoEnvSource{path: path}, nil
	}
	unavailable := fmt.Errorf("cannot verify Go environment file")
	if !filepath.IsAbs(path) {
		return wrapGoEnvError(ctx, unavailable)
	}
	before, err := os.Lstat(path)
	if os.IsNotExist(err) && ctx.Err() == nil {
		return GoEnvSource{path: path}, nil
	}
	if err != nil || !before.Mode().IsRegular() {
		return wrapGoEnvError(ctx, unavailable)
	}
	raw, err := readVerifiedGoEnvBytes(path, before)
	if err != nil {
		return wrapGoEnvError(ctx, unavailable)
	}
	sum := sha256.Sum256(raw)
	if err := ctx.Err(); err != nil {
		return wrapGoEnvError(ctx, err)
	}
	return GoEnvSource{path: path, present: true, sum: sum}, nil
}

func readVerifiedGoEnvBytes(path string, before os.FileInfo) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("cannot verify Go environment file")
	}
	const maxSize = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return nil, fmt.Errorf("cannot verify Go environment file")
	}
	if err := verifyGoEnvStatUnchanged(path, opened, len(raw)); err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyGoEnvStatUnchanged(path string, opened os.FileInfo, n int) error {
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, after) || opened.Size() != int64(n) ||
		opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) {
		return fmt.Errorf("cannot verify Go environment file")
	}
	return nil
}

// Path returns the resolved GOENV file path (or "off") captured for this environment proof.
func (s GoEnvSource) Path() string { return s.path }

func (s GoEnvSource) RequireSame(current GoEnvSource) error {
	if s != current {
		return NewVerificationError("go_env_source", fmt.Errorf("Go environment file changed"))
	}
	return nil
}

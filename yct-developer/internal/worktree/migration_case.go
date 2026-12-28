package worktree

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

type migrationCaseMode uint8

const (
	migrationCaseUnknown migrationCaseMode = iota
	migrationCaseSensitive
	migrationCaseFolding
)

func migrationDirectoryCase(ctx context.Context, root, dir string) (migrationCaseMode, error) {
	// A missing parent inherits the existing directory's name lookup. Never
	// climb above the worktree, even if the checkout disappears mid-probe.
	for {
		if err := ctx.Err(); err != nil {
			return migrationCaseUnknown, err
		}
		info, err := os.Stat(dir)
		if err == nil {
			if !info.IsDir() {
				return migrationCaseUnknown, fmt.Errorf("migration path parent is not a directory: %q", dir)
			}
			if mode, err := migrationNativeCaseMode(dir); mode != migrationCaseUnknown || err != nil {
				return mode, err
			}
			return migrationPortableCaseMode(ctx, root, dir, migrationCasefoldFlag)
		}
		if !os.IsNotExist(err) || dir == root || dir == filepath.Dir(dir) {
			return migrationCaseUnknown, err
		}
		dir = filepath.Dir(dir)
	}
}

// The portable probe uses a real directory entry, not core.ignorecase. For an
// empty directory a witness may be borrowed only on the same device, and only
// if neither directory has an independent casefold policy.
func migrationPortableCaseMode(ctx context.Context, root, dir string, probe func(string) (fold, comparable bool, err error)) (migrationCaseMode, error) {
	root, dir = filepath.Clean(root), filepath.Clean(dir)
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return migrationCaseUnknown, fmt.Errorf("case probe outside worktree: %q", dir)
	}
	origin, err := os.Stat(dir)
	if err != nil {
		return migrationCaseUnknown, err
	}
	for current := dir; ; current = filepath.Dir(current) {
		if err := ctx.Err(); err != nil {
			return migrationCaseUnknown, err
		}
		if current != dir {
			info, err := os.Stat(current)
			if err != nil || !sameMigrationDevice(origin, info) {
				return migrationCaseUnknown, err
			}
		}
		fold, comparable, err := probe(current)
		if err != nil {
			return migrationCaseUnknown, err
		}
		if current != dir && (fold || !comparable) {
			return migrationCaseUnknown, nil
		}
		if fold {
			return migrationCaseFolding, nil
		}
		mode, err := migrationCaseWitness(ctx, current)
		if mode != migrationCaseUnknown || err != nil || !comparable || current == root {
			return mode, err
		}
	}
}

func migrationCaseWitness(ctx context.Context, dir string) (migrationCaseMode, error) {
	f, err := os.Open(dir)
	if err != nil {
		return migrationCaseUnknown, err
	}
	defer f.Close()
	const limit = 32
	names, err := f.Readdirnames(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return migrationCaseUnknown, err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return migrationCaseUnknown, err
		}
		variant := alternateMigrationCase(name)
		if variant == name {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return migrationCaseUnknown, err
		}
		other, err := os.Lstat(filepath.Join(dir, variant))
		if os.IsNotExist(err) {
			return migrationCaseSensitive, nil
		}
		if err != nil {
			return migrationCaseUnknown, err
		}
		if !os.SameFile(info, other) || slices.Contains(names, variant) {
			return migrationCaseSensitive, nil
		}
		if len(names) < limit {
			// The alternate spelling resolved, but is not a separate entry.
			return migrationCaseFolding, nil
		}
	}
	return migrationCaseUnknown, nil
}

func alternateMigrationCase(name string) string {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
			return name[:i] + string(c^0x20) + name[i+1:]
		}
	}
	return name
}

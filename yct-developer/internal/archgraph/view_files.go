package archgraph

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"golang.org/x/mod/modfile"
)

func readViewSource(ctx context.Context, repo, name string) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	resolved, raw, err := crosslang.ReadWorkspaceFile(repo, name)
	if err != nil {
		return nil, err
	}
	if resolved != name {
		return nil, fmt.Errorf("Go view input resolved to another file: %s", name)
	}
	if ctx != nil {
		return raw, ctx.Err()
	}
	return raw, nil
}

func captureViewFiles(ctx context.Context, repo, module, dir string) (map[string]string, error) {
	modPath, mod, err := parseAndValidateGoMod(ctx, repo, module)
	if err != nil {
		return nil, err
	}
	files, err := walkViewDirectory(ctx, repo, dir)
	if err != nil {
		return nil, err
	}
	if files[modPath] != digest(mod) {
		return nil, fmt.Errorf("go.mod changed during capture")
	}
	if module != "." {
		if err := captureRootWorkspaceFiles(ctx, repo, files); err != nil {
			return nil, err
		}
	}
	return files, ctx.Err()
}

func parseAndValidateGoMod(ctx context.Context, repo, module string) (string, []byte, error) {
	modPath := filepath.ToSlash(filepath.Join(module, "go.mod"))
	mod, err := readViewSource(ctx, repo, modPath)
	if err != nil {
		return "", nil, fmt.Errorf("read regular Go module %s: %w", modPath, err)
	}
	parsed, err := modfile.Parse(modPath, mod, nil)
	if err != nil {
		return "", nil, err
	}
	for _, replacement := range parsed.Replace {
		if replacement.New.Version == "" {
			return "", nil, fmt.Errorf("local module replacement %s is outside the supported Go view", replacement.Old.Path)
		}
	}
	return modPath, mod, nil
}

func walkViewDirectory(ctx context.Context, repo, dir string) (map[string]string, error) {
	files := make(map[string]string)
	err := filepath.WalkDir(dir, func(full string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		base := entry.Name()
		if entry.IsDir() {
			return visitViewDir(dir, full, base)
		}
		if !shouldIncludeViewFile(dir, full, base) {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("non-regular Go view input %s", full)
		}
		rel, err := filepath.Rel(repo, full)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = digest(raw)
		return ctx.Err()
	})
	return files, err
}

func visitViewDir(dir, full, base string) error {
	if full == dir {
		return nil
	}
	if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") || base == "testdata" {
		return filepath.SkipDir
	}
	if _, err := os.Lstat(filepath.Join(full, "go.mod")); err == nil {
		return filepath.SkipDir
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func shouldIncludeViewFile(dir, full, base string) bool {
	if full == filepath.Join(dir, "go.mod") || full == filepath.Join(dir, "go.sum") ||
		base == ".gitattributes" || base == ".gitignore" || full == filepath.Join(dir, "vendor", "modules.txt") {
		return true
	}
	return strings.HasSuffix(base, ".go") && !strings.HasSuffix(base, "_test.go") &&
		!strings.HasPrefix(base, ".") && !strings.HasPrefix(base, "_")
}

func captureRootWorkspaceFiles(ctx context.Context, repo string, files map[string]string) error {
	for _, name := range []string{".gitattributes", ".gitignore", "vendor/modules.txt"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(repo, name)); err == nil {
			raw, err := readViewSource(ctx, repo, name)
			if err != nil {
				return fmt.Errorf("read workspace attributes input: %w", err)
			}
			files[name] = digest(raw)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

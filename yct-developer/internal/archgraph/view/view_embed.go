package view

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"golang.org/x/tools/go/packages"
)

const (
	maxEmbeddedFileBytes  = 16 << 20
	maxEmbeddedTotalBytes = 64 << 20
)

func CollectEmbeddedFiles(ctx context.Context, root string, ws *analyzer.GoWorkspace) (map[string]string, error) {
	files := make(map[string]string)
	var total int64
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, NewVerificationError("go_embed_input", err)
	}
	if ws == nil {
		return files, nil
	}
	for _, pkg := range ws.Packages {
		if err := collectPackageEmbeddedFiles(ctx, canonical, pkg, files, &total); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func collectPackageEmbeddedFiles(ctx context.Context, root string, pkg *packages.Package, files map[string]string, total *int64) error {
	if pkg == nil {
		return nil
	}
	for _, full := range pkg.EmbedFiles {
		rel, sum, err := readEmbeddedFile(ctx, root, full, total)
		if err != nil {
			return err
		}
		files[rel] = sum
	}
	return nil
}

func readEmbeddedFile(ctx context.Context, root, full string, total *int64) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", NewVerificationError("go_embed_input", err)
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || !LocalPath(filepath.ToSlash(rel)) {
		return "", "", NewVerificationError("go_embed_input", fmt.Errorf("embedded file escapes Go view: %s", full))
	}
	rel = filepath.ToSlash(rel)
	raw, err := readVerifiedEmbeddedBytes(real, rel, total)
	if err != nil {
		return "", "", err
	}
	return rel, Digest(raw), nil
}

func readVerifiedEmbeddedBytes(real, rel string, total *int64) ([]byte, error) {
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return nil, NewVerificationError("go_embed_input", fmt.Errorf("embedded input is not a regular file: %s", rel))
	}
	if info.Size() > maxEmbeddedFileBytes || (total != nil && *total+info.Size() > maxEmbeddedTotalBytes) {
		return nil, NewVerificationError("go_embed_input", fmt.Errorf("embedded inputs exceed the bounded Go view: %s", rel))
	}
	raw, err := readBoundedRegularFile(real, maxEmbeddedFileBytes)
	if err != nil {
		return nil, NewVerificationError("go_embed_input", err)
	}
	if int64(len(raw)) > maxEmbeddedFileBytes {
		return nil, NewVerificationError("go_embed_input", fmt.Errorf("embedded input exceeds %d bytes: %s", maxEmbeddedFileBytes, rel))
	}
	if total != nil {
		*total += int64(len(raw))
	}
	return raw, nil
}

func VerifyEmbeddedFiles(ctx context.Context, view GoView) error {
	for rel, expected := range view.EmbeddedFiles {
		if err := verifyEmbeddedFile(ctx, view, rel, expected); err != nil {
			return err
		}
	}
	return nil
}

func verifyEmbeddedFile(ctx context.Context, view GoView, rel, expected string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !LocalPath(rel) || expected == "" {
		return NewVerificationError("go_embed_input", fmt.Errorf("invalid embedded view entry: %s", rel))
	}
	real, err := filepath.EvalSymlinks(filepath.Join(view.Root, filepath.FromSlash(rel)))
	if err != nil {
		return NewVerificationError("go_embed_input", err)
	}
	relReal, err := filepath.Rel(view.Root, real)
	if err != nil || filepath.ToSlash(relReal) != rel {
		return NewVerificationError("go_embed_input", fmt.Errorf("embedded input moved outside the Go view: %s", rel))
	}
	raw, err := readVerifiedEmbeddedBytes(real, rel, nil)
	if err != nil {
		return err
	}
	if Digest(raw) != expected {
		return NewVerificationError("go_embed_input", fmt.Errorf("embedded input changed: %s", rel))
	}
	return nil
}

func readBoundedRegularFile(real string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return raw, nil
}

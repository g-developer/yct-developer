package crosslang

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCanonicalWorkspaceRelPathCaseInsensitive(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "pkg")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sub, "client.go")
	if err := os.WriteFile(target, []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		canon, err := CanonicalWorkspaceRelPath(root, "PKG/Client.go")
		if err != nil {
			t.Fatalf("CanonicalWorkspaceRelPath failed: %v", err)
		}
		if canon != "pkg/client.go" {
			t.Fatalf("expected canonical disk casing pkg/client.go, got %q", canon)
		}
	}
	linkPath := filepath.Join(root, "link.go")
	if err := os.Symlink(target, linkPath); err == nil {
		got, err := CanonicalWorkspaceRelPath(root, "link.go")
		if err != nil {
			t.Fatalf("CanonicalWorkspaceRelPath symlink failed: %v", err)
		}
		if got != "link.go" {
			t.Fatalf("expected symlink path preserved as link.go, got %q", got)
		}
	}
}

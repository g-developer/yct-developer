package fsm

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func TestScanGoLockPackageRejectsWorkspaceEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	engine := &Engine{opts: EngineOptions{RepoRoot: root}}

	t.Run("lexical escape", func(t *testing.T) {
		got := engine.scanGoLockPackage(filepath.Join("..", "outside"), nil)
		if got.state != archfacts.ExternalUnavailable {
			t.Fatalf("scanGoLockPackage(lexical escape) state = %v, want %v", got.state, archfacts.ExternalUnavailable)
		}
	})

	t.Run("symlink escape", func(t *testing.T) {
		link := filepath.Join(root, "linked")
		if err := os.Symlink(outside, link); err != nil {
			t.Skipf("symlink setup unavailable: %v", err)
		}
		got := engine.scanGoLockPackage("linked", nil)
		if got.state != archfacts.ExternalUnavailable {
			t.Fatalf("scanGoLockPackage(symlink escape) state = %v, want %v", got.state, archfacts.ExternalUnavailable)
		}
	})
}

package archgraph

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"golang.org/x/tools/go/packages"
)

func TestEmbeddedFilesAreHashedAndDoNotDegradeLoadedPackage(t *testing.T) {
	root := t.TempDir()
	asset := filepath.Join(root, "assets", "index.html")
	if err := os.MkdirAll(filepath.Dir(asset), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asset, []byte("<!doctype html>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws := &analyzer.GoWorkspace{Packages: []*packages.Package{{PkgPath: "example.test/web", EmbedFiles: []string{asset}}}}
	embedded, err := collectEmbeddedFiles(context.Background(), root, ws)
	if err != nil {
		t.Fatal(err)
	}
	viewRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	view := GoView{Root: viewRoot, EmbeddedFiles: embedded}
	coverage := map[string]archfacts.CoverageState{"example.test/web": archfacts.Complete}
	limitations, err := view.checkLoaded(ws, coverage)
	if err != nil || len(limitations) != 0 || coverage["example.test/web"] != archfacts.Complete {
		t.Fatalf("embedded package degraded: limitations=%v coverage=%v err=%v", limitations, coverage, err)
	}
}

func TestMissingEmbeddedFileIsUnsupported(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "assets", "missing.html")
	ws := &analyzer.GoWorkspace{Packages: []*packages.Package{{PkgPath: "example.test/web", EmbedFiles: []string{missing}}}}
	view := GoView{Root: root, EmbeddedFiles: map[string]string{}}
	coverage := map[string]archfacts.CoverageState{"example.test/web": archfacts.Complete}
	limitations, err := view.checkLoaded(ws, coverage)
	if err != nil || len(limitations) == 0 || coverage["example.test/web"] != archfacts.UnsupportedDomain {
		t.Fatalf("missing embedded input was not degraded: limitations=%v coverage=%v err=%v", limitations, coverage, err)
	}
}

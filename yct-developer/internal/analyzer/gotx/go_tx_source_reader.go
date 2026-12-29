package gotx

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// GoSourceReader abstracts Go workspace file reads across disk overlays and git trees.
type GoSourceReader interface {
	ReadFile(rel string) ([]byte, error)
	ListGoFiles(dirRel string) ([]string, error)
}

type DiskGoSourceReader struct {
	root    string
	overlay map[string][]byte
	deletes map[string]bool
}

// NewDiskGoSourceReader creates a GoSourceReader backed by disk with optional in-memory file overlays.
func NewDiskGoSourceReader(root string, overlay map[string][]byte, deletes map[string]bool) *DiskGoSourceReader {
	normOverlay := make(map[string][]byte, len(overlay))
	for k, v := range overlay {
		normOverlay[filepath.ToSlash(strings.TrimPrefix(filepath.Clean(k), "./"))] = v
	}
	normDeletes := make(map[string]bool, len(deletes))
	for k, v := range deletes {
		if v {
			normDeletes[filepath.ToSlash(strings.TrimPrefix(filepath.Clean(k), "./"))] = true
		}
	}
	return &DiskGoSourceReader{root: root, overlay: normOverlay, deletes: normDeletes}
}

func (d *DiskGoSourceReader) ReadFile(rel string) ([]byte, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	if d.deletes[norm] {
		return nil, os.ErrNotExist
	}
	if raw, ok := d.overlay[norm]; ok {
		return raw, nil
	}
	return os.ReadFile(filepath.Join(d.root, filepath.FromSlash(norm)))
}

func (d *DiskGoSourceReader) ListGoFiles(dirRel string) ([]string, error) {
	normDir := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(dirRel), "./"))
	if normDir == "" {
		normDir = "."
	}
	seen := make(map[string]bool)
	var out []string
	diskDir := d.root
	if normDir != "." {
		diskDir = filepath.Join(d.root, filepath.FromSlash(normDir))
	}
	if entries, err := os.ReadDir(diskDir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() || !isProdGoFilename(ent.Name()) {
				continue
			}
			rel := joinRelDirFile(normDir, ent.Name())
			if d.deletes[rel] {
				continue
			}
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for rel := range d.overlay {
		if d.deletes[rel] || seen[rel] || !isProdGoFilename(path.Base(rel)) {
			continue
		}
		if path.Dir(rel) == normDir {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return out, nil
}

type TreeGoSourceReader struct {
	filesByDir map[string][]string
	readFn     func(string) ([]byte, error)
}

// NewTreeGoSourceReader creates a GoSourceReader backed by an immutable file list and reader (e.g. git tree).
func NewTreeGoSourceReader(files []string, readFn func(string) ([]byte, error)) *TreeGoSourceReader {
	byDir := make(map[string][]string)
	for _, f := range files {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(f), "./"))
		if !isProdGoFilename(path.Base(norm)) {
			continue
		}
		dir := path.Dir(norm)
		byDir[dir] = append(byDir[dir], norm)
	}
	for dir := range byDir {
		slices.Sort(byDir[dir])
	}
	return &TreeGoSourceReader{filesByDir: byDir, readFn: readFn}
}

func (t *TreeGoSourceReader) ReadFile(rel string) ([]byte, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
	return t.readFn(norm)
}

func (t *TreeGoSourceReader) ListGoFiles(dirRel string) ([]string, error) {
	normDir := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(dirRel), "./"))
	if normDir == "" {
		normDir = "."
	}
	return t.filesByDir[normDir], nil
}

func isProdGoFilename(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") &&
		!strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_")
}

func joinRelDirFile(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}

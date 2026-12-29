package protocol

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// WorkspaceSourceFile carries a discovered repository file for package-level cross-file analysis
// (Lock Order Graph + package/module dependency cycle & bidirectional coupling detection).
type WorkspaceSourceFile struct {
	RelPath  string
	LangKind string // go | python | typescript | java | ...
	Content  []byte
}

// GoImportSite is a physical source location for one edge of a Go package cycle.
type GoImportSite struct {
	File    string
	Line    int
	EndLine int
	Snippet string
}

// GoPackageFile pairs a repo-relative Go source path with its raw file bytes for package-level analysis.
type GoPackageFile struct {
	RelPath string
	Src     []byte
}

// GoLockWitness records one lock-order witness between two mutex identifiers.
type GoLockWitness struct {
	From, To string
	Function string
	Callee   string
}

func resolveWorkspaceRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func isWithinWorkspace(abs, target string) bool {
	rel, err := filepath.Rel(abs, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func resolveDirSegmentCase(dir, part string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return part
	}
	fallback := ""
	for _, ent := range entries {
		name := ent.Name()
		if name == part {
			return part
		}
		if fallback == "" && strings.EqualFold(name, part) {
			fallback = name
		}
	}
	if fallback != "" {
		return fallback
	}
	return part
}

func canonicalDiskRelPath(abs, rel string) string {
	slashRel := filepath.ToSlash(filepath.Clean(rel))
	if slashRel == "" || slashRel == "." {
		return slashRel
	}
	parts := strings.Split(slashRel, "/")
	cur := abs
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		matched := resolveDirSegmentCase(cur, part)
		out = append(out, matched)
		cur = filepath.Join(cur, matched)
	}
	return strings.Join(out, "/")
}

func hasSymlinkSegment(abs, slashRel string) bool {
	if slashRel == "" || slashRel == "." {
		return false
	}
	cur := abs
	for _, part := range strings.Split(slashRel, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// CanonicalWorkspaceRelPath normalizes on-disk directory/file casing within root without resolving symlinks.
// Symlinks remain un-resolved so V3 mutation guards continue rejecting symlinks inside root.
func CanonicalWorkspaceRelPath(root, name string) (string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("workspace root and file are required")
	}
	abs, err := resolveWorkspaceRoot(root)
	if err != nil {
		return "", err
	}
	full := name
	if !filepath.IsAbs(full) {
		full = filepath.Join(abs, full)
	}
	rel, err := filepath.Rel(abs, full)
	if err != nil || !isWithinWorkspace(abs, full) {
		return "", fmt.Errorf("file escapes workspace: %q", name)
	}
	slashRel := filepath.ToSlash(filepath.Clean(rel))
	if hasSymlinkSegment(abs, slashRel) {
		return slashRel, nil
	}
	return canonicalDiskRelPath(abs, rel), nil
}

func resolveWorkspaceFile(abs, name string) (string, string, error) {
	full := name
	if !filepath.IsAbs(full) {
		full = filepath.Join(abs, full)
	}
	if !isWithinWorkspace(abs, full) {
		return "", "", fmt.Errorf("file escapes workspace: %q", name)
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", err
	}
	realRel, err := filepath.Rel(abs, real)
	if err != nil || !isWithinWorkspace(abs, real) {
		return "", "", fmt.Errorf("file symlink escapes workspace: %q", name)
	}
	canonRel := canonicalDiskRelPath(abs, realRel)
	return filepath.Join(abs, filepath.FromSlash(canonRel)), canonRel, nil
}

// ReadWorkspaceFile resolves lexical and symlink boundaries before reading a regular file.
func ReadWorkspaceFile(root, name string) (string, []byte, error) {
	rel, real, err := ResolveWorkspaceFile(root, name)
	if err != nil {
		return "", nil, err
	}
	raw, err := os.ReadFile(real)
	return rel, raw, err
}

// ResolveWorkspaceFile identifies the regular file without reading its content.
func ResolveWorkspaceFile(root, name string) (string, string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(name) == "" {
		return "", "", fmt.Errorf("workspace root and file are required")
	}
	abs, err := resolveWorkspaceRoot(root)
	if err != nil {
		return "", "", err
	}
	real, realRel, err := resolveWorkspaceFile(abs, name)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("file is not regular: %q", name)
	}
	return realRel, real, nil
}

// IsWorkspaceSourcePath is shared with deep-audit discovery, before language admission.
func IsWorkspaceSourcePath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch strings.ToLower(filepath.Ext(base)) {
	case ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".sql", ".conf", ".yaml", ".yml":
		return true
	}
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") ||
		strings.Contains(base, "sysctl") || strings.Contains(base, "nginx") || strings.Contains(base, "docker-compose") || base == "compose.yml" || base == "compose.yaml"
}

func commentHasBuildRestriction(group *ast.CommentGroup) bool {
	for _, comment := range group.List {
		if constraint.IsGoBuild(comment.Text) || constraint.IsPlusBuild(comment.Text) ||
			comment.Text == "//go:binary-only-package" {
			return true
		}
	}
	return false
}

// UnconditionalGoSource reports whether a parsed Go source file applies under neutral build constraints.
func UnconditionalGoSource(name string, src []byte, pf *ast.File) bool {
	for _, group := range pf.Comments {
		if group.Pos() >= pf.Package {
			break
		}
		if commentHasBuildRestriction(group) {
			return false
		}
	}
	for _, imp := range pf.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || importPath == "C" {
			return false
		}
	}
	noTarget := build.Context{
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(src)), nil
		},
	}
	matches, err := noTarget.MatchFile("", name)
	return err == nil && matches
}

// UnconditionalGoFile is the same build-neutral check used by fixed-tree analysis.
func UnconditionalGoFile(file string, src []byte) bool {
	pf, err := parser.ParseFile(token.NewFileSet(), file, src, parser.ImportsOnly|parser.ParseComments)
	return err == nil && UnconditionalGoSource(path.Base(file), src, pf)
}

package crosslang

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// 文件级检查只看变更和显式包，包级检查还需要同目录的兄弟文件。
type HighOrderScope struct {
	all       bool
	changed   map[string]bool
	packages  map[string]bool // true 为显式包，false 为变更文件的所在包
	recursive []string
}

func NewHighOrderScope(all bool, changed, packages []string) HighOrderScope {
	s := HighOrderScope{all: all, changed: make(map[string]bool), packages: make(map[string]bool)}
	for _, file := range changed {
		file = path.Clean(filepath.ToSlash(file))
		s.changed[file] = true
		s.packages[path.Dir(file)] = false
	}
	for _, pkg := range packages {
		dir := path.Clean(filepath.ToSlash(strings.TrimSpace(pkg)))
		if path.Base(dir) == "..." {
			s.recursive = append(s.recursive, path.Dir(dir))
		} else {
			s.packages[dir] = true
		}
	}
	return s
}

func withinPackageTree(dir, root string) bool {
	return root == "." || dir == root || strings.HasPrefix(dir, root+"/")
}

func (s HighOrderScope) explicit(dir string) bool {
	if s.all || s.packages[dir] {
		return true
	}
	for _, root := range s.recursive {
		if withinPackageTree(dir, root) {
			return true
		}
	}
	return false
}

func (s HighOrderScope) IncludesFile(file string) bool {
	file = path.Clean(filepath.ToSlash(file))
	return s.changed[file] || s.explicit(path.Dir(file))
}

func (s HighOrderScope) IncludesPackage(dir string) bool {
	_, selected := s.packages[dir]
	return selected || s.explicit(dir)
}

// 父目录遍历失败也会使其下的显式包失去覆盖。
func (s HighOrderScope) IntersectsDirectory(dir string) bool {
	if s.IncludesPackage(dir) {
		return true
	}
	for pkg := range s.packages {
		if withinPackageTree(pkg, dir) {
			return true
		}
	}
	for _, root := range s.recursive {
		if withinPackageTree(root, dir) {
			return true
		}
	}
	return false
}

func (s HighOrderScope) gapApplies(gap HighOrderGap) (string, bool) {
	dir := path.Dir(gap.File)
	if gap.File == "." || strings.HasSuffix(gap.File, "/") {
		dir = path.Clean(gap.File)
		return dir, s.IntersectsDirectory(dir)
	}
	return dir, s.IncludesPackage(dir)
}

func (s HighOrderScope) hasCoveredRecursiveRoot(root string, covered map[string]bool) bool {
	for dir := range covered {
		if withinPackageTree(dir, root) {
			return true
		}
	}
	return false
}

func (s HighOrderScope) missingRequestedDirs(covered map[string]bool) []string {
	var missing []string
	for dir, explicit := range s.packages {
		if explicit && !covered[dir] {
			missing = append(missing, dir)
		}
	}
	for _, root := range s.recursive {
		if !s.hasCoveredRecursiveRoot(root, covered) {
			missing = append(missing, root)
		}
	}
	sort.Strings(missing)
	return missing
}

func (s HighOrderScope) CoverageGaps(files []WorkspaceSourceFile, gaps []HighOrderGap) []HighOrderGap {
	return s.CoverageGapsWithNonRuntimeDirs(files, gaps, nil)
}

// CoverageGapsWithNonRuntimeDirs exempts requested package dirs that exist with only test/generated/non-runtime files.
func (s HighOrderScope) CoverageGapsWithNonRuntimeDirs(files []WorkspaceSourceFile, gaps []HighOrderGap, nonRuntimeDirs map[string]bool) []HighOrderGap {
	covered := make(map[string]bool, len(files)+len(nonRuntimeDirs))
	for _, f := range files {
		covered[path.Dir(f.RelPath)] = true
	}
	for dir := range nonRuntimeDirs {
		covered[dir] = true
	}
	var relevant []HighOrderGap
	for _, gap := range gaps {
		dir, ok := s.gapApplies(gap)
		if !ok {
			continue
		}
		covered[dir] = true
		relevant = append(relevant, gap)
	}
	missing := s.missingRequestedDirs(covered)
	out := make([]HighOrderGap, 0, len(relevant)+len(missing))
	out = append(out, relevant...)
	for _, dir := range missing {
		out = append(out, HighOrderGap{File: dir, Reason: "requested package has no admitted source files"})
	}
	return out
}

func formatOmittedDirGap(file string, count int) HighOrderGap {
	return HighOrderGap{File: file, Reason: fmt.Sprintf("workspace admission limit (%d files / %d MiB): %d file(s) omitted in %s", workspaceFileLimit, workspaceByteLimit>>20, count, path.Dir(file))}
}

func buildOmittedDirGaps(first []string, omitted map[string]int) []HighOrderGap {
	out := make([]HighOrderGap, 0, len(first))
	for _, file := range first {
		out = append(out, formatOmittedDirGap(file, omitted[path.Dir(file)]))
	}
	return out
}

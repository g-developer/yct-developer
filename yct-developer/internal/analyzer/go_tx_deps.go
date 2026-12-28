package analyzer

import (
	"bytes"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// FindDependentGoFiles discovers non-test Go files that share a package with or transitively import
// any package modified in changedGoFiles, filtered to files containing Begin or Rollback.
func FindDependentGoFiles(reader GoSourceReader, allGoFiles, changedGoFiles []string, hintRel string) []string {
	if reader == nil || len(allGoFiles) == 0 || len(changedGoFiles) == 0 {
		return nil
	}
	modRootRel, moduleName := findGoModInReader(reader, hintRel)
	changedSet := make(map[string]bool, len(changedGoFiles))
	changedDirs := make(map[string]bool, len(changedGoFiles))
	for _, cf := range changedGoFiles {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(cf), "./"))
		changedSet[norm] = true
		changedDirs[path.Dir(norm)] = true
	}
	affectedDirs := expandAffectedPkgDirs(reader, allGoFiles, changedDirs, modRootRel, moduleName)
	var out []string
	for _, rel := range allGoFiles {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if changedSet[norm] || !isProdGoFilename(path.Base(norm)) {
			continue
		}
		raw, err := reader.ReadFile(norm)
		if err != nil {
			continue
		}
		if !bytes.Contains(raw, []byte("Begin")) && !bytes.Contains(raw, []byte("Rollback")) {
			continue
		}
		if affectedDirs[path.Dir(norm)] || fileImportsAnyTargetDir(norm, raw, affectedDirs, modRootRel, moduleName) {
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out
}

func expandAffectedPkgDirs(reader GoSourceReader, allGoFiles []string, changedDirs map[string]bool, modRootRel, moduleName string) map[string]bool {
	affected := make(map[string]bool, len(changedDirs))
	for d := range changedDirs {
		affected[d] = true
	}
	if moduleName == "" {
		return affected
	}
	modBytes := []byte(moduleName)
	for pass := 0; pass < 3; pass++ {
		added := false
		for _, rel := range allGoFiles {
			norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
			dir := path.Dir(norm)
			if affected[dir] || !isProdGoFilename(path.Base(norm)) {
				continue
			}
			raw, err := reader.ReadFile(norm)
			if err != nil || !bytes.Contains(raw, modBytes) {
				continue
			}
			if fileImportsAnyTargetDir(norm, raw, affected, modRootRel, moduleName) {
				affected[dir] = true
				added = true
			}
		}
		if !added {
			break
		}
	}
	return affected
}

func fileImportsAnyTargetDir(rel string, raw []byte, targetDirs map[string]bool, modRootRel, moduleName string) bool {
	if moduleName == "" || !bytes.Contains(raw, []byte(moduleName)) {
		return false
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, rel, raw, parser.ImportsOnly)
	if err != nil || pf == nil {
		return false
	}
	for _, imp := range pf.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		p := strings.Trim(imp.Path.Value, `"`)
		var impDir string
		if p == moduleName {
			impDir = modRootRel
			if impDir == "" {
				impDir = "."
			}
		} else if strings.HasPrefix(p, moduleName+"/") {
			impDir = joinRelDirFile(modRootRel, strings.TrimPrefix(p, moduleName+"/"))
		}
		if impDir != "" && targetDirs[impDir] {
			return true
		}
	}
	return false
}

package fingerprints

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
)

func NewDiskTxResolver(repoRoot, hintRel string) *analyzer.TxPackageResolver {
	if strings.TrimSpace(repoRoot) == "" {
		return analyzer.NewTxPackageResolver(nil, hintRel)
	}
	return analyzer.NewTxPackageResolver(analyzer.NewDiskGoSourceReader(repoRoot, nil, nil), hintRel)
}

func CollectDiskGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier) []string {
	var out []string
	if walkErr := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(repoRoot, p)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && classifier != nil && classifier.ShouldSkipWalkDirForSource(rel) {
				return filepath.SkipDir
			}
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") {
			out = append(out, rel)
		}
		return nil
	}); walkErr != nil {
		return nil
	}
	return out
}

func CollectDiskDependentTxGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier, changes []worktree.DirtyChange) []string {
	var changedGo []string
	for _, ch := range changes {
		if strings.HasSuffix(ch.Path, ".go") && !strings.HasSuffix(ch.Path, "_test.go") {
			changedGo = append(changedGo, ch.Path)
		}
	}
	if len(changedGo) == 0 {
		return nil
	}
	allGo := CollectDiskGoFiles(repoRoot, classifier)
	reader := analyzer.NewDiskGoSourceReader(repoRoot, nil, nil)
	return analyzer.FindDependentGoFiles(reader, allGo, changedGo, changedGo[0])
}


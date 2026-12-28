package fsm

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/worktree"
)

func newDiskTxResolver(repoRoot, hintRel string) *analyzer.TxPackageResolver {
	if strings.TrimSpace(repoRoot) == "" {
		return analyzer.NewTxPackageResolver(nil, hintRel)
	}
	return analyzer.NewTxPackageResolver(analyzer.NewDiskGoSourceReader(repoRoot, nil, nil), hintRel)
}

func collectDiskGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier) []string {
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

func collectDiskDependentTxGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier, changes []worktree.DirtyChange) []string {
	var changedGo []string
	for _, ch := range changes {
		if strings.HasSuffix(ch.Path, ".go") && !strings.HasSuffix(ch.Path, "_test.go") {
			changedGo = append(changedGo, ch.Path)
		}
	}
	if len(changedGo) == 0 {
		return nil
	}
	allGo := collectDiskGoFiles(repoRoot, classifier)
	reader := analyzer.NewDiskGoSourceReader(repoRoot, nil, nil)
	return analyzer.FindDependentGoFiles(reader, allGo, changedGo, changedGo[0])
}

func reconcileS5DependentTxFiles(in s5WorktreeContext, depFiles []string, scan *s5WorktreeScanState) {
	if in.versionSpec.useV3Evidence || len(depFiles) == 0 {
		return
	}
	e, st := in.engine, in.st
	for _, rel := range depFiles {
		norm, src, err := crosslang.ReadWorkspaceFile(e.opts.RepoRoot, rel)
		if err != nil {
			continue
		}
		if isExcludedSourceDir(in.classifier, norm) || in.classifier.ClassifyFile(norm, src).Classification != analyzer.FileClassFirstParty {
			continue
		}
		obs := ExtractFileSitesWithTxResolver(e.opts.StateRoot, e.repoRootHash, norm, src, in.txResolver)
		if obs.ParseStatus != ParseStatusOK {
			scan.scanIncomplete = true
			continue
		}
		var prevPtr *FileFingerprintStateV2
		if prev, ok := st.FileFingerprints[norm]; ok {
			cp := prev
			prevPtr = &cp
		}
		nextState, delta := ReconcileFileObservation(prevPtr, obs, nil, st.TurnIndex)
		if prevPtr != nil {
			reanchorSiteInstances(st, prevPtr.Sites, nextState.Sites)
		}
		st.FileFingerprints[norm] = nextState
		for _, site := range filterTxBoundarySites(delta.Introduced) {
			recordS5IntroducedSite(in.ledger, in.matcher, site)
		}
		resolveObservedSites(st, filterTxBoundarySites(delta.ResolvedSites), "s5_worktree_verified_absent")
	}
}

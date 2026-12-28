package deepaudit

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

type auditDiscoveryResult struct {
	filtered          []discoveredFile
	ownershipFiles    []crosslang.WorkspaceSourceFile
	ownershipComplete bool
	goModDirs         map[string]bool
	skippedByClass    map[string]int
	filesSkipped      int
	truncated         bool
}

func (d auditDiscoveryResult) hasIncompleteDiscovery(workspaceGaps []crosslang.HighOrderGap) bool {
	return d.truncated || len(workspaceGaps) > 0 ||
		d.skippedByClass["oversize_file"] > 0 ||
		d.skippedByClass["unreadable"] > 0 ||
		d.skippedByClass["walk_error"] > 0
}

func discoverAuditFiles(ctx context.Context, absRoot string, opts Options, classifier *analyzer.RepoFileClassifier) (auditDiscoveryResult, error) {
	langFilter := makeLangFilter(opts.Languages)
	modFilter := makeModFilter(opts.Modules)
	state := &discoveryWalkState{
		absRoot:           absRoot,
		opts:              opts,
		classifier:        classifier,
		langFilter:        langFilter,
		moduleMarkers:     make(map[string]bool),
		goModDirs:         make(map[string]bool),
		skippedByClass:    make(map[string]int),
		ownershipComplete: true,
	}

	walkErr := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, wErr error) error {
		return state.visit(ctx, path, d, wErr)
	})
	if walkErr != nil {
		return auditDiscoveryResult{}, fmt.Errorf("walk repository: %w", walkErr)
	}

	sortedModDirs := sortedModuleMarkers(state.moduleMarkers)
	filtered := make([]discoveredFile, 0, len(state.candidates))
	for _, f := range state.candidates {
		f.module = assignModuleShard(f.relPath, sortedModDirs)
		if len(modFilter) > 0 && !matchesModuleFilter(f.module, f.relPath, modFilter) {
			continue
		}
		filtered = append(filtered, f)
	}
	return auditDiscoveryResult{
		filtered:          filtered,
		ownershipFiles:    state.ownershipFiles,
		ownershipComplete: state.ownershipComplete,
		goModDirs:         state.goModDirs,
		skippedByClass:    state.skippedByClass,
		filesSkipped:      state.filesSkipped,
		truncated:         state.truncated,
	}, nil
}

type discoveryWalkState struct {
	absRoot           string
	opts              Options
	classifier        *analyzer.RepoFileClassifier
	langFilter        map[string]bool
	moduleMarkers     map[string]bool
	goModDirs         map[string]bool
	skippedByClass    map[string]int
	filesSkipped      int
	truncated         bool
	ownershipComplete bool
	ownershipFiles    []crosslang.WorkspaceSourceFile
	candidates        []discoveredFile
}

func (s *discoveryWalkState) visit(ctx context.Context, path string, d fs.DirEntry, wErr error) error {
	if wErr != nil {
		s.ownershipComplete = false
		s.recordSkip("walk_error")
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	rel, rErr := filepath.Rel(s.absRoot, path)
	if rErr != nil {
		s.ownershipComplete = false
		return nil
	}
	rel = filepath.ToSlash(rel)
	if rel == "." {
		return nil
	}
	if d.IsDir() {
		if s.classifier.ShouldSkipWalkDirForSource(rel) {
			s.skippedByClass["excluded_dir"]++
			return filepath.SkipDir
		}
		return nil
	}
	s.recordModuleMarker(rel)
	if !isCandidateFilePath(rel) {
		return nil
	}
	return s.inspectCandidateFile(path, rel, d)
}

func (s *discoveryWalkState) recordSkip(class string) {
	s.filesSkipped++
	s.skippedByClass[class]++
}

func (s *discoveryWalkState) recordModuleMarker(rel string) {
	base := filepath.Base(rel)
	if base == "go.mod" {
		dir := filepath.ToSlash(filepath.Dir(rel))
		s.moduleMarkers[dir] = true
		s.goModDirs[dir] = true
		return
	}
	switch base {
	case "package.json", "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts":
		s.moduleMarkers[filepath.ToSlash(filepath.Dir(rel))] = true
	}
}

func (s *discoveryWalkState) inspectCandidateFile(path, rel string, d fs.DirEntry) error {
	raw, skipClass := s.readCandidateWithOwnership(path, rel, d)
	if skipClass != "" {
		return nil
	}
	cls := s.classifier.ClassifyFile(rel, raw)
	if cls.Classification != analyzer.FileClassFirstParty {
		s.recordSkip(string(cls.Classification))
		return nil
	}
	langKind := crosslang.AdapterLanguageForFile(rel, raw)
	s.recordGoOwnershipCandidate(rel, langKind, raw)
	if langKind == "" || (len(s.langFilter) > 0 && !s.langFilter[langKind]) {
		return nil
	}
	if len(s.candidates) >= s.opts.MaxFiles {
		s.truncated = true
		return nil
	}
	s.candidates = append(s.candidates, discoveredFile{
		relPath:  rel,
		absPath:  path,
		langKind: langKind,
		content:  raw,
	})
	return nil
}

func (s *discoveryWalkState) readCandidateWithOwnership(path, rel string, d fs.DirEntry) ([]byte, string) {
	goCandidate := strings.HasSuffix(rel, ".go") && s.classifier.ClassifyFile(rel, nil).Classification == analyzer.FileClassFirstParty
	raw, skipClass := s.readEligibleCandidateBytes(path, d)
	if skipClass != "" {
		if goCandidate {
			s.ownershipComplete = false
		}
		if skipClass != "non_regular" {
			s.recordSkip(skipClass)
		}
		return nil, skipClass
	}
	return raw, ""
}

func (s *discoveryWalkState) recordGoOwnershipCandidate(rel, langKind string, raw []byte) {
	if langKind != "go" {
		return
	}
	if len(s.ownershipFiles) < s.opts.MaxFiles {
		s.ownershipFiles = append(s.ownershipFiles, crosslang.WorkspaceSourceFile{RelPath: rel, LangKind: langKind, Content: raw})
		return
	}
	s.ownershipComplete = false
}

func (s *discoveryWalkState) readEligibleCandidateBytes(path string, d fs.DirEntry) ([]byte, string) {
	fi, fErr := d.Info()
	if fErr != nil {
		return nil, "walk_error"
	}
	if !fi.Mode().IsRegular() {
		return nil, "non_regular"
	}
	if fi.Size() > s.opts.MaxFileBytes {
		return nil, "oversize_file"
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		return nil, "unreadable"
	}
	return raw, ""
}

func makeLangFilter(langs []string) map[string]bool {
	out := make(map[string]bool, len(langs))
	for _, l := range langs {
		if s := strings.ToLower(strings.TrimSpace(l)); s != "" {
			out[s] = true
		}
	}
	return out
}

func makeModFilter(modules []string) []string {
	out := make([]string, 0, len(modules))
	for _, m := range modules {
		if s := strings.Trim(filepath.ToSlash(strings.TrimSpace(m)), "/"); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func sortedModuleMarkers(moduleMarkers map[string]bool) []string {
	sortedModDirs := make([]string, 0, len(moduleMarkers))
	for d := range moduleMarkers {
		sortedModDirs = append(sortedModDirs, d)
	}
	sort.Slice(sortedModDirs, func(i, j int) bool {
		if len(sortedModDirs[i]) != len(sortedModDirs[j]) {
			return len(sortedModDirs[i]) > len(sortedModDirs[j])
		}
		return sortedModDirs[i] < sortedModDirs[j]
	})
	return sortedModDirs
}

func isCandidateFilePath(rel string) bool {
	return crosslang.IsWorkspaceSourcePath(rel)
}

func assignModuleShard(relPath string, sortedModDirs []string) string {
	dir := filepath.ToSlash(filepath.Dir(relPath))
	for _, md := range sortedModDirs {
		if md == "." {
			continue
		}
		if dir == md || strings.HasPrefix(dir, md+"/") {
			return md
		}
	}
	if dir == "." || dir == "" {
		return "<root>"
	}
	parts := strings.Split(dir, "/")
	return parts[0]
}

func matchesModuleFilter(mod, relPath string, filters []string) bool {
	for _, f := range filters {
		if mod == f || strings.HasPrefix(mod, f+"/") || strings.HasPrefix(relPath, f+"/") || relPath == f {
			return true
		}
	}
	return false
}

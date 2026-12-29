package crosslang

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

type workspaceCandidate struct {
	rel  string
	size int64
}

func (s HighOrderScope) priority(rel string) int {
	if s.changed[rel] {
		return 0
	}
	if s.explicit(path.Dir(rel)) {
		return 1
	}
	if s.IncludesPackage(path.Dir(rel)) {
		return 2
	}
	if strings.EqualFold(path.Ext(rel), ".sql") {
		return 3
	}
	return 4
}

// 打开时仍限制在仓库内，避免发现后替换链接或文件变大绕过预算。
func (c workspaceCandidate) read(root *os.Root) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(c.rel))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	src := make([]byte, c.size)
	if _, err := io.ReadFull(f, src); err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != c.size {
		return nil, fmt.Errorf("workspace file changed during discovery")
	}
	return src, nil
}

type workspaceWalkState struct {
	scope          HighOrderScope
	root           string
	classifier     *analyzer.RepoFileClassifier
	candidates     [5][]workspaceCandidate
	gaps           []HighOrderGap
	nonRuntimeDirs map[string]bool
}

func (ws *workspaceWalkState) visitEntry(name string, entry fs.DirEntry, walkErr error) error {
	rel, err := filepath.Rel(ws.root, name)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	if walkErr != nil {
		if rel != "." && (entry == nil || entry.IsDir()) {
			rel += "/"
		}
		ws.gaps = append(ws.gaps, HighOrderGap{File: rel, Reason: walkErr.Error()})
		return nil
	}
	if entry.IsDir() {
		if rel != "." && ws.classifier.ShouldSkipWalkDirForSource(rel) {
			return filepath.SkipDir
		}
		return nil
	}
	return ws.admitFileCandidate(rel, entry)
}

func (ws *workspaceWalkState) admitFileCandidate(rel string, entry fs.DirEntry) error {
	if !IsWorkspaceSourcePath(rel) || analyzer.IsStandardTestFileName(rel) {
		if analyzer.IsStandardTestFileName(rel) {
			ws.nonRuntimeDirs[path.Dir(rel)] = true
		}
		return nil
	}
	info, err := entry.Info()
	if err != nil {
		ws.gaps = append(ws.gaps, HighOrderGap{File: rel, Reason: err.Error()})
		return nil
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > 2<<20 {
		ws.gaps = append(ws.gaps, HighOrderGap{File: rel, Reason: "file exceeds deep-audit default 2 MiB admission limit"})
		return nil
	}
	p := ws.scope.priority(rel)
	ws.candidates[p] = append(ws.candidates[p], workspaceCandidate{rel, info.Size()})
	return nil
}

func (s HighOrderScope) walkWorkspaceCandidates(ctx context.Context, root string, classifier *analyzer.RepoFileClassifier) ([5][]workspaceCandidate, []HighOrderGap, map[string]bool, error) {
	ws := &workspaceWalkState{scope: s, root: root, classifier: classifier, nonRuntimeDirs: make(map[string]bool)}
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return ws.visitEntry(name, entry, walkErr)
	})
	return ws.candidates, ws.gaps, ws.nonRuntimeDirs, err
}

type workspaceAdmitState struct {
	repo           *os.Root
	classifier     *analyzer.RepoFileClassifier
	remainingFiles int
	remainingBytes int64
	omitted        map[string]int
	first          []string
	files          []WorkspaceSourceFile
	gaps           []HighOrderGap
	nonRuntimeDirs map[string]bool
}

func (st *workspaceAdmitState) admitBucket(ctx context.Context, bucket []workspaceCandidate) error {
	for _, c := range bucket {
		if err := ctx.Err(); err != nil {
			return err
		}
		if st.remainingFiles == 0 || c.size > st.remainingBytes {
			dir := path.Dir(c.rel)
			if st.omitted[dir] == 0 {
				st.first = append(st.first, c.rel)
			}
			st.omitted[dir]++
			continue
		}
		st.remainingFiles--
		st.remainingBytes -= c.size
		src, err := c.read(st.repo)
		if err != nil {
			st.gaps = append(st.gaps, HighOrderGap{File: c.rel, Reason: err.Error()})
			continue
		}
		if st.classifier.ClassifyFile(c.rel, src).Classification != analyzer.FileClassFirstParty {
			st.nonRuntimeDirs[path.Dir(c.rel)] = true
			continue
		}
		if lang := AdapterLanguageForFile(c.rel, src); lang != "" {
			st.files = append(st.files, WorkspaceSourceFile{RelPath: c.rel, LangKind: lang, Content: src})
		}
	}
	return nil
}

// CollectWorkspace returns admitted first-party runtime workspace files and any discovery gaps.
func (s HighOrderScope) CollectWorkspace(ctx context.Context, root string, classifier *analyzer.RepoFileClassifier) ([]WorkspaceSourceFile, []HighOrderGap) {
	files, gaps, _ := s.CollectWorkspaceDetailed(ctx, root, classifier)
	return files, gaps
}

// CollectWorkspaceDetailed additionally returns directories containing only recognized test or non-first-party files.
func (s HighOrderScope) CollectWorkspaceDetailed(ctx context.Context, root string, classifier *analyzer.RepoFileClassifier) ([]WorkspaceSourceFile, []HighOrderGap, map[string]bool) {
	candidates, gaps, nonRuntimeDirs, err := s.walkWorkspaceCandidates(ctx, root, classifier)
	if err != nil {
		return nil, append(gaps, HighOrderGap{File: ".", Reason: fmt.Sprintf("workspace discovery: %v", err)}), nonRuntimeDirs
	}
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, append(gaps, HighOrderGap{File: ".", Reason: err.Error()}), nonRuntimeDirs
	}
	defer repo.Close()
	st := &workspaceAdmitState{
		repo:           repo,
		classifier:     classifier,
		remainingFiles: workspaceFileLimit,
		remainingBytes: int64(workspaceByteLimit),
		omitted:        make(map[string]int),
		gaps:           gaps,
		nonRuntimeDirs: nonRuntimeDirs,
	}
	for _, bucket := range candidates {
		if err := st.admitBucket(ctx, bucket); err != nil {
			return st.files, append(st.gaps, HighOrderGap{File: ".", Reason: err.Error()}), st.nonRuntimeDirs
		}
	}
	st.gaps = append(st.gaps, buildOmittedDirGaps(st.first, st.omitted)...)
	return st.files, st.gaps, st.nonRuntimeDirs
}

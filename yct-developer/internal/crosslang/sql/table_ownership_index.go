package sql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func recordFileTableWriters(idx *TableOwnershipIndex, pf *ast.File, mod string, fset *token.FileSet, info *typesInfoAlias) {
	pkgSQL := CollectGoFileSQLBindings(pf, info, fset)
	InspectGoSQLStrings(fset, pf, info, pkgSQL, func(raw string, _, _ int) {
		for _, access := range SQLTableAccesses(raw) {
			if !access.Write {
				continue
			}
			key := access.Schema + "." + access.Table
			if idx.WritersByTable[key] == nil {
				idx.WritersByTable[key] = map[string]bool{}
			}
			idx.WritersByTable[key][mod] = true
		}
	})
}

func indexGoFileOwnership(idx *TableOwnershipIndex, c *analyzer.RepoFileClassifier, file protocol.WorkspaceSourceFile) {
	rel := filepath.ToSlash(filepath.Clean(file.RelPath))
	if !ownershipSourceEligible(c, rel, file.Content) {
		return
	}
	mod := protocol.ExtractFeatureDomainName(rel)
	if mod != "" {
		idx.RepoModules[mod] = true
		idx.RepoModules[protocol.NormalizeSQLSchemaDomain(mod)] = true
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, rel, file.Content, 0)
	if err != nil {
		idx.RepoScoped = false
		return
	}
	dir := filepath.ToSlash(filepath.Dir(rel))
	if idx.packageReceivers[dir] == nil {
		idx.packageReceivers[dir] = map[string]bool{}
	}
	for _, decl := range pf.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && len(fn.Recv.List) > 0 {
			idx.packageReceivers[dir][protocol.GoExprIdent(fn.Recv.List[0].Type)] = true
		}
	}
	// 无归属源码仍校验语法，但不参与业务模块写者统计。
	if mod != "" {
		info := protocol.CheckGoFileTypes(fset, pf)
		recordFileTableWriters(idx, pf, mod, fset, info)
	}
}

// BuildTableOwnershipIndexFromFiles uses only the supplied complete source inventory.
// Callers must clear RepoScoped when discovery or byte coverage was incomplete.
func BuildTableOwnershipIndexFromFiles(files []protocol.WorkspaceSourceFile) *TableOwnershipIndex {
	idx := &TableOwnershipIndex{
		WritersByTable:   map[string]map[string]bool{},
		RepoModules:      map[string]bool{},
		RepoScoped:       true,
		packageReceivers: make(map[string]map[string]bool),
	}
	c := analyzer.NewRepoFileClassifier("", policy.RuntimeConfig{})
	for _, file := range files {
		indexGoFileOwnership(idx, c, file)
	}
	return idx
}

func resolveOwnershipRootDir(root string) (string, *analyzer.RepoFileClassifier, bool) {
	if root == "" {
		return "", nil, false
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", nil, false
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", nil, false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", nil, false
	}
	pol, _, err := policy.LoadEffective(abs)
	if err != nil {
		return "", nil, false
	}
	return abs, analyzer.NewRepoFileClassifier(abs, pol.Runtime), true
}

type ownershipWalkState struct {
	abs      string
	c        *analyzer.RepoFileClassifier
	overlay  map[string][]byte
	deletes  map[string]bool
	files    []protocol.WorkspaceSourceFile
	complete bool
}

func (st *ownershipWalkState) visitEntry(full string, d fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		st.complete = false
		return nil
	}
	rel, err := filepath.Rel(st.abs, full)
	if err != nil {
		st.complete = false
		return nil
	}
	rel = filepath.ToSlash(rel)
	if d.IsDir() {
		if st.c.ShouldSkipWalkDirForSource(rel) {
			return filepath.SkipDir
		}
		return nil
	}
	// Symlinks and special files provide no ownership evidence.
	if !d.Type().IsRegular() || st.deletes[rel] || !ownershipSourceEligible(st.c, rel, nil) {
		return nil
	}
	if _, replaced := st.overlay[rel]; replaced {
		return nil
	}
	_, raw, err := protocol.ReadWorkspaceFile(st.abs, rel)
	if err != nil {
		st.complete = false
		return nil
	}
	if ownershipSourceEligible(st.c, rel, raw) {
		st.files = append(st.files, protocol.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: raw})
	}
	return nil
}

// BuildTableOwnershipIndexFromRoot reads regular first-party production sources inside root.
func BuildTableOwnershipIndexFromRoot(root string) *TableOwnershipIndex {
	return BuildTableOwnershipIndexFromOverlay(root, nil, nil)
}

// BuildTableOwnershipIndexFromOverlay indexes the final candidate, without reading
// superseded disk files or treating paths deleted by the patch as writers.
func BuildTableOwnershipIndexFromOverlay(root string, overlay map[string][]byte, deletes map[string]bool) *TableOwnershipIndex {
	abs, c, ok := resolveOwnershipRootDir(root)
	if !ok {
		idx := BuildTableOwnershipIndexFromFiles(nil)
		idx.RepoScoped = false
		return idx
	}
	st := &ownershipWalkState{abs: abs, c: c, overlay: overlay, deletes: deletes, complete: true}
	err := filepath.WalkDir(abs, st.visitEntry)
	for rel, raw := range overlay {
		if !deletes[rel] && ownershipSourceEligible(c, rel, raw) {
			st.files = append(st.files, protocol.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: raw})
		}
	}
	idx := BuildTableOwnershipIndexFromFiles(st.files)
	idx.RepoScoped = idx.RepoScoped && st.complete && err == nil
	return idx
}

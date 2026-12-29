package diff

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/gitindex"
)

// DetectExportedSignatureBreaks compares exported Go signatures in a single file vs git HEAD.
func DetectExportedSignatureBreaks(ctx context.Context, root, filePath string, currSrc []byte) []SignatureBreak {
	return DetectExportedSignatureBreaksAtBase(ctx, root, "HEAD", filePath, "", currSrc)
}

// DetectExportedSignatureBreaksAtBase compares exported Go signatures & wire contracts in a single file vs baseRef (or oldRel if renamed).
func DetectExportedSignatureBreaksAtBase(ctx context.Context, root, baseRef, filePath, oldRel string, currSrc []byte) []SignatureBreak {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	rel := filePath
	if filepath.IsAbs(filePath) {
		if r, relErr := filepath.Rel(absRoot, filePath); relErr == nil {
			rel = r
		}
	}
	rel = filepath.ToSlash(rel)
	if strings.HasPrefix(rel, "..") || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return nil
	}
	if strings.TrimSpace(baseRef) == "" {
		baseRef = "HEAD"
	}
	compareRel := rel
	if strings.TrimSpace(oldRel) != "" {
		compareRel = filepath.ToSlash(oldRel)
	}
	headSrc, err := runGit(ctx, absRoot, "show", baseRef+":"+compareRel)
	if err != nil || strings.TrimSpace(headSrc) == "" {
		return nil
	}
	pkgRelDir := filepath.ToSlash(filepath.Dir(rel))
	before := extractPackageAPI(map[string][]byte{compareRel: []byte(headSrc)})
	after := extractPackageAPI(map[string][]byte{rel: currSrc})
	return diffPackageAPI(absRoot, pkgRelDir, before, after)
}

// DetectPackageSignatureBreaks compares package-wide Go visibility & wire serialization contracts vs baseRef so
// moving an exported symbol between files in the same package is NOT misreported as a removal.
func DetectPackageSignatureBreaks(ctx context.Context, root, baseRef, pkgRelDir string, currFiles map[string][]byte) []SignatureBreak {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	if strings.TrimSpace(baseRef) == "" {
		baseRef = "HEAD"
	}
	pkgRelDir = filepath.ToSlash(strings.TrimPrefix(strings.TrimSuffix(pkgRelDir, "/"), "./"))
	treePath := pkgRelDir
	if pkgRelDir == "" || pkgRelDir == "." {
		pkgRelDir, treePath = ".", ""
	}
	beforeFiles := loadBasePackageFiles(ctx, absRoot, baseRef, pkgRelDir, treePath)
	if len(beforeFiles) == 0 {
		return nil
	}
	before := extractPackageAPI(beforeFiles)
	if len(before.NonStruct) == 0 && len(before.Structs) == 0 {
		return nil
	}
	diskFiles := loadCurrPackageFiles(absRoot, pkgRelDir, currFiles)
	return diffPackageAPI(absRoot, pkgRelDir, before, extractPackageAPI(diskFiles))
}

func loadBasePackageFiles(ctx context.Context, absRoot, baseRef, pkgRelDir, treePath string) map[string][]byte {
	beforeFiles := make(map[string][]byte)
	lsArgs := []string{"ls-tree", "-z", baseRef}
	if treePath != "" {
		lsArgs = append(lsArgs, treePath+"/")
	}
	out, lsErr := runGit(ctx, absRoot, lsArgs...)
	if lsErr != nil {
		return beforeFiles
	}
	rels, oids := collectPackageTreeEntries(out, pkgRelDir, treePath)
	if len(oids) == 0 {
		return beforeFiles
	}
	blobs := readGitBlobsBatch(ctx, absRoot, oids)
	for i, rel := range rels {
		if b, ok := blobs[i]; ok {
			beforeFiles[rel] = b
		}
	}
	return beforeFiles
}

func collectPackageTreeEntries(lsTreeOut, pkgRelDir, treePath string) ([]string, []string) {
	var rels, oids []string
	for _, rec := range strings.Split(lsTreeOut, "\x00") {
		meta, rel, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		rel = filepath.ToSlash(strings.TrimSpace(rel))
		if !isBasePkgProdGoFile(rel, pkgRelDir, treePath) {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 || fields[1] != "blob" {
			continue
		}
		rels = append(rels, rel)
		oids = append(oids, fields[2])
	}
	return rels, oids
}

func isBasePkgProdGoFile(rel, pkgRelDir, treePath string) bool {
	if rel == "" || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return false
	}
	if treePath == "" && strings.Contains(rel, "/") {
		return false
	}
	return filepath.ToSlash(filepath.Dir(rel)) == pkgRelDir
}

func readGitBlobsBatch(ctx context.Context, absRoot string, oids []string) map[int][]byte {
	out := make(map[int][]byte, len(oids))
	var stdinBuf bytes.Buffer
	for _, oid := range oids {
		stdinBuf.WriteString(oid)
		stdinBuf.WriteByte('\n')
	}
	cmd := gitindex.Command(ctx, absRoot, "", "cat-file", "--batch")
	cmd.Stdin = &stdinBuf
	raw, err := cmd.Output()
	if err != nil {
		return out
	}
	return parseCatFileBatchOutput(raw, len(oids))
}

func parseCatFileBatchOutput(raw []byte, count int) map[int][]byte {
	out := make(map[int][]byte, count)
	off := 0
	for idx := 0; idx < count && off < len(raw); idx++ {
		nl := bytes.IndexByte(raw[off:], '\n')
		if nl < 0 {
			break
		}
		header := string(raw[off : off+nl])
		off += nl + 1
		parts := strings.Fields(header)
		if len(parts) < 3 || parts[1] == "missing" {
			continue
		}
		size, err := strconv.Atoi(parts[2])
		if err != nil || size < 0 || off+size > len(raw) {
			break
		}
		blob := make([]byte, size)
		copy(blob, raw[off:off+size])
		out[idx] = blob
		off += size
		if off < len(raw) && raw[off] == '\n' {
			off++
		}
	}
	return out
}

func loadCurrPackageFiles(absRoot, pkgRelDir string, currFiles map[string][]byte) map[string][]byte {
	diskFiles := make(map[string][]byte)
	pkgDiskDir := absRoot
	if pkgRelDir != "." && pkgRelDir != "" {
		pkgDiskDir = filepath.Join(absRoot, filepath.FromSlash(pkgRelDir))
	}
	readPkgDiskGoFiles(pkgDiskDir, pkgRelDir, diskFiles)
	for rel, src := range currFiles {
		norm := filepath.ToSlash(strings.TrimPrefix(rel, "./"))
		if src == nil {
			delete(diskFiles, norm)
		} else {
			diskFiles[norm] = src
		}
	}
	return diskFiles
}

func readPkgDiskGoFiles(pkgDiskDir, pkgRelDir string, diskFiles map[string][]byte) {
	entries, err := os.ReadDir(pkgDiskDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		rel := name
		if pkgRelDir != "." && pkgRelDir != "" {
			rel = filepath.ToSlash(filepath.Join(pkgRelDir, name))
		}
		if data, fErr := os.ReadFile(filepath.Join(pkgDiskDir, name)); fErr == nil {
			diskFiles[rel] = data
		}
	}
}

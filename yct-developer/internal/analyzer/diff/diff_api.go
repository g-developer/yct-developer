package diff

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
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

type structFieldSpec struct {
	Name     string
	Type     string
	Embedded bool
	Exported bool
	RawTag   string
	WireTags map[string]string // json | yaml | protobuf | db
}

type structContract struct {
	Name     string
	Exported bool
	Fields   map[string]structFieldSpec
	Order    []string
}

func (sc structContract) hasWireTags() bool {
	for _, f := range sc.Fields {
		if len(f.WireTags) > 0 {
			return true
		}
	}
	return false
}

func (sc structContract) summary() string {
	parts := make([]string, 0, len(sc.Order))
	for _, k := range sc.Order {
		f := sc.Fields[k]
		if !f.Exported {
			continue
		}
		seg := f.Name + " " + f.Type
		if f.Embedded {
			seg = f.Type
		}
		if f.RawTag != "" {
			seg = seg + " " + f.RawTag
		}
		parts = append(parts, seg)
	}
	return "struct{" + strings.Join(parts, "; ") + "}"
}

type packageAPI struct {
	PkgName   string
	NonStruct map[string]string         // exported funcs, methods, interfaces, non-struct types, consts, vars
	Structs   map[string]structContract // structs (exported + unexported with wire-tagged exported fields)
}

func extractPackageAPI(files map[string][]byte) packageAPI {
	api := packageAPI{
		NonStruct: make(map[string]string),
		Structs:   make(map[string]structContract),
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		src := files[name]
		if len(src) == 0 {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			continue
		}
		if api.PkgName == "" && f.Name != nil {
			api.PkgName = f.Name.Name
		}
		extractFileAPI(fset, f, &api)
	}
	return api
}

func extractFileAPI(fset *token.FileSet, f *ast.File, api *packageAPI) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			extractFuncDeclAPI(fset, d, api)
		case *ast.GenDecl:
			extractGenDeclAPI(fset, d, api)
		}
	}
}

func extractFuncDeclAPI(fset *token.FileSet, d *ast.FuncDecl, api *packageAPI) {
	if !d.Name.IsExported() {
		return
	}
	key := d.Name.Name
	if d.Recv != nil && len(d.Recv.List) > 0 {
		if rType := astcore.ExprName(d.Recv.List[0].Type); rType != "" {
			if strings.HasPrefix(rType, "*") {
				key = "(" + rType + ")." + d.Name.Name
			} else {
				key = rType + "." + d.Name.Name
			}
		}
	}
	api.NonStruct[key] = normalizeFuncType(d.Type, fset)
}

func extractGenDeclAPI(fset *token.FileSet, d *ast.GenDecl, api *packageAPI) {
	if d.Tok == token.TYPE {
		for _, spec := range d.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok {
				extractTypeSpecAPI(fset, ts, api)
			}
		}
		return
	}
	if d.Tok == token.CONST || d.Tok == token.VAR {
		extractConstOrVarAPI(fset, d, api)
	}
}

func extractTypeSpecAPI(fset *token.FileSet, ts *ast.TypeSpec, api *packageAPI) {
	switch tt := spType(ts).(type) {
	case *ast.InterfaceType:
		if ts.Name.IsExported() {
			api.NonStruct[ts.Name.Name] = extractInterfaceAPISig(fset, tt)
		}
	case *ast.StructType:
		sc := extractStructAPISpec(fset, ts.Name.Name, ts.Name.IsExported(), tt)
		if sc.Exported || sc.hasWireTags() {
			api.Structs[sc.Name] = sc
		}
	default:
		if !ts.Name.IsExported() {
			return
		}
		prefix := "type "
		if ts.Assign != token.NoPos {
			prefix = "alias "
		}
		api.NonStruct[spName(ts)] = prefix + renderNode(fset, tt)
	}
}

func extractInterfaceAPISig(fset *token.FileSet, tt *ast.InterfaceType) string {
	var methods, embedded []string
	if tt.Methods != nil {
		for _, fld := range tt.Methods.List {
			if len(fld.Names) == 0 {
				embedded = append(embedded, renderNode(fset, fld.Type))
				continue
			}
			appendInterfaceFieldMethods(fset, fld, &methods)
		}
	}
	sort.Strings(embedded)
	sort.Strings(methods)
	return "interface{" + strings.Join(append(embedded, methods...), "; ") + "}"
}

func appendInterfaceFieldMethods(fset *token.FileSet, fld *ast.Field, methods *[]string) {
	if ft, ok := fld.Type.(*ast.FuncType); ok {
		sig := strings.TrimPrefix(normalizeFuncType(ft, fset), "func")
		for _, nm := range fld.Names {
			*methods = append(*methods, nm.Name+sig)
		}
		return
	}
	tStr := renderNode(fset, fld.Type)
	for _, nm := range fld.Names {
		*methods = append(*methods, nm.Name+" "+tStr)
	}
}

func extractStructAPISpec(fset *token.FileSet, name string, exported bool, tt *ast.StructType) structContract {
	sc := structContract{Name: name, Exported: exported, Fields: make(map[string]structFieldSpec)}
	if tt.Fields == nil {
		return sc
	}
	for _, fld := range tt.Fields.List {
		addStructFieldSpec(fset, fld, &sc)
	}
	return sc
}

func addStructFieldSpec(fset *token.FileSet, fld *ast.Field, sc *structContract) {
	rawTag := ""
	if fld.Tag != nil {
		rawTag = strings.TrimSpace(fld.Tag.Value)
	}
	wireTags := extractWireTags(rawTag)
	if len(fld.Names) == 0 {
		addEmbeddedStructField(fset, fld, rawTag, wireTags, sc)
		return
	}
	tStr := renderNode(fset, fld.Type)
	for _, nm := range fld.Names {
		if !nm.IsExported() {
			continue
		}
		sc.Fields[nm.Name] = structFieldSpec{
			Name: nm.Name, Type: tStr, Exported: true, RawTag: rawTag, WireTags: wireTags,
		}
		sc.Order = append(sc.Order, nm.Name)
	}
}

func addEmbeddedStructField(fset *token.FileSet, fld *ast.Field, rawTag string, wireTags map[string]string, sc *structContract) {
	baseName := astcore.ExprName(fld.Type)
	if idx := strings.LastIndex(baseName, "."); idx >= 0 {
		baseName = baseName[idx+1:]
	}
	baseName = strings.TrimPrefix(baseName, "*")
	exp := baseName != "" && token.IsExported(baseName)
	if !exp && len(wireTags) == 0 {
		return
	}
	typeStr := renderNode(fset, fld.Type)
	sc.Fields[typeStr] = structFieldSpec{
		Name: typeStr, Type: typeStr, Embedded: true, Exported: exp, RawTag: rawTag, WireTags: wireTags,
	}
	sc.Order = append(sc.Order, typeStr)
}

func extractConstOrVarAPI(fset *token.FileSet, d *ast.GenDecl, api *packageAPI) {
	kindPrefix := "const "
	if d.Tok == token.VAR {
		kindPrefix = "var "
	}
	prevConstType := ""
	for _, spec := range d.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		prevConstType = extractValueSpecAPI(fset, d.Tok, vs, kindPrefix, prevConstType, api)
	}
}

func extractValueSpecAPI(fset *token.FileSet, tok token.Token, vs *ast.ValueSpec, kindPrefix, prevConstType string, api *packageAPI) string {
	for i, nm := range vs.Names {
		var valExpr ast.Expr
		if i < len(vs.Values) {
			valExpr = vs.Values[i]
		} else if len(vs.Values) == 1 && len(vs.Names) > 1 {
			valExpr = vs.Values[0]
		}
		inferred := inferConstOrVarType(fset, vs.Type, valExpr, prevConstType)
		if tok == token.CONST && inferred != "" {
			prevConstType = inferred
		}
		if nm.IsExported() {
			api.NonStruct[nm.Name] = kindPrefix + inferred
		}
	}
	return prevConstType
}

func normalizeTypeList(fl *ast.FieldList, fset *token.FileSet) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fl.List))
	for _, f := range fl.List {
		t := renderNode(fset, f.Type)
		for i := 0; i < max(1, len(f.Names)); i++ {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, ", ")
}

func normalizeFuncType(ft *ast.FuncType, fset *token.FileSet) string {
	if ft == nil {
		return ""
	}
	tparams := ""
	if ft.TypeParams != nil && len(ft.TypeParams.List) > 0 {
		tparams = "[" + renderNode(fset, ft.TypeParams) + "]"
	}
	params := normalizeTypeList(ft.Params, fset)
	results := normalizeTypeList(ft.Results, fset)
	if results == "" {
		return fmt.Sprintf("func%s(%s)", tparams, params)
	}
	if strings.Contains(results, ",") || (ft.Results != nil && len(ft.Results.List) > 1) {
		return fmt.Sprintf("func%s(%s) (%s)", tparams, params, results)
	}
	return fmt.Sprintf("func%s(%s) %s", tparams, params, results)
}

func spType(ts *ast.TypeSpec) ast.Expr { return ts.Type }
func spName(ts *ast.TypeSpec) string   { return ts.Name.Name }

func renderNode(fset *token.FileSet, n any) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, n); err != nil {
		return ""
	}
	return buf.String()
}

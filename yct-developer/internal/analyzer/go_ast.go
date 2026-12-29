package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotypes"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

type candidateResource struct {
	kind string
	name string
	pos  token.Pos
}

type visitorMeta struct {
	fnName           string
	hasReceiverOrExp bool
	returnsTx        bool
	funcHasSyncTool  bool
	funcUsesOnce     bool
	mathRandAlias    string
	cryptoRandAlias  string
	modernGoTimerGC  bool
	hasLimitReader   bool
	parentHasStopper bool
}

type visitorAliases struct {
	constStrVars       map[string]bool
	staticMapVars      map[string]bool
	smallConstSlices   map[string]bool
	batchResultVars    map[string]bool
	pkgVarNames        map[string]bool
	pkgHelpers         gotypes.PkgHelperFacts
	txRollbackHelpers  map[string]bool
	fixedGlobalArrays  map[string]token.Pos
	writtenFixedArrays map[string]bool
}

type visitorResources struct {
	taintedSQLVars    map[string]bool
	returnedNames     map[string]bool
	resourceAliases   map[string][]string
	directBodyAliases map[string][]string
	closedResources   map[string]bool
	errCheckedRows    map[string]bool
	resources         []candidateResource
	seenElseIf        map[*ast.IfStmt]bool
}

type visitorCallbacks struct {
	res        *FileAnalysis
	addTag     func(string)
	addFinding func(string, token.Pos, string, string, string)
}

type visitorWalkState struct {
	loopDepth        int
	dynamicLoopDepth int
	deferDepth       int
	cleanupDepth     int
}

type funcAuditVisitor struct {
	visitorMeta
	visitorAliases
	visitorResources
	visitorCallbacks
	visitorWalkState
}

var stdlibInterfaceMethods = map[string][]string{
	"error":                    {"Error"},
	"io.Reader":                {"Read"},
	"io.Writer":                {"Write"},
	"io.Closer":                {"Close"},
	"io.Seeker":                {"Seek"},
	"io.ReadWriter":            {"Read", "Write"},
	"io.ReadCloser":            {"Read", "Close"},
	"io.WriteCloser":           {"Write", "Close"},
	"io.ReadWriteCloser":       {"Read", "Write", "Close"},
	"io.ReadSeeker":            {"Read", "Seek"},
	"io.WriteSeeker":           {"Write", "Seek"},
	"io.ReadWriteSeeker":       {"Read", "Write", "Seek"},
	"io.ReaderAt":              {"ReadAt"},
	"io.WriterAt":              {"WriteAt"},
	"io.ByteReader":            {"ReadByte"},
	"io.ByteWriter":            {"WriteByte"},
	"io.ByteScanner":           {"ReadByte", "UnreadByte"},
	"io.RuneReader":            {"ReadRune"},
	"io.RuneScanner":           {"ReadRune", "UnreadRune"},
	"io.StringWriter":          {"WriteString"},
	"io.WriterTo":              {"WriteTo"},
	"io.ReaderFrom":            {"ReadFrom"},
	"fmt.Stringer":             {"String"},
	"fmt.GoStringer":           {"GoString"},
	"context.Context":          {"Deadline", "Done", "Err", "Value"},
	"http.Handler":             {"ServeHTTP"},
	"http.ResponseWriter":      {"Header", "Write", "WriteHeader"},
	"http.Flusher":             {"Flush"},
	"http.Hijacker":            {"Hijack"},
	"sort.Interface":           {"Len", "Less", "Swap"},
	"fs.FS":                    {"Open"},
	"fs.File":                  {"Stat", "Read", "Close"},
	"fs.ReadDirFS":             {"Open", "ReadDir"},
	"fs.StatFS":                {"Open", "Stat"},
	"encoding.TextMarshaler":   {"MarshalText"},
	"encoding.TextUnmarshaler": {"UnmarshalText"},
	"encoding.BinaryMarshaler": {"MarshalBinary"},
	"json.Marshaler":           {"MarshalJSON"},
	"json.Unmarshaler":         {"UnmarshalJSON"},
	"driver.Valuer":            {"Value"},
	"sql.Scanner":              {"Scan"},
}

var goPredeclaredNonIfaceTypes = map[string]bool{
	"bool": true, "byte": true, "complex64": true, "complex128": true,
	"float32": true, "float64": true, "int": true, "int8": true, "int16": true,
	"int32": true, "int64": true, "rune": true, "string": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
	"uintptr": true, "comparable": true,
}

// AnalyzeGoFile parses a Go source file from disk (or src if non-nil) and inspects it.
func AnalyzeGoFile(path string, src []byte, rt policy.RuntimeConfig) (FileAnalysis, error) {
	return AnalyzeGoFileInRepo("", path, src, rt)
}

// AnalyzeGoFileInRepo parses a Go file, matching layer rules against repo-relative paths when repoRoot is non-empty.
func AnalyzeGoFileInRepo(repoRoot, path string, src []byte, rt policy.RuntimeConfig) (FileAnalysis, error) {
	if src == nil {
		var err error
		src, err = os.ReadFile(path)
		if err != nil {
			return FileAnalysis{}, err
		}
	}
	cls := NewRepoFileClassifier(repoRoot, rt).ClassifyFile(path, src)
	return AnalyzeGoFileWithClassification(repoRoot, path, src, rt, cls)
}

type pendingStructSpec struct {
	ts *ast.TypeSpec
	st *ast.StructType
}

type fileAuditScratch struct {
	rt                 policy.RuntimeConfig
	fset               *token.FileSet
	layerPath          string
	pkgIfacesMap       map[string]*ast.InterfaceType
	pkgConstStrs       map[string]bool
	mutatedPkgIdents   map[string]bool
	fixedGlobalArrays  map[string]token.Pos
	writtenFixedArrays map[string]bool
	localTypeTouched   map[string]bool
	typeDeclPos        map[string]token.Pos
	pendingStructs     []pendingStructSpec
	auditInput         funcAuditInput
}

// AnalyzeGoFileWithClassification parses a Go file with a precomputed FileClassification.
// Vendored files are skipped; generated files still parse (for build/SQL/wire) but skip style/security heuristics;
// test/fixture files keep syntax/compile checks while skipping production secret/resource gates.
func AnalyzeGoFileWithClassification(repoRoot, path string, src []byte, rt policy.RuntimeConfig, cls FileClassification) (FileAnalysis, error) {
	return AnalyzeGoFileWithResolver(repoRoot, path, src, rt, cls, nil)
}

// AnalyzeGoFileWithResolver parses and analyzes a Go file using an optional shared TxPackageResolver.
func AnalyzeGoFileWithResolver(repoRoot, path string, src []byte, rt policy.RuntimeConfig, cls FileClassification, txResolver *TxPackageResolver) (FileAnalysis, error) {
	if src == nil {
		var err error
		if src, err = os.ReadFile(path); err != nil {
			return FileAnalysis{}, err
		}
	}
	classPolicy := astcore.GoClassRegistry[cls.Classification]
	if classPolicy.SkipParse {
		return FileAnalysis{File: path, Classification: cls}, nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return FileAnalysis{}, err
	}
	res := FileAnalysis{
		File:           path,
		Package:        f.Name.Name,
		IsTest:         classPolicy.IsTest || strings.HasSuffix(path, "_test.go"),
		Classification: cls,
	}
	if classPolicy.GeneratedDeclsOnly {
		collectGeneratedGoDecls(f, &res)
		return res, nil
	}
	if classPolicy.CollectComplexity && !res.IsTest && astcore.OrdinaryGoComplexityScope(f) {
		res.InitFunctionComplexity()
	}
	runFirstPartyGoAudit(firstPartyGoAuditInput{
		repoRoot: repoRoot, path: path, fset: fset, file: f, rt: rt, txResolver: txResolver, res: &res,
	})
	return res, nil
}

func collectGeneratedGoDecls(f *ast.File, res *FileAnalysis) {
	for _, imp := range f.Imports {
		if imp != nil && imp.Path != nil {
			res.Imports = append(res.Imports, strings.Trim(imp.Path.Value, `"`))
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			collectGeneratedTypeDecls(d, res)
		case *ast.FuncDecl:
			res.Functions = append(res.Functions, d.Name.Name)
			res.DeclaredSymbols = append(res.DeclaredSymbols, d.Name.Name)
			if d.Name.IsExported() {
				res.ExportedDecls = append(res.ExportedDecls, d.Name.Name)
			}
		}
	}
}

func collectGeneratedTypeDecls(d *ast.GenDecl, res *FileAnalysis) {
	for _, spec := range d.Specs {
		if ts, ok := spec.(*ast.TypeSpec); ok {
			res.DeclaredSymbols = append(res.DeclaredSymbols, ts.Name.Name)
			if ts.Name.IsExported() {
				res.ExportedDecls = append(res.ExportedDecls, ts.Name.Name)
			}
		}
	}
}

type firstPartyGoAuditInput struct {
	repoRoot   string
	path       string
	fset       *token.FileSet
	file       *ast.File
	rt         policy.RuntimeConfig
	txResolver *TxPackageResolver
	res        *FileAnalysis
}

func runFirstPartyGoAudit(in firstPartyGoAuditInput) {
	repoRoot, path, fset, f, rt, txResolver, res := in.repoRoot, in.path, in.fset, in.file, in.rt, in.txResolver, in.res
	layerPath := astcore.ResolveLayerRelPath(repoRoot, path)
	lineComments := astcore.CollectCommentAllows(fset, f)
	tagSet := make(map[string]struct{})
	addTag := func(tag string) { tagSet[tag] = struct{}{} }
	addFindingWithRelated := astcore.NewGoFindingAdder(path, fset, lineComments, res)
	addFinding := func(ruleID string, pos token.Pos, sym, msg, conf string) {
		addFindingWithRelated(ruleID, pos, sym, msg, conf, nil)
	}

	pkgASTFiles := astcore.CollectPackageNonTestFilesWithPos(path, fset, f)
	pkgFiles := astcore.ExtractPackageASTFiles(pkgASTFiles)
	pkgConstStrs, pkgStaticMaps, pkgIfaceNames, pkgVarNames := collectPackageSymbolsFromFiles(path, f, pkgFiles)
	pkgHelpers := gotypes.CollectPkgHelperFacts(pkgFiles)
	pkgHelpers.IoImports = GoFileImports(f)
	pkgMethodCounts, pkgMethodLocs := astcore.CollectPackageMethodStats(pkgASTFiles)
	if txResolver == nil {
		txResolver = gotx.NewDefaultDiskTxResolver(repoRoot, path, fset, pkgASTFiles)
	}
	if !res.IsTest {
		res.PatternEvidence = design.CollectPatternEvidence(fset, f, pkgFiles)
		for _, ev := range res.PatternEvidence {
			res.HasStrategyConstruct = res.HasStrategyConstruct || ev.Strategy
			res.HasFactoryFunc = res.HasFactoryFunc || ev.Factory
		}
		res.Imports = design.CheckLayerImports(layerPath, f, rt, addTag, addFinding)
	}
	res.ReferencedSymbols = collectReferencedSymbols(f)

	scratch := newFileAuditScratch(fileAuditScratchInput{
		path: path, layerPath: layerPath, fset: fset, file: f, rt: rt, txResolver: txResolver,
		pkg: fileAuditPkgInput{
			files: pkgFiles, constStrs: pkgConstStrs, staticMaps: pkgStaticMaps,
			ifaceNames: pkgIfaceNames, varNames: pkgVarNames, helpers: pkgHelpers,
		},
		addTag: addTag, addFinding: addFinding,
	})
	for _, decl := range f.Decls {
		inspectFileDecl(fset, f, decl, res, &scratch)
	}
	finalizeFileAudit(pkgASTFiles, pkgMethodCounts, pkgMethodLocs, &scratch, res, addFindingWithRelated)
	res.Tags = sortedTagKeys(tagSet)
}

type fileAuditPkgInput struct {
	files                                       []*ast.File
	constStrs, staticMaps, ifaceNames, varNames map[string]bool
	helpers                                     gotypes.PkgHelperFacts
}

type fileAuditScratchInput struct {
	path, layerPath string
	fset            *token.FileSet
	file            *ast.File
	rt              policy.RuntimeConfig
	txResolver      *TxPackageResolver
	pkg             fileAuditPkgInput
	addTag          func(string)
	addFinding      func(string, token.Pos, string, string, string)
}

func newFileAuditScratch(in fileAuditScratchInput) fileAuditScratch {
	mathRandAlias, cryptoRandAlias := resolveRandAliases(in.file)
	fixedGlobalArrays := make(map[string]token.Pos)
	writtenFixedArrays := make(map[string]bool)
	return fileAuditScratch{
		rt:                 in.rt,
		fset:               in.fset,
		layerPath:          in.layerPath,
		pkgIfacesMap:       collectPackageInterfaceTypes(in.pkg.files),
		pkgConstStrs:       in.pkg.constStrs,
		mutatedPkgIdents:   collectMutatedOrEscapedPackageIdents(in.pkg.files, in.file, collectUnexportedCollectionLiteralNames(in.pkg.files)),
		fixedGlobalArrays:  fixedGlobalArrays,
		writtenFixedArrays: writtenFixedArrays,
		localTypeTouched:   make(map[string]bool),
		typeDeclPos:        make(map[string]token.Pos),
		auditInput: funcAuditInput{
			rt: in.rt, filePath: in.layerPath, mathRandAlias: mathRandAlias, cryptoRandAlias: cryptoRandAlias,
			modernGoTimerGC: repoUsesModernGoTimers(filepath.Dir(in.path)),
			txResolver:      in.txResolver,
			pkg: funcAuditPkgContext{
				constStrs: in.pkg.constStrs, staticMaps: in.pkg.staticMaps, ifaceNames: in.pkg.ifaceNames, varNames: in.pkg.varNames,
				smallConstSlices: collectPackageSmallConstSlices(in.pkg.files), helpers: in.pkg.helpers,
				fixedGlobalArrays: fixedGlobalArrays, writtenFixedArrays: writtenFixedArrays,
			},
			addTag: in.addTag, addFinding: in.addFinding,
		},
	}
}

func inspectFileDecl(fset *token.FileSet, f *ast.File, decl ast.Decl, res *FileAnalysis, sc *fileAuditScratch) {
	switch d := decl.(type) {
	case *ast.GenDecl:
		inspectTopGenDecl(d, res, sc)
	case *ast.FuncDecl:
		fnName := d.Name.Name
		res.Functions = append(res.Functions, fnName)
		res.DeclaredSymbols = append(res.DeclaredSymbols, fnName)
		if recvType := astcore.ReceiverTypeName(d.Recv); recvType != "" {
			res.DeclaredSymbols = append(res.DeclaredSymbols, recvType+"."+fnName)
			sc.localTypeTouched[recvType] = true
			if _, exists := sc.typeDeclPos[recvType]; !exists {
				sc.typeDeclPos[recvType] = d.Pos()
			}
		}
		if d.Name.IsExported() {
			res.ExportedDecls = append(res.ExportedDecls, fnName)
			sc.auditInput.addTag("exported_api")
		}
		analyzeFuncDecl(fset, f, d, res, sc.auditInput)
	}
}

func inspectTopGenDecl(d *ast.GenDecl, res *FileAnalysis, sc *fileAuditScratch) {
	for _, spec := range d.Specs {
		if ts, ok := spec.(*ast.TypeSpec); ok {
			inspectTopTypeSpec(ts, res, sc)
		}
		if d.Tok == token.VAR && !res.IsTest {
			if vs, ok := spec.(*ast.ValueSpec); ok {
				inspectTopVarSpec(d, vs, res, sc)
			}
		}
	}
}

func inspectTopTypeSpec(ts *ast.TypeSpec, res *FileAnalysis, sc *fileAuditScratch) {
	res.DeclaredSymbols = append(res.DeclaredSymbols, ts.Name.Name)
	sc.typeDeclPos[ts.Name.Name] = ts.Pos()
	sc.localTypeTouched[ts.Name.Name] = true
	if iface, isIface := ts.Type.(*ast.InterfaceType); isIface && !res.IsTest {
		sc.auditInput.addTag("interface")
		res.DeclaredIfaces = append(res.DeclaredIfaces, ts.Name.Name)
		maxIface := sc.rt.EffectiveThresholds().MaxInterfaceMethods
		if methodCnt, isConstraint := countInterfaceMethods(iface, sc.pkgIfacesMap); !isConstraint && methodCnt > maxIface {
			sc.auditInput.addFinding(policy.RuleLargeInterfaceISP, ts.Pos(), ts.Name.Name,
				fmt.Sprintf("interface %s declares %d methods (>%d); prefer smaller consumer-side interfaces (ISP)", ts.Name.Name, methodCnt, maxIface),
				"medium")
		}
	}
	if st, isStruct := ts.Type.(*ast.StructType); isStruct && !res.IsTest {
		markStructMutexFields(st, res)
		sc.pendingStructs = append(sc.pendingStructs, pendingStructSpec{ts: ts, st: st})
	}
	if ts.Name.IsExported() {
		res.ExportedDecls = append(res.ExportedDecls, ts.Name.Name)
		sc.auditInput.addTag("exported_api")
	}
}

func markStructMutexFields(st *ast.StructType, res *FileAnalysis) {
	if st.Fields == nil {
		return
	}
	for _, fld := range st.Fields.List {
		if isSyncMutexExpr(fld.Type) {
			res.HasMutex = true
			res.HasConcurrency = true
		}
	}
}

func inspectTopVarSpec(d *ast.GenDecl, vs *ast.ValueSpec, res *FileAnalysis, sc *fileAuditScratch) {
	if hasGoEmbedComment(d.Doc) || hasGoEmbedComment(vs.Doc) {
		return
	}
	for i, nameIdent := range vs.Names {
		if nameIdent.Name == "_" {
			continue
		}
		res.DeclaredSymbols = append(res.DeclaredSymbols, nameIdent.Name)
		var rhs ast.Expr
		if i < len(vs.Values) {
			rhs = vs.Values[i]
		}
		if isFixedLengthArrayType(vs.Type, rhs) {
			sc.fixedGlobalArrays[nameIdent.Name] = nameIdent.Pos()
		}
		if shouldFlagMutableGlobalVar(nameIdent, vs.Type, rhs, sc) {
			sc.auditInput.addTag("global_state")
			sc.auditInput.addFinding(policy.RuleMutableGlobalState, nameIdent.Pos(), nameIdent.Name,
				"mutable global variable "+nameIdent.Name+" risks shared state coupling or concurrent map races",
				"medium")
		}
	}
}

func shouldFlagMutableGlobalVar(nameIdent *ast.Ident, typ, rhs ast.Expr, sc *fileAuditScratch) bool {
	if nameIdent.IsExported() {
		return isMutableGlobalExpr(typ, rhs, sc.pkgConstStrs)
	}
	// Suppress unexported non-empty literal lookup tables proven read-only across the package.
	isColGlobal := isMutableCollectionGlobal(typ, rhs, sc.pkgConstStrs)
	readOnlyTable := isColGlobal && isNonEmptyCollectionLiteral(typ, rhs) && !sc.mutatedPkgIdents[nameIdent.Name]
	return isColGlobal && !readOnlyTable
}

func finalizeFileAudit(
	pkgASTFiles []astcore.PkgASTFile,
	pkgMethodCounts map[string]int,
	pkgMethodLocs map[string][]RelatedLocation,
	sc *fileAuditScratch,
	res *FileAnalysis,
	addFindingWithRelated func(string, token.Pos, string, string, string, []RelatedLocation),
) {
	if res.FunctionComplexityLen() != 0 {
		for _, sibling := range pkgASTFiles[1:] {
			excludeSiblingComplexitySymbols(res, sibling.File)
		}
	}
	if res.IsTest {
		return
	}
	for _, ps := range sc.pendingStructs {
		design.CheckStructCohesionAndMoneyFloat(design.StructCohesionCheckInput{
			FilePath: sc.layerPath, Fset: sc.fset, Ts: ps.ts, St: ps.st,
			MethodCount: pkgMethodCounts[ps.ts.Name.Name], Rt: sc.rt,
			AddTag: sc.auditInput.addTag, AddFindingWithRelated: addFindingWithRelated,
		})
	}
	maxMethods := sc.rt.EffectiveThresholds().MaxTypeMethods
	for typeName, cnt := range pkgMethodCounts {
		if cnt > maxMethods && sc.localTypeTouched[typeName] {
			sc.auditInput.addTag("srp")
			addFindingWithRelated(policy.RuleGodStructSRP, sc.typeDeclPos[typeName], typeName,
				"type "+typeName+" defines "+strconv.Itoa(cnt)+" package methods (> threshold "+strconv.Itoa(maxMethods)+"); split cohesive capabilities (SRP)",
				"medium", pkgMethodLocs[typeName])
		}
	}
	gotypes.CheckSemanticFilePatternsWithHelpers(gotypes.SemanticFileAuditInput{
		Path: sc.layerPath, Fset: sc.fset, File: pkgASTFiles[0].File, Rt: sc.rt,
		TxResolver: sc.auditInput.txResolver,
		PkgHelpers: sc.auditInput.pkg.helpers, AddTag: sc.auditInput.addTag, AddFinding: sc.auditInput.addFinding,
	})
}

func excludeSiblingComplexitySymbols(res *FileAnalysis, siblingFile *ast.File) {
	for _, decl := range siblingFile.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			// 其他文件的当前内容只能排除已发现的同名声明。
			res.ExcludeFunctionComplexity(astcore.ComplexitySymbol(fn))
		}
	}
}

func sortedTagKeys(tagSet map[string]struct{}) []string {
	tags := make([]string, 0, len(tagSet))
	for k := range tagSet {
		tags = append(tags, k)
	}
	sort.Strings(tags)
	return tags
}

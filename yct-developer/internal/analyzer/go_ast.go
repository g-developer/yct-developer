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

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// RelatedLocation links a finding (such as package-wide god_struct_srp) to secondary symbol locations
// so diff-hunk filtering can detect when a change expands an existing type.
type RelatedLocation struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Finding describes a deterministic static finding emitted by the AST analyzer.
type Finding struct {
	RuleID           string            `json:"rule_id"`
	File             string            `json:"file"`
	Line             int               `json:"line"`
	Symbol           string            `json:"symbol,omitempty"`
	Message          string            `json:"message"`
	Waived           bool              `json:"waived,omitempty"`
	WaiveNote        string            `json:"waive_note,omitempty"`
	Confidence       string            `json:"confidence"` // high | medium
	RelatedLocations []RelatedLocation `json:"-"`
	HeldLock         string            `json:"-"`
	RawMessages      []string          `json:"-"`
	complexitySymbol string
}

// FileAnalysis summarizes extracted AST signals, exported symbols, and findings.
type FileAnalysis struct {
	File                 string                           `json:"file"`
	Package              string                           `json:"package"`
	IsTest               bool                             `json:"is_test"`
	Classification       FileClassification               `json:"classification,omitempty"`
	HasConcurrency       bool                             `json:"has_concurrency"`
	HasMutex             bool                             `json:"has_mutex,omitempty"`
	HasSQLTx             bool                             `json:"has_sql_tx,omitempty"`
	HasSQLRead           bool                             `json:"has_sql_read,omitempty"`
	HasGoroutine         bool                             `json:"has_goroutine,omitempty"`
	HasDeferInLoop       bool                             `json:"has_defer_in_loop,omitempty"`
	HasHTTPClient        bool                             `json:"has_http_client,omitempty"`
	HasFloatMoney        bool                             `json:"has_float_money,omitempty"`
	HasWeakCrypto        bool                             `json:"has_weak_crypto,omitempty"`
	HasLayerViolation    bool                             `json:"has_layer_violation,omitempty"`
	HasSyncOnce          bool                             `json:"has_sync_once,omitempty"`
	HasFactoryFunc       bool                             `json:"has_factory_func,omitempty"`
	HasStrategyConstruct bool                             `json:"has_strategy_construct,omitempty"`
	PatternEvidence      []PatternEvidence                `json:"-"`
	Imports              []string                         `json:"imports,omitempty"`
	Tags                 []string                         `json:"tags"`
	ExportedDecls        []string                         `json:"exported_decls,omitempty"`
	DeclaredSymbols      []string                         `json:"declared_symbols,omitempty"`
	DeclaredIfaces       []string                         `json:"declared_ifaces,omitempty"`
	Functions            []string                         `json:"functions,omitempty"`
	CalledSymbols        []string                         `json:"called_symbols,omitempty"`
	ReferencedSymbols    []string                         `json:"referenced_symbols,omitempty"`
	Findings             []Finding                        `json:"findings,omitempty"`
	functionComplexity   map[string][]*ComplexityMeasures `json:"-"`
}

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
	pkgHelpers         pkgHelperFacts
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

type pkgASTFile struct {
	path string
	fset *token.FileSet
	file *ast.File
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

type goClassPolicy struct {
	skipParse          bool
	isTest             bool
	collectComplexity  bool
	generatedDeclsOnly bool
}

var goClassRegistry = map[FileClass]goClassPolicy{
	FileClassVendored:    {skipParse: true},
	FileClassMinified:    {skipParse: true},
	FileClassTestFixture: {isTest: true},
	FileClassFirstParty:  {collectComplexity: true},
	FileClassGenerated:   {generatedDeclsOnly: true},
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
	classPolicy := goClassRegistry[cls.Classification]
	if classPolicy.skipParse {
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
		IsTest:         classPolicy.isTest || strings.HasSuffix(path, "_test.go"),
		Classification: cls,
	}
	if classPolicy.generatedDeclsOnly {
		collectGeneratedGoDecls(f, &res)
		return res, nil
	}
	if classPolicy.collectComplexity && !res.IsTest && ordinaryGoComplexityScope(f) {
		res.functionComplexity = make(map[string][]*ComplexityMeasures)
	}
	runFirstPartyGoAudit(firstPartyGoAuditInput{
		repoRoot: repoRoot, path: path, fset: fset, file: f, rt: rt, txResolver: txResolver, res: &res,
	})
	return res, nil
}

func resolveLayerRelPath(repoRoot, path string) string {
	layerPath := filepath.ToSlash(path)
	if repoRoot == "" {
		return layerPath
	}
	absRoot, err1 := filepath.Abs(repoRoot)
	absFile, err2 := filepath.Abs(path)
	if err1 == nil && err2 == nil {
		if rel, relErr := filepath.Rel(absRoot, absFile); relErr == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return layerPath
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
	layerPath := resolveLayerRelPath(repoRoot, path)
	lineComments := collectCommentAllows(fset, f)
	tagSet := make(map[string]struct{})
	addTag := func(tag string) { tagSet[tag] = struct{}{} }
	addFindingWithRelated := newGoFindingAdder(path, fset, lineComments, res)
	addFinding := func(ruleID string, pos token.Pos, sym, msg, conf string) {
		addFindingWithRelated(ruleID, pos, sym, msg, conf, nil)
	}

	pkgASTFiles := collectPackageNonTestFilesWithPos(path, fset, f)
	pkgFiles := extractPackageASTFiles(pkgASTFiles)
	pkgConstStrs, pkgStaticMaps, pkgIfaceNames, pkgVarNames := collectPackageSymbolsFromFiles(path, f, pkgFiles)
	pkgHelpers := collectPkgHelperFacts(pkgFiles)
	pkgHelpers.ioImports = GoFileImports(f)
	pkgMethodCounts, pkgMethodLocs := collectPackageMethodStats(pkgASTFiles)
	if txResolver == nil {
		txResolver = newDefaultDiskTxResolver(repoRoot, path, fset, pkgASTFiles)
	}
	if !res.IsTest {
		res.PatternEvidence = collectPatternEvidence(fset, f, pkgFiles)
		for _, ev := range res.PatternEvidence {
			res.HasStrategyConstruct = res.HasStrategyConstruct || ev.Strategy
			res.HasFactoryFunc = res.HasFactoryFunc || ev.Factory
		}
		res.Imports = checkLayerImports(layerPath, f, rt, addTag, addFinding)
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

func newDefaultDiskTxResolver(repoRoot, path string, fset *token.FileSet, pkgASTFiles []pkgASTFile) *TxPackageResolver {
	root := repoRoot
	if root == "" {
		if mr := GoModuleRoot(filepath.Dir(path)); mr != "" {
			root = mr
		} else {
			root = filepath.Dir(path)
		}
	}
	relHint := resolveLayerRelPath(root, path)
	r := NewTxPackageResolver(NewDiskGoSourceReader(root, nil, nil), relHint)
	for _, pf := range pkgASTFiles {
		pfRel := resolveLayerRelPath(root, pf.path)
		r.SeedFile(pfRel, pf.fset, pf.file)
	}
	return r
}

type fileAuditPkgInput struct {
	files                                       []*ast.File
	constStrs, staticMaps, ifaceNames, varNames map[string]bool
	helpers                                     pkgHelperFacts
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

func newGoFindingAdder(
	path string,
	fset *token.FileSet,
	lineComments map[int]policy.InlineAllow,
	res *FileAnalysis,
) func(string, token.Pos, string, string, string, []RelatedLocation) {
	normPath := filepath.ToSlash(path)
	return func(ruleID string, pos token.Pos, sym, msg, conf string, related []RelatedLocation) {
		line := fset.Position(pos).Line
		finding := Finding{
			RuleID: ruleID, File: normPath, Line: line, Symbol: sym, Message: msg, Confidence: conf, RelatedLocations: related,
		}
		if allow, ok := lineComments[line]; ok && allow.RuleID == ruleID {
			finding.Waived, finding.WaiveNote = true, allow.Reason
		} else if allow, ok := lineComments[line-1]; ok && allow.RuleID == ruleID {
			finding.Waived, finding.WaiveNote = true, allow.Reason
		}
		markAnalysisRuleFlags(ruleID, res)
		res.Findings = append(res.Findings, finding)
	}
}

func markAnalysisRuleFlags(ruleID string, res *FileAnalysis) {
	switch ruleID {
	case policy.RuleFloatForMoneyRisk:
		res.HasFloatMoney = true
	case policy.RuleDependencyLayerRisk:
		res.HasLayerViolation = true
	case policy.RuleWeakCryptoRand, policy.RuleHardcodedFallbackSecret:
		res.HasWeakCrypto = true
	case policy.RuleHTTPNoTimeout:
		res.HasHTTPClient = true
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
		if recvType := receiverTypeName(d.Recv); recvType != "" {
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
	pkgASTFiles []pkgASTFile,
	pkgMethodCounts map[string]int,
	pkgMethodLocs map[string][]RelatedLocation,
	sc *fileAuditScratch,
	res *FileAnalysis,
	addFindingWithRelated func(string, token.Pos, string, string, string, []RelatedLocation),
) {
	if len(res.functionComplexity) != 0 {
		for _, sibling := range pkgASTFiles[1:] {
			excludeSiblingComplexitySymbols(res.functionComplexity, sibling.file)
		}
	}
	if res.IsTest {
		return
	}
	for _, ps := range sc.pendingStructs {
		checkStructCohesionAndMoneyFloat(structCohesionCheckInput{
			filePath: sc.layerPath, fset: sc.fset, ts: ps.ts, st: ps.st,
			methodCount: pkgMethodCounts[ps.ts.Name.Name], rt: sc.rt,
			addTag: sc.auditInput.addTag, addFindingWithRelated: addFindingWithRelated,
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
	checkSemanticFilePatternsWithHelpers(semanticFileAuditInput{
		path: sc.layerPath, fset: sc.fset, file: pkgASTFiles[0].file, rt: sc.rt,
		txResolver: sc.auditInput.txResolver,
		pkgHelpers: sc.auditInput.pkg.helpers, addTag: sc.auditInput.addTag, addFinding: sc.auditInput.addFinding,
	})
}

func excludeSiblingComplexitySymbols(compMap map[string][]*ComplexityMeasures, siblingFile *ast.File) {
	for _, decl := range siblingFile.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			// 其他文件的当前内容只能排除已发现的同名声明。
			delete(compMap, complexitySymbol(fn))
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

func collectCommentAllows(fset *token.FileSet, f *ast.File) map[int]policy.InlineAllow {
	out := make(map[int]policy.InlineAllow)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if allow, ok := policy.ParseInlineAllow(c.Text); ok {
				out[fset.Position(c.Pos()).Line] = allow
			}
		}
	}
	return out
}

package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/arch"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/bridge"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/linux"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/perf"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// AnalyzeGoFile extracts cross-language high-level signals across all 6 domains from Go source using go/ast.
func AnalyzeGoFile(relPath string, src []byte) []protocol.HighLevelSignal {
	signals, _ := AnalyzeGoFileWithOwnership(relPath, src, nil)
	return signals
}

func inspectGoFileImports(
	relPath string,
	fset *token.FileSet,
	pf *ast.File,
	th policy.StructuralThresholds,
	add astutil.GoFileAddFn,
	signals *[]protocol.HighLevelSignal,
) string {
	lowPath := strings.ToLower("/" + strings.TrimPrefix(relPath, "/"))
	isDomainLayer := protocol.IsDomainLayerPath(lowPath)
	currentModule := protocol.ExtractFeatureDomainName(relPath)

	if len(pf.Imports) >= th.MaxFileImports {
		add(protocol.SigArchExcessiveFanOut, protocol.DomainArchitecture, "package "+pf.Name.Name, 1, 1, "advisory", "medium",
			fmt.Sprintf("file imports %d packages (>=%d high fan-out)", len(pf.Imports), th.MaxFileImports),
			"Split cohesive responsibilities into smaller packages to reduce coupling fan-out.")
	}
	ctx := goImportInspectCtx{relPath: relPath, fset: fset, isDomainLayer: isDomainLayer, currentModule: currentModule, add: add, signals: signals}
	for _, imp := range pf.Imports {
		ctx.inspect(imp)
	}
	return currentModule
}

type goImportInspectCtx struct {
	relPath       string
	fset          *token.FileSet
	isDomainLayer bool
	currentModule string
	add           astutil.GoFileAddFn
	signals       *[]protocol.HighLevelSignal
}

func (c goImportInspectCtx) inspect(imp *ast.ImportSpec) {
	p, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		return
	}
	pos := c.fset.PositionFor(imp.Pos(), false)
	end := c.fset.PositionFor(imp.End(), false).Line
	foreignMod, storageSeg := "", ""
	if c.currentModule != "" {
		foreignMod, storageSeg = protocol.DetectForeignStorageImport(c.currentModule, p)
	}
	if c.isDomainLayer && foreignMod == "" && protocol.IsGoForbiddenInfraImport(p) {
		c.add(protocol.SigArchCrossLayerCoupling, protocol.DomainArchitecture, "import:"+p, pos.Line, end, "audit_required", "high",
			"domain/core package directly imports infrastructure/transport package "+strconv.Quote(p),
			"Invert dependency via a narrow domain port interface implemented in the infrastructure layer.")
		(*c.signals)[len(*c.signals)-1].Capability = protocol.GoDomainInfraDependencyCapability
		(*c.signals)[len(*c.signals)-1].GoArchitectureBoundary = &protocol.GoArchitectureBoundaryDeclaration{
			ImportAnchor:  archfacts.Anchor{File: c.relPath, Line: pos.Line, Column: pos.Column},
			ImportPackage: p, DomainPath: c.relPath, DependencyKind: "forbidden_infra_import", Concrete: true,
		}
		return
	}
	if foreignMod != "" {
		c.add(protocol.SigArchCrossLayerCoupling, protocol.DomainArchitecture, "import:"+p, pos.Line, end, "audit_required", "high",
			"module "+strconv.Quote(c.currentModule)+" directly imports foreign module "+strconv.Quote(foreignMod)+" internal storage package ("+storageSeg+")",
			"Access another domain only through its public service/port contract, never its internal repository/store.")
	}
}

func countGoMethodsAndFuncs(pf *ast.File) (map[string]int, int) {
	methods := map[string]int{}
	functions := 0
	for _, decl := range pf.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			functions++
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				methods[protocol.GoExprIdent(fn.Recv.List[0].Type)]++
			}
		}
	}
	return methods, functions
}

type goTypeInspectCtx struct {
	relPath   string
	fset      *token.FileSet
	th        policy.StructuralThresholds
	ownership *sql.TableOwnershipIndex
	methods   map[string]int
	add       astutil.GoFileAddFn
}

func inspectGoTypeDecls(ctx goTypeInspectCtx, pf *ast.File) {
	for _, decl := range pf.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok {
				ctx.inspectSpec(ts)
			}
		}
	}
}

func (c goTypeInspectCtx) inspectSpec(ts *ast.TypeSpec) {
	if st, ok := ts.Type.(*ast.StructType); ok {
		if c.ownership != nil && c.ownership.HasPackageReceiver(path.Dir(c.relPath), ts.Name.Name) {
			c.methods[ts.Name.Name] = max(1, c.methods[ts.Name.Name])
		}
		if n := analyzer.BehavioralFieldCount(ts.Name.Name, st, c.methods[ts.Name.Name]); n > c.th.MaxStructFields {
			c.add(protocol.SigArchGodStruct, protocol.DomainArchitecture, ts.Name.Name, c.fset.Position(ts.Pos()).Line, c.fset.Position(ts.End()).Line, "audit_required", "medium",
				"struct "+ts.Name.Name+" has "+strconv.Itoa(n)+" fields (> "+strconv.Itoa(c.th.MaxStructFields)+")",
				"Separate dependencies by responsibility.")
		}
	}
	iface, ok := ts.Type.(*ast.InterfaceType)
	if !ok || iface.Methods == nil {
		return
	}
	methodCount := 0
	for _, m := range iface.Methods.List {
		if _, isFn := m.Type.(*ast.FuncType); isFn {
			methodCount++
		}
	}
	if methodCount > c.th.MaxInterfaceMethods {
		lStart, lEnd := c.fset.Position(ts.Pos()).Line, c.fset.Position(ts.End()).Line
		c.add(protocol.SigArchInterfaceBloat, protocol.DomainArchitecture, ts.Name.Name, lStart, lEnd, "audit_required", "high",
			"interface "+ts.Name.Name+" declares "+strconv.Itoa(methodCount)+" methods (>"+strconv.Itoa(c.th.MaxInterfaceMethods)+" ISP bloat threshold)",
			"Segregate into role-focused small interfaces (1-4 methods) owned by consumers.")
	}
}

func inspectGoFuncStructuralMetrics(
	fset *token.FileSet,
	pf *ast.File,
	fn *ast.FuncDecl,
	sym string,
	th policy.StructuralThresholds,
	add astutil.GoFileAddFn,
) {
	lStart, lEnd := fset.Position(fn.Pos()).Line, fset.Position(fn.End()).Line
	fnLines := lEnd - lStart + 1
	if n := analyzer.NonContextParamCount(pf, fn); n > th.MaxFuncParams {
		add(protocol.SigArchExcessiveParams, protocol.DomainArchitecture, sym, lStart, lEnd, "advisory", "medium",
			sym+" takes "+strconv.Itoa(n)+" non-context parameters (> "+strconv.Itoa(th.MaxFuncParams)+")",
			"Group related inputs by role.")
	}
	if fnLines > th.MaxFuncLines {
		add(protocol.SigArchOverlongFunction, protocol.DomainArchitecture, sym, lStart, lEnd, "advisory", "high",
			"function "+sym+" spans "+strconv.Itoa(fnLines)+" lines (>"+strconv.Itoa(th.MaxFuncLines)+" threshold)",
			"Extract cohesive helper steps to keep each function focused and testable.")
	}
	if cc := analyzer.ComputeGoCyclomatic(fn.Body); cc >= th.MaxCyclomaticComplexity {
		add(protocol.SigArchHighCyclomaticComplexity, protocol.DomainArchitecture, sym, lStart, lEnd, "audit_required", "high",
			"function "+sym+" has cyclomatic complexity "+strconv.Itoa(cc)+" (>="+strconv.Itoa(th.MaxCyclomaticComplexity)+" threshold)",
			"Decompose decision branches via guard clauses, helper functions, or dispatch tables.")
	}
	if maxBranches, brLine, brKind := protocol.MaxGoBranchChain(fset, fn.Body); (brKind == "switch" && maxBranches >= th.MaxBranchChainSwitch) || (brKind == "if_else" && maxBranches >= th.MaxBranchChainIfElse) {
		add(protocol.SigArchLargeBranchChain, protocol.DomainArchitecture, sym, brLine, brLine, "advisory", "high",
			"function "+sym+" has a "+strconv.Itoa(maxBranches)+"-branch "+brKind+" dispatch chain (strategy-replaceable)",
			"Replace large conditional dispatch with a strategy map or polymorphic table.")
	}
}

func AnalyzeGoFileWithOwnership(relPath string, src []byte, ownership *sql.TableOwnershipIndex) ([]protocol.HighLevelSignal, archfacts.CoverageState) {
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, archfacts.SyntaxInvalid
	}
	srcStr := string(src)
	lines := strings.Split(strings.ReplaceAll(srcStr, "\r\n", "\n"), "\n")
	th := policy.DefaultStructuralThresholds()
	var signals []protocol.HighLevelSignal
	imports := analyzer.GoFileImports(pf)
	lockBearingTypes := collectGoLockBearingTypes(pf, imports)
	signals = append(signals, arch.AnalyzeGoArchitecturePatterns(relPath, srcStr, fset, pf)...)
	if ownership != nil {
		if layer := sql.SiblingDataLayer(path.Dir(relPath), ownership.PackageReceiversMap()); layer != "" {
			signals = append(signals, sql.TransportSQL(relPath, layer, fset, pf)...)
		}
	}
	add := makeGoFileAdder(relPath, lines, &signals)
	currentModule := inspectGoFileImports(relPath, fset, pf, th, add, &signals)
	methods, functions := countGoMethodsAndFuncs(pf)
	if count := protocol.SourceLineCount(srcStr); protocol.OversizedModule(count, functions) {
		sev, _ := protocol.OversizedModuleGrade(count, functions)
		add(protocol.SigArchGodFile, protocol.DomainArchitecture, "package "+pf.Name.Name, 1, count, sev, "high",
			protocol.ModuleSizeDetail(count, functions), "Split the file by cohesive use case or dependency boundary.")
	}
	inspectGoTypeDecls(goTypeInspectCtx{
		relPath: relPath, fset: fset, th: th, ownership: ownership, methods: methods, add: add,
	}, pf)
	typesInfo := protocol.CheckGoFileTypes(fset, pf)
	pkgSQL := sql.CollectGoFileSQLBindings(pf, typesInfo, fset)
	inspectGoFileFunctions(goFileInspectArgs{
		relPath: relPath, fset: fset, pf: pf, srcStr: srcStr, th: th,
		imports: imports, typesInfo: typesInfo, pkgSQL: pkgSQL, lockBearingTypes: lockBearingTypes, add: add, signals: &signals,
	})
	inspectGoFileForeignSchema(fset, pf, typesInfo, pkgSQL, currentModule, ownership, add, &signals)
	locks, coverage := AnalyzeGoPackageLockOrderWithCoverage([]protocol.GoPackageFile{{RelPath: relPath, Src: src}})
	signals = append(signals, locks...)
	signals = append(signals, bridge.AnalyzeContracts(relPath, "go", src)...)
	signals = append(signals, arch.AnalyzeAdvancedGo(relPath, srcStr, fset, pf, imports)...)
	return signals, coverage
}

func makeGoFileAdder(relPath string, lines []string, signals *[]protocol.HighLevelSignal) astutil.GoFileAddFn {
	return func(sigID string, dom protocol.Domain, sym string, lStart, lEnd int, sev, conf, detail, action string) {
		if lEnd < lStart {
			lEnd = lStart
		}
		snip := ""
		if lStart >= 1 && lStart <= len(lines) {
			snip = strings.TrimSpace(lines[lStart-1])
		}
		*signals = append(*signals, protocol.HighLevelSignal{
			SignalID: sigID, Domain: dom, AdapterKind: "go", File: relPath,
			SectionOrSymbol: sym, LineStart: lStart, LineEnd: lEnd,
			Severity: sev, Confidence: conf, Snippet: snip, Detail: detail, SuggestedAction: action,
		})
	}
}

type goFileInspectArgs struct {
	relPath          string
	fset             *token.FileSet
	pf               *ast.File
	srcStr           string
	th               policy.StructuralThresholds
	imports          map[string]string
	typesInfo        *types.Info
	pkgSQL           sql.FileSQLBindings
	lockBearingTypes map[string]bool
	add              astutil.GoFileAddFn
	signals          *[]protocol.HighLevelSignal
}

func inspectGoFileFunctions(args goFileInspectArgs) {
	markSignal := func(capability string, evidence func(*protocol.HighLevelSignal)) {
		if len(*args.signals) == 0 {
			return
		}
		if capability != "" {
			(*args.signals)[len(*args.signals)-1].Capability = capability
		}
		if evidence != nil {
			evidence(&(*args.signals)[len(*args.signals)-1])
		}
	}
	httpHelpers := collectGoFileHTTPBodyHelpers(args.pf, args.imports)
	for _, decl := range args.pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		sym := protocol.GoFuncQualifiedName(fn)
		inspectGoFuncStructuralMetrics(args.fset, args.pf, fn, sym, args.th, args.add)
		bodyText := protocol.GoNodeText(args.fset, args.srcStr, fn.Body)
		env := astutil.GoInspectEnv{
			RelPath: args.relPath, Fset: args.fset, Pf: args.pf, Src: args.srcStr, Fn: fn, Sym: sym,
			BodyText: bodyText, BodyLow: strings.ToLower(bodyText), Imports: args.imports,
			TypesInfo: args.typesInfo, PkgSQL: args.pkgSQL,
			HTTPHelpers: httpHelpers, Add: args.add, Mark: markSignal,
		}
		linux.InspectGoLinuxSignals(env)
		InspectGoNetworkSignals(env)
		InspectGoConcurrencySignals(env, args.lockBearingTypes)
		perf.InspectGoPreallocAndHotLoopSignals(env)
		InspectGoPipelineSignals(env)
	}
}

func inspectGoFileForeignSchema(
	fset *token.FileSet,
	pf *ast.File,
	typesInfo *types.Info,
	pkgSQL sql.FileSQLBindings,
	currentModule string,
	ownership *sql.TableOwnershipIndex,
	add astutil.GoFileAddFn,
	signals *[]protocol.HighLevelSignal,
) {
	if currentModule == "" {
		return
	}
	for _, decl := range pf.Decls {
		sym := "package " + pf.Name.Name
		if fn, ok := decl.(*ast.FuncDecl); ok {
			sym = protocol.GoFuncQualifiedName(fn)
		}
		InspectGoForeignSchemaSQL(ForeignSQLInspectInput{
			fset: fset, node: decl, info: typesInfo, pkgSQL: pkgSQL, sym: sym, currentMod: currentModule, ownership: ownership,
			add: func(id string, domain protocol.Domain, symbol string, start, end int, severity, confidence, detail, action string) {
				add(id, domain, symbol, start, end, severity, confidence, detail, action)
				(*signals)[len(*signals)-1].GoOwnership = true
			},
		})
	}
}

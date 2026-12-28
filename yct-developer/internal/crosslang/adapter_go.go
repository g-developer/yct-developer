package crosslang

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

var (
	goForeignSQLTableRe = regexp.MustCompile(`(?i)\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM|FROM|JOIN)\s+([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*)\b`)

	sqlSchemaNamespacePrefixes = []string{"pub_", "priv_", "app_", "svc_", "mod_", "ext_", "internal_", "core_", "sys_"}
	sqlSchemaNamespaceSuffixes = []string{"_pub", "_priv", "_db", "_schema"}
	sqlReadOnlyViewSuffixes    = []string{"_view", "_v", "_read_model", "_contract"}
)

type goHTTPResponseFact struct {
	obj       *ast.Object
	response  ast.Node
	bodyLine  int
	closeLine int
	drainLine int
	bounded   bool
}

type goInspectEnv struct {
	relPath     string
	fset        *token.FileSet
	pf          *ast.File
	src         string
	fn          *ast.FuncDecl
	sym         string
	bodyText    string
	bodyLow     string
	imports     map[string]string
	typesInfo   *types.Info
	pkgSQL      fileSQLBindings
	httpHelpers *goFileHTTPBodyHelpers
	add         func(string, Domain, string, int, int, string, string, string, string)
	mark        func(string, func(*HighLevelSignal))
}

type cachedStdPkg struct {
	pkg *types.Package
	err error
}

var (
	stdImporterMu    sync.Mutex
	stdImporterBase  = importer.Default()
	stdImporterCache = make(map[string]cachedStdPkg)
)

type cachingStdImporter struct{}

func (cachingStdImporter) Import(pkgPath string) (*types.Package, error) {
	firstSeg, _, _ := strings.Cut(pkgPath, "/")
	if strings.Contains(firstSeg, ".") {
		return nil, fmt.Errorf("skip non-stdlib package %s", pkgPath)
	}
	stdImporterMu.Lock()
	defer stdImporterMu.Unlock()
	if hit, ok := stdImporterCache[pkgPath]; ok {
		return hit.pkg, hit.err
	}
	pkg, err := stdImporterBase.Import(pkgPath)
	stdImporterCache[pkgPath] = cachedStdPkg{pkg: pkg, err: err}
	return pkg, err
}

func checkGoFileTypes(fset *token.FileSet, pf *ast.File) *types.Info {
	if pf == nil || pf.Name == nil {
		return nil
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{
		Importer: cachingStdImporter{},
		Error:    func(error) {},
	}
	_, _ = conf.Check(pf.Name.Name, fset, []*ast.File{pf}, info)
	return info
}

func (e goInspectEnv) decorate(apply func(*HighLevelSignal)) {
	if e.mark != nil {
		e.mark("", apply)
	}
}

const GoDirectLoopSpawnCapability = "go-direct-loop-spawn"

// AnalyzeGoFile extracts cross-language high-level signals across all 6 domains from Go source using go/ast.
func AnalyzeGoFile(relPath string, src []byte) []HighLevelSignal {
	signals, _ := analyzeGoFileWithOwnership(relPath, src, nil)
	return signals
}

type goFileAddFn func(sigID string, dom Domain, sym string, lStart, lEnd int, sev, conf, detail, action string)

func inspectGoFileImports(
	relPath string,
	fset *token.FileSet,
	pf *ast.File,
	th policy.StructuralThresholds,
	add goFileAddFn,
	signals *[]HighLevelSignal,
) string {
	lowPath := strings.ToLower("/" + strings.TrimPrefix(relPath, "/"))
	isDomainLayer := isDomainLayerPath(lowPath)
	currentModule := extractFeatureDomainName(relPath)

	if len(pf.Imports) >= th.MaxFileImports {
		add(SigArchExcessiveFanOut, DomainArchitecture, "package "+pf.Name.Name, 1, 1, "advisory", "medium",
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
	add           goFileAddFn
	signals       *[]HighLevelSignal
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
		foreignMod, storageSeg = detectForeignStorageImport(c.currentModule, p)
	}
	if c.isDomainLayer && foreignMod == "" && isGoForbiddenInfraImport(p) {
		c.add(SigArchCrossLayerCoupling, DomainArchitecture, "import:"+p, pos.Line, end, "audit_required", "high",
			"domain/core package directly imports infrastructure/transport package "+strconv.Quote(p),
			"Invert dependency via a narrow domain port interface implemented in the infrastructure layer.")
		(*c.signals)[len(*c.signals)-1].Capability = GoDomainInfraDependencyCapability
		(*c.signals)[len(*c.signals)-1].GoArchitectureBoundary = &GoArchitectureBoundaryDeclaration{
			ImportAnchor:  archfacts.Anchor{File: c.relPath, Line: pos.Line, Column: pos.Column},
			ImportPackage: p, DomainPath: c.relPath, DependencyKind: "forbidden_infra_import", Concrete: true,
		}
		return
	}
	if foreignMod != "" {
		c.add(SigArchCrossLayerCoupling, DomainArchitecture, "import:"+p, pos.Line, end, "audit_required", "high",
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
				methods[goExprIdent(fn.Recv.List[0].Type)]++
			}
		}
	}
	return methods, functions
}

type goTypeInspectCtx struct {
	relPath   string
	fset      *token.FileSet
	th        policy.StructuralThresholds
	ownership *TableOwnershipIndex
	methods   map[string]int
	add       goFileAddFn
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
		if c.ownership != nil && c.ownership.packageReceivers[path.Dir(c.relPath)][ts.Name.Name] {
			c.methods[ts.Name.Name] = max(1, c.methods[ts.Name.Name])
		}
		if n := analyzer.BehavioralFieldCount(ts.Name.Name, st, c.methods[ts.Name.Name]); n > c.th.MaxStructFields {
			c.add(SigArchGodStruct, DomainArchitecture, ts.Name.Name, c.fset.Position(ts.Pos()).Line, c.fset.Position(ts.End()).Line, "audit_required", "medium",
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
		c.add(SigArchInterfaceBloat, DomainArchitecture, ts.Name.Name, lStart, lEnd, "audit_required", "high",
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
	add goFileAddFn,
) {
	lStart, lEnd := fset.Position(fn.Pos()).Line, fset.Position(fn.End()).Line
	fnLines := lEnd - lStart + 1
	if n := analyzer.NonContextParamCount(pf, fn); n > th.MaxFuncParams {
		add(SigArchExcessiveParams, DomainArchitecture, sym, lStart, lEnd, "advisory", "medium",
			sym+" takes "+strconv.Itoa(n)+" non-context parameters (> "+strconv.Itoa(th.MaxFuncParams)+")",
			"Group related inputs by role.")
	}
	if fnLines > th.MaxFuncLines {
		add(SigArchOverlongFunction, DomainArchitecture, sym, lStart, lEnd, "advisory", "high",
			"function "+sym+" spans "+strconv.Itoa(fnLines)+" lines (>"+strconv.Itoa(th.MaxFuncLines)+" threshold)",
			"Extract cohesive helper steps to keep each function focused and testable.")
	}
	if cc := analyzer.ComputeGoCyclomatic(fn.Body); cc >= th.MaxCyclomaticComplexity {
		add(SigArchHighCyclomaticComplexity, DomainArchitecture, sym, lStart, lEnd, "audit_required", "high",
			"function "+sym+" has cyclomatic complexity "+strconv.Itoa(cc)+" (>="+strconv.Itoa(th.MaxCyclomaticComplexity)+" threshold)",
			"Decompose decision branches via guard clauses, helper functions, or dispatch tables.")
	}
	if maxBranches, brLine, brKind := maxGoBranchChain(fset, fn.Body); (brKind == "switch" && maxBranches >= th.MaxBranchChainSwitch) || (brKind == "if_else" && maxBranches >= th.MaxBranchChainIfElse) {
		add(SigArchLargeBranchChain, DomainArchitecture, sym, brLine, brLine, "advisory", "high",
			"function "+sym+" has a "+strconv.Itoa(maxBranches)+"-branch "+brKind+" dispatch chain (strategy-replaceable)",
			"Replace large conditional dispatch with a strategy map or polymorphic table.")
	}
}

func analyzeGoFileWithOwnership(relPath string, src []byte, ownership *TableOwnershipIndex) ([]HighLevelSignal, archfacts.CoverageState) {
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, archfacts.SyntaxInvalid
	}
	srcStr := string(src)
	lines := strings.Split(strings.ReplaceAll(srcStr, "\r\n", "\n"), "\n")
	th := policy.DefaultStructuralThresholds()
	var signals []HighLevelSignal
	imports := analyzer.GoFileImports(pf)
	lockBearingTypes := collectGoLockBearingTypes(pf, imports)
	signals = append(signals, analyzeGoArchitecturePatterns(relPath, srcStr, fset, pf)...)
	if ownership != nil {
		if layer := siblingDataLayer(path.Dir(relPath), ownership.packageReceivers); layer != "" {
			signals = append(signals, transportSQL(relPath, layer, fset, pf)...)
		}
	}
	add := makeGoFileAdder(relPath, lines, &signals)
	currentModule := inspectGoFileImports(relPath, fset, pf, th, add, &signals)
	methods, functions := countGoMethodsAndFuncs(pf)
	if count := sourceLineCount(srcStr); oversizedModule(count, functions) {
		sev, _ := oversizedModuleGrade(count, functions)
		add(SigArchGodFile, DomainArchitecture, "package "+pf.Name.Name, 1, count, sev, "high",
			moduleSizeDetail(count, functions), "Split the file by cohesive use case or dependency boundary.")
	}
	inspectGoTypeDecls(goTypeInspectCtx{
		relPath: relPath, fset: fset, th: th, ownership: ownership, methods: methods, add: add,
	}, pf)
	typesInfo := checkGoFileTypes(fset, pf)
	pkgSQL := collectGoFileSQLBindings(pf, typesInfo, fset)
	inspectGoFileFunctions(goFileInspectArgs{
		relPath: relPath, fset: fset, pf: pf, srcStr: srcStr, th: th,
		imports: imports, typesInfo: typesInfo, pkgSQL: pkgSQL, lockBearingTypes: lockBearingTypes, add: add, signals: &signals,
	})
	inspectGoFileForeignSchema(fset, pf, typesInfo, pkgSQL, currentModule, ownership, add, &signals)
	locks, coverage := AnalyzeGoPackageLockOrderWithCoverage([]GoPackageFile{{RelPath: relPath, Src: src}})
	signals = append(signals, locks...)
	signals = append(signals, analyzePhase3Contracts(relPath, "go", src)...)
	signals = append(signals, analyzeAdvancedGo(relPath, srcStr, fset, pf, imports)...)
	return signals, coverage
}

func makeGoFileAdder(relPath string, lines []string, signals *[]HighLevelSignal) goFileAddFn {
	return func(sigID string, dom Domain, sym string, lStart, lEnd int, sev, conf, detail, action string) {
		if lEnd < lStart {
			lEnd = lStart
		}
		snip := ""
		if lStart >= 1 && lStart <= len(lines) {
			snip = strings.TrimSpace(lines[lStart-1])
		}
		*signals = append(*signals, HighLevelSignal{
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
	pkgSQL           fileSQLBindings
	lockBearingTypes map[string]bool
	add              goFileAddFn
	signals          *[]HighLevelSignal
}

func inspectGoFileFunctions(args goFileInspectArgs) {
	markSignal := func(capability string, evidence func(*HighLevelSignal)) {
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
		sym := goFuncQualifiedName(fn)
		inspectGoFuncStructuralMetrics(args.fset, args.pf, fn, sym, args.th, args.add)
		bodyText := goNodeText(args.fset, args.srcStr, fn.Body)
		env := goInspectEnv{
			relPath: args.relPath, fset: args.fset, pf: args.pf, src: args.srcStr, fn: fn, sym: sym,
			bodyText: bodyText, bodyLow: strings.ToLower(bodyText), imports: args.imports,
			typesInfo: args.typesInfo, pkgSQL: args.pkgSQL,
			httpHelpers: httpHelpers, add: args.add, mark: markSignal,
		}
		inspectGoLinuxSignals(env)
		inspectGoNetworkSignals(env)
		inspectGoConcurrencySignals(env, args.lockBearingTypes)
		inspectGoPreallocAndHotLoopSignals(env)
		inspectGoPipelineSignals(env)
	}
}

func inspectGoFileForeignSchema(
	fset *token.FileSet,
	pf *ast.File,
	typesInfo *types.Info,
	pkgSQL fileSQLBindings,
	currentModule string,
	ownership *TableOwnershipIndex,
	add goFileAddFn,
	signals *[]HighLevelSignal,
) {
	if currentModule == "" {
		return
	}
	for _, decl := range pf.Decls {
		sym := "package " + pf.Name.Name
		if fn, ok := decl.(*ast.FuncDecl); ok {
			sym = goFuncQualifiedName(fn)
		}
		inspectGoForeignSchemaSQL(foreignSQLInspectInput{
			fset: fset, node: decl, info: typesInfo, pkgSQL: pkgSQL, sym: sym, currentMod: currentModule, ownership: ownership,
			add: func(id string, domain Domain, symbol string, start, end int, severity, confidence, detail, action string) {
				add(id, domain, symbol, start, end, severity, confidence, detail, action)
				(*signals)[len(*signals)-1].GoOwnership = true
			},
		})
	}
}

func isDomainLayerPath(lowPath string) bool {
	for _, seg := range []string{"/domain/", "/model/", "/core/", "/kernel/", "/entity/", "/entities/"} {
		if strings.Contains(lowPath, seg) {
			return true
		}
	}
	return false
}

func isGoForbiddenInfraImport(impPath string) bool {
	low := strings.ToLower(impPath)
	for _, kw := range []string{
		"net/http", "database/sql", "github.com/jackc/pgx",
		"github.com/redis/", "github.com/go-redis/",
		"gorm.io/", "entgo.io/", "github.com/jmoiron/sqlx",
		"gin-gonic", "labstack/echo", "gofiber/fiber", "google.golang.org/grpc",
		"/infra/", "/infrastructure/", "/adapter/", "/adapters/",
		"/transport/", "/delivery/", "/handler/", "/handlers/",
		"/repository/", "/repositories/", "/store/",
	} {
		if strings.Contains(low, kw) || strings.HasSuffix(low, strings.TrimSuffix(kw, "/")) {
			return true
		}
	}
	return false
}

func extractFeatureDomainName(relPath string) string {
	norm := strings.Trim(path.Clean(relPath), "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		switch strings.ToLower(parts[i]) {
		case "internal", "modules", "services", "domains", "features":
			cand := strings.ToLower(parts[i+1])
			if !isGenericSharedSegment(cand) && !strings.Contains(cand, ".") {
				return cand
			}
		}
	}
	return ""
}

func detectForeignStorageImport(currentMod, impPath string) (string, string) {
	low := strings.ToLower(impPath)
	parts := strings.Split(strings.Trim(low, "/"), "/")
	storageNames := map[string]bool{
		"repo": true, "repository": true, "repositories": true,
		"store": true, "stores": true, "dao": true, "persistence": true, "db": true,
	}
	for i := 0; i+2 < len(parts); i++ {
		switch parts[i] {
		case "internal", "modules", "services", "domains", "features":
			targetMod := parts[i+1]
			if targetMod == "" || targetMod == currentMod || isGenericSharedSegment(targetMod) {
				continue
			}
			for j := i + 2; j < len(parts); j++ {
				if storageNames[parts[j]] {
					return targetMod, parts[j]
				}
			}
		}
	}
	return "", ""
}

func hasResilienceGuardText(low string) bool {
	for _, kw := range []string{
		"gobreaker", "circuitbreaker", "circuit_breaker", "breaker",
		"hystrix", "resilience4j", "pybreaker", "opossum", "cockatiel",
		"rate.newlimiter", "ratelimiter", "rate_limiter", "limiter.wait", "limiter.allow",
		"semaphore", "bulkhead", "setlimit(", "weighted", "aiolimiter",
		"plimit", "p-limit", "bottleneck", "tokenbucket", "backpressure",
		"maxinflight", "max_in_flight",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func goFuncQualifiedName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recv := goExprIdent(fn.Recv.List[0].Type)
		if recv != "" {
			return recv + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func goExprIdent(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return goExprIdent(t.X)
	case *ast.SelectorExpr:
		return goExprIdent(t.X) + "." + t.Sel.Name
	default:
		return ""
	}
}

func goNodeText(fset *token.FileSet, src string, n ast.Node) string {
	if n == nil {
		return ""
	}
	s := fset.Position(n.Pos()).Offset
	e := fset.Position(n.End()).Offset
	if s < 0 || e > len(src) || s >= e {
		return ""
	}
	return src[s:e]
}

func ifElseChainLen(x *ast.IfStmt) int {
	chain := 1
	cur := x
	for {
		if nextIf, ok := cur.Else.(*ast.IfStmt); ok {
			chain++
			cur = nextIf
		} else {
			if cur.Else != nil {
				chain++
			}
			return chain
		}
	}
}

func maxGoBranchChain(fset *token.FileSet, body *ast.BlockStmt) (int, int, string) {
	maxB, bestLine, bestKind := 0, 0, ""
	record := func(cnt int, pos token.Pos, kind string) {
		if cnt > maxB {
			maxB, bestLine, bestKind = cnt, fset.Position(pos).Line, kind
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SwitchStmt:
			if x.Body != nil {
				record(len(x.Body.List), x.Pos(), "switch")
			}
		case *ast.TypeSwitchStmt:
			if x.Body != nil {
				record(len(x.Body.List), x.Pos(), "switch")
			}
		case *ast.IfStmt:
			record(ifElseChainLen(x), x.Pos(), "if_else")
		}
		return true
	})
	return maxB, bestLine, bestKind
}

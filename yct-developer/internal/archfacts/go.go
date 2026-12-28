// Package archfacts extracts source-level facts from a resolved Go build view.
package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"strconv"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"golang.org/x/tools/go/packages"
)

type Anchor struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type Call struct {
	From      string  `json:"from"`
	To        string  `json:"to,omitempty"`
	Package   string  `json:"target_package,omitempty"`
	Kind      string  `json:"kind"`
	At        Anchor  `json:"at"`
	Guard     *Anchor `json:"guard,omitempty"`
	Interface string  `json:"interface,omitempty"`
}

type Binding struct {
	Dispatch       Call   `json:"dispatch"`
	Assembly       Call   `json:"assembly"`
	Adapter        string `json:"adapter"`
	Implementation Anchor `json:"implementation"`
}

type Function struct {
	ID      string `json:"id"`
	Package string `json:"package"`
	At      Anchor `json:"at"`
}

type Import struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   Anchor `json:"at"`
}

// PackageArchFacts captures package-level declarations, imports, roles, and structural cohesion facts.
type PackageArchFacts struct {
	Functions               map[string]Function
	Files                   []string
	FilePackages            map[string]string
	TypeCoverage            map[string]CoverageState
	Signatures              map[string][]string
	Imports                 []Import
	Unknown                 []string
	PackageRoles            []PackageRoleInference
	Architecture            []ArchitectureFact
	ReceiverCohesion        []ReceiverCohesion
	PackageFunctionClusters []PackageFunctionCluster
}

// CallGraphFacts captures call edges, bindings, state transitions, and dispatch facts.
type CallGraphFacts struct {
	Calls                []Call
	Bindings             []Binding
	ConcreteUses         []ConcreteUse
	Dispatch             []Dispatch
	StateWrites          []StateWrite
	Transitions          []Transition
	BehavioralDispatches []BehavioralDispatch
	EnumValues           map[string][]EnumCase
}

// InterfaceContractFacts captures interface contracts, DTO flows, protocols, and dependency facts.
type InterfaceContractFacts struct {
	Interfaces            []InterfaceUse
	DTOFlows              []DTOFlow
	Protocols             []Protocol
	ConsumerCalls         []InterfaceConsumerCall
	FieldInjections       []FieldInjection
	ContractSubstitutions []ContractSubstitution
	ConcreteTypeBranches  []ConcreteTypeBranch
	ConcreteDependencies  []ConcreteDependencyFact
}

// ResourceLifecycleFacts captures runtime boundaries, pools, HTTP/SQL orderings, and resource close facts.
type ResourceLifecycleFacts struct {
	Boundaries         []BoundaryFact
	PoolConfigs        []PoolConfigFact
	HTTPTransports     []HTTPTransportFact
	HTTPRequests       []HTTPRequestFact
	SQLHTTPOrders      []SQLHTTPOrderFact
	LoopFileCloses     []LoopFileCloseFact
	FileCloseResults   []FileCloseResultFact
	SubprocessContexts []SubprocessContextFact
	GinContextFlows    []GinContextFlowFact
}

type Go struct {
	PackageArchFacts
	CallGraphFacts
	InterfaceContractFacts
	ResourceLifecycleFacts
}

type functionSource struct {
	fn   *types.Func
	decl *ast.FuncDecl
	pkg  *packages.Package
	at   Anchor
}

type callSource struct {
	Call
	expr   *ast.CallExpr
	fn     *types.Func
	param  int
	guard  ast.Expr
	source functionSource
}

func GoWorkspace(repo string, ws *analyzer.GoWorkspace, rt policy.RuntimeConfig) Go {
	return goWorkspace(repo, ws, rt, false)
}

func GoWorkspaceWithSemanticFacts(repo string, ws *analyzer.GoWorkspace, rt policy.RuntimeConfig) Go {
	return goWorkspace(repo, ws, rt, true)
}

type workspaceScanCtx struct {
	repo             string
	ws               *analyzer.GoWorkspace
	classifier       *analyzer.RepoFileClassifier
	selected         map[string]*packages.Package
	functions        map[string]functionSource
	typeDeclarations map[*types.TypeName]Anchor
	semanticFiles    []goSourceFile
	calls            []callSource
	partialPoolCalls []callSource
	collectSemantic  bool
}

func goWorkspace(repo string, ws *analyzer.GoWorkspace, rt policy.RuntimeConfig, collectSemantic bool) Go {
	facts := Go{
		PackageArchFacts: PackageArchFacts{
			Functions:    make(map[string]Function),
			FilePackages: make(map[string]string),
			TypeCoverage: make(map[string]CoverageState),
			Signatures:   make(map[string][]string),
		},
	}
	resolved, ok := resolveWorkspaceRoot(repo, ws, &facts)
	if !ok {
		return facts
	}
	selected := make(map[string]*packages.Package, len(ws.Packages))
	for _, pkg := range ws.Packages {
		if len(pkg.GoFiles) > 0 {
			selected[pkg.PkgPath] = pkg
		}
	}
	ctx := &workspaceScanCtx{
		repo:             resolved,
		ws:               ws,
		classifier:       analyzer.NewRepoFileClassifier(resolved, rt),
		selected:         selected,
		functions:        make(map[string]functionSource),
		typeDeclarations: make(map[*types.TypeName]Anchor),
		collectSemantic:  collectSemantic,
	}
	for _, pkg := range ws.Packages {
		scanWorkspacePackage(pkg, ctx, &facts)
	}
	recordResolvedCalls(ctx.calls, &facts)
	facts.Bindings = bindings(ctx.calls, ctx.functions)
	facts.ConcreteUses = concreteUses(resolved, ctx.calls, ctx.typeDeclarations, facts.Bindings)
	writes := facts.collectStructures(resolved, ctx.calls, ctx.functions, ctx.typeDeclarations)
	if collectSemantic {
		collectAllSemanticFacts(ctx, writes, &facts)
	}
	return facts
}

func resolveWorkspaceRoot(repo string, ws *analyzer.GoWorkspace, facts *Go) (string, bool) {
	abs, err := filepath.Abs(repo)
	if err == nil {
		repo, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		facts.Unknown = append(facts.Unknown, "resolve Go repository root: "+err.Error())
		return "", false
	}
	if ws.Err != nil {
		facts.Unknown = append(facts.Unknown, ws.Err.Error())
	}
	if len(ws.Packages) == 0 {
		facts.Unknown = append(facts.Unknown, "no Go packages selected")
	}
	return repo, true
}

func scanWorkspacePackage(pkg *packages.Package, ctx *workspaceScanCtx, facts *Go) {
	typed := pkg.Types != nil && pkg.TypesInfo != nil && pkg.Fset != nil && len(pkg.Errors) == 0
	facts.TypeCoverage[pkg.PkgPath] = Complete
	if !typed {
		facts.TypeCoverage[pkg.PkgPath] = Partial
		facts.Unknown = append(facts.Unknown, "unresolved Go package "+pkg.PkgPath)
	}
	recordPackageGoFiles(pkg, ctx, facts)
	if pkg.Fset == nil {
		return
	}
	for _, file := range pkg.Syntax {
		scanWorkspaceSyntaxFile(pkg, file, typed, ctx, facts)
	}
}

func recordPackageGoFiles(pkg *packages.Package, ctx *workspaceScanCtx, facts *Go) {
	for _, file := range pkg.GoFiles {
		rel, err := filepath.Rel(ctx.repo, file)
		if err == nil && filepath.IsLocal(rel) && !ctx.ws.Generated[file] &&
			ctx.classifier.ClassifyFile(filepath.ToSlash(rel), nil).Classification == analyzer.FileClassFirstParty &&
			!skipSourceDirectory(ctx.classifier, rel) {
			facts.FilePackages[filepath.ToSlash(rel)] = pkg.PkgPath
		}
	}
}

func scanWorkspaceSyntaxFile(pkg *packages.Package, file *ast.File, typed bool, ctx *workspaceScanCtx, facts *Go) {
	pos := pkg.Fset.PositionFor(file.Pos(), false)
	rel, err := filepath.Rel(ctx.repo, pos.Filename)
	if err != nil || !filepath.IsLocal(rel) || ctx.ws.Generated[pos.Filename] || ast.IsGenerated(file) {
		return
	}
	if ctx.classifier.ClassifyFile(filepath.ToSlash(rel), nil).Classification != analyzer.FileClassFirstParty || skipSourceDirectory(ctx.classifier, rel) {
		return
	}
	recordFileImports(ctx.repo, pkg, file, ctx.selected, facts)
	facts.Files = append(facts.Files, filepath.ToSlash(rel))
	facts.FilePackages[filepath.ToSlash(rel)] = pkg.PkgPath
	if ctx.collectSemantic {
		ctx.semanticFiles = append(ctx.semanticFiles, goSourceFile{pkg, file})
	}
	if !typed {
		if ctx.collectSemantic {
			ctx.partialPoolCalls = append(ctx.partialPoolCalls, partialPoolFileCalls(ctx.repo, pkg, file)...)
		}
		return
	}
	for _, decl := range file.Decls {
		recordFileDecl(pkg, decl, ctx, facts)
	}
}

func recordFileImports(repo string, pkg *packages.Package, file *ast.File, selected map[string]*packages.Package, facts *Go) {
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		imported := pkg.Imports[path]
		if imported == nil || (len(imported.GoFiles) == 0 && imported.Types != types.Unsafe) {
			// Go can drop the back edge from import metadata after reporting a cycle.
			// Match only the exact package path selected by the same loader.
			imported = selected[path]
		}
		if imported != nil {
			facts.Imports = append(facts.Imports, Import{pkg.PkgPath, imported.PkgPath, anchor(repo, pkg.Fset, imp.Pos())})
		}
	}
}

func recordFileDecl(pkg *packages.Package, decl ast.Decl, ctx *workspaceScanCtx, facts *Go) {
	if group, ok := decl.(*ast.GenDecl); ok && group.Tok == token.TYPE {
		recordTypeDeclGroup(pkg, group, ctx, facts)
	}
	fnDecl, ok := decl.(*ast.FuncDecl)
	if !ok || fnDecl.Body == nil {
		return
	}
	fn, ok := pkg.TypesInfo.Defs[fnDecl.Name].(*types.Func)
	if !ok {
		return
	}
	id := fn.FullName()
	at := anchor(ctx.repo, pkg.Fset, fnDecl.Pos())
	source := functionSource{fn, fnDecl, pkg, at}
	ctx.functions[id] = source
	facts.Functions[id] = Function{id, pkg.PkgPath, at}
	if fn.Exported() {
		facts.Signatures[pkg.PkgPath] = append(facts.Signatures[pkg.PkgPath], id+" "+semanticSignature(fn.Signature()))
	}
	ctx.calls = append(ctx.calls, functionCalls(ctx.repo, source)...)
}

func recordTypeDeclGroup(pkg *packages.Package, group *ast.GenDecl, ctx *workspaceScanCtx, facts *Go) {
	for _, spec := range group.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		name := ts.Name
		if obj, ok := pkg.TypesInfo.Defs[name].(*types.TypeName); ok {
			ctx.typeDeclarations[obj] = anchor(ctx.repo, pkg.Fset, name.Pos())
			if obj.Exported() {
				facts.Signatures[pkg.PkgPath] = append(facts.Signatures[pkg.PkgPath], exportedTypeFacts(obj)...)
			}
		}
	}
}

func recordResolvedCalls(calls []callSource, facts *Go) {
	for i := range calls {
		call := &calls[i]
		if target, local := facts.TypeCoverage[call.Package]; local && target != Complete {
			call.Call.Kind, call.Call.To, call.Call.Interface, call.fn, call.param = "unresolved", "", "", nil, -1
		}
		facts.Calls = append(facts.Calls, call.Call)
	}
}

func collectAllSemanticFacts(ctx *workspaceScanCtx, writes map[string][]stateAssignment, facts *Go) {
	repo := ctx.repo
	facts.ConsumerCalls, facts.FieldInjections, facts.ContractSubstitutions = collectInterfaceConsumers(repo, ctx.calls, ctx.functions, facts.TypeCoverage)
	facts.ConcreteDependencies = concreteDependencies(repo, ctx.semanticFiles, ctx.calls, ctx.functions, ctx.typeDeclarations, *facts)
	facts.PackageRoles = packageRoles(repo, ctx.semanticFiles, ctx.calls, ctx.functions, ctx.typeDeclarations, *facts)
	facts.ConcreteTypeBranches = concreteTypeBranches(repo, ctx.functions, ctx.typeDeclarations, writes, facts.PackageRoles)
	dtoFlows(repo, ctx.calls, ctx.functions, facts)
	transactionFacts(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	facts.PoolConfigs = collectPoolConfigs(repo, ctx.calls, ctx.partialPoolCalls, ctx.functions)
	var requestCalls []callSource
	facts.HTTPTransports, facts.HTTPRequests, requestCalls = collectHTTPTransports(repo, ctx.ws.Packages, ctx.semanticFiles, ctx.calls)
	facts.SQLHTTPOrders = collectSQLHTTPOrders(repo, ctx.ws.Packages, ctx.calls, requestCalls)
	facts.LoopFileCloses, facts.FileCloseResults = collectLoopFileCloses(repo, ctx.ws.Packages, ctx.calls)
	facts.SubprocessContexts = collectSubprocessContexts(repo, ctx.ws.Packages, ctx.calls)
	facts.GinContextFlows = collectGinContextFlows(repo, ctx.semanticFiles, ctx.functions)
	collectBehavioralDispatch(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	collectResponsibilities(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	collectArchitectureFacts(repo, ctx.calls, ctx.functions, facts)
}

func skipSourceDirectory(classifier *analyzer.RepoFileClassifier, rel string) bool {
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if classifier.ShouldSkipWalkDirForSource(filepath.ToSlash(dir)) {
			return true
		}
	}
	return false
}

func anchor(root string, fset *token.FileSet, pos token.Pos) Anchor {
	p := fset.PositionFor(pos, false)
	rel, err := filepath.Rel(root, p.Filename)
	if err != nil || !filepath.IsLocal(rel) {
		return Anchor{}
	}
	return Anchor{filepath.ToSlash(rel), p.Line, p.Column}
}

func functionCalls(root string, src functionSource) []callSource {
	var calls []callSource
	info := src.pkg.TypesInfo
	signature := src.fn.Signature()
	ast.PreorderStack(src.decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			return false
		}
		expr, ok := node.(*ast.CallExpr)
		if !ok || info.Types[expr.Fun].IsType() {
			return true
		}
		if cs, ok := buildCallSource(root, src, info, signature, expr, stack); ok {
			calls = append(calls, cs)
		}
		return true
	})
	return calls
}

func buildCallSource(root string, src functionSource, info *types.Info, signature *types.Signature, expr *ast.CallExpr, stack []ast.Node) (callSource, bool) {
	callee := calledFunction(info, expr.Fun)
	call := Call{From: src.fn.FullName(), At: anchor(root, src.pkg.Fset, expr.Pos()), Kind: "unresolved"}
	param := -1
	if callee != nil && callee.Pkg() != nil {
		call.Kind, call.To, call.Package = "direct", callee.Origin().FullName(), callee.Pkg().Path()
		call.Interface, param = interfaceDispatchParam(src, info, signature, expr)
		if call.Interface != "" {
			call.Kind = "interface"
		}
		call.Kind = classifySpecialCallKind(callee, call.Package, call.Kind)
	} else if isBuiltinCall(info, expr.Fun) {
		return callSource{}, false
	}
	guard, guardAt := enclosingCallGuard(root, src, stack)
	call.Guard = guardAt
	return callSource{call, expr, callee, param, guard, src}, true
}

func interfaceDispatchParam(src functionSource, info *types.Info, signature *types.Signature, expr *ast.CallExpr) (string, int) {
	selector, ok := ast.Unparen(expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return "", -1
	}
	selection := info.Selections[selector]
	if selection == nil || !types.IsInterface(selection.Recv()) {
		return "", -1
	}
	iface := typeID(selection.Recv())
	if id, ok := ast.Unparen(selector.X).(*ast.Ident); ok && selection.Kind() == types.MethodVal {
		for i := 0; i < signature.Params().Len(); i++ {
			if info.Uses[id] == signature.Params().At(i) && stableVariable(src, signature.Params().At(i)) {
				return iface, i
			}
		}
	}
	return iface, -1
}

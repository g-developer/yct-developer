// Package archfacts extracts source-level facts from a resolved Go build view.
package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/arch"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/runtime"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"golang.org/x/tools/go/packages"
)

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
	functions        map[string]model.FunctionSource
	typeDeclarations map[*types.TypeName]Anchor
	semanticFiles    []model.GoSourceFile
	calls            []model.CallSource
	partialPoolCalls []model.CallSource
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
		functions:        make(map[string]model.FunctionSource),
		typeDeclarations: make(map[*types.TypeName]Anchor),
		collectSemantic:  collectSemantic,
	}
	for _, pkg := range ws.Packages {
		scanWorkspacePackage(pkg, ctx, &facts)
	}
	recordResolvedCalls(ctx.calls, &facts)
	facts.Bindings = model.Bindings(ctx.calls, ctx.functions)
	facts.ConcreteUses = arch.ConcreteUses(resolved, ctx.calls, ctx.typeDeclarations, facts.Bindings)
	writes := facts.CollectStructures(resolved, ctx.calls, ctx.functions, ctx.typeDeclarations)
	facts.DTOFlows = arch.DTOFacts(resolved, ctx.calls, ctx.functions)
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
		ctx.semanticFiles = append(ctx.semanticFiles, model.GoSourceFile{Pkg: pkg, File: file})
	}
	if !typed {
		if ctx.collectSemantic {
			ctx.partialPoolCalls = append(ctx.partialPoolCalls, runtime.PartialPoolFileCalls(ctx.repo, pkg, file)...)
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
			facts.Imports = append(facts.Imports, Import{From: pkg.PkgPath, To: imported.PkgPath, At: model.AnchorAt(repo, pkg.Fset, imp.Pos())})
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
	at := model.AnchorAt(ctx.repo, pkg.Fset, fnDecl.Pos())
	source := model.FunctionSource{Fn: fn, Decl: fnDecl, Pkg: pkg, At: at}
	ctx.functions[id] = source
	facts.Functions[id] = Function{ID: id, Package: pkg.PkgPath, At: at}
	if fn.Exported() {
		facts.Signatures[pkg.PkgPath] = append(facts.Signatures[pkg.PkgPath], id+" "+arch.SemanticSignature(fn.Signature()))
	}
	ctx.calls = append(ctx.calls, model.FunctionCalls(ctx.repo, source)...)
}

func recordTypeDeclGroup(pkg *packages.Package, group *ast.GenDecl, ctx *workspaceScanCtx, facts *Go) {
	for _, spec := range group.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		name := ts.Name
		if obj, ok := pkg.TypesInfo.Defs[name].(*types.TypeName); ok {
			ctx.typeDeclarations[obj] = model.AnchorAt(ctx.repo, pkg.Fset, name.Pos())
			if obj.Exported() {
				facts.Signatures[pkg.PkgPath] = append(facts.Signatures[pkg.PkgPath], arch.ExportedTypeFacts(obj)...)
			}
		}
	}
}

func recordResolvedCalls(calls []model.CallSource, facts *Go) {
	for i := range calls {
		call := &calls[i]
		if target, local := facts.TypeCoverage[call.Package]; local && target != Complete {
			call.Call.Kind, call.Call.To, call.Call.Interface, call.Fn, call.Param = "unresolved", "", "", nil, -1
		}
		facts.Calls = append(facts.Calls, call.Call)
	}
}

func collectAllSemanticFacts(ctx *workspaceScanCtx, writes map[string][]model.StateAssignment, facts *Go) {
	repo := ctx.repo
	facts.ConsumerCalls, facts.FieldInjections, facts.ContractSubstitutions = arch.CollectInterfaceConsumers(repo, ctx.calls, ctx.functions, facts.TypeCoverage)
	facts.ConcreteDependencies = arch.ConcreteDependencies(repo, ctx.semanticFiles, ctx.calls, ctx.functions, ctx.typeDeclarations, *facts)
	facts.PackageRoles = arch.PackageRoles(repo, ctx.semanticFiles, ctx.calls, ctx.functions, ctx.typeDeclarations, *facts)
	facts.ConcreteTypeBranches = arch.ConcreteTypeBranches(repo, ctx.functions, ctx.typeDeclarations, writes, facts.PackageRoles)
	arch.DTOFlows(repo, ctx.calls, ctx.functions, facts)
	arch.TransactionFacts(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	facts.PoolConfigs = runtime.CollectPoolConfigs(repo, ctx.calls, ctx.partialPoolCalls, ctx.functions)
	var requestCalls []model.CallSource
	facts.HTTPTransports, facts.HTTPRequests, requestCalls = runtime.CollectHTTPTransports(repo, ctx.ws.Packages, ctx.semanticFiles, ctx.calls)
	facts.SQLHTTPOrders = runtime.CollectSQLHTTPOrders(repo, ctx.ws.Packages, ctx.calls, requestCalls)
	facts.LoopFileCloses, facts.FileCloseResults = runtime.CollectLoopFileCloses(repo, ctx.ws.Packages, ctx.calls)
	facts.SubprocessContexts = runtime.CollectSubprocessContexts(repo, ctx.ws.Packages, ctx.calls)
	facts.GinContextFlows = runtime.CollectGinContextFlows(repo, ctx.semanticFiles, ctx.functions)
	arch.CollectBehavioralDispatch(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	arch.CollectResponsibilities(repo, ctx.calls, ctx.functions, ctx.typeDeclarations, facts)
	arch.CollectArchitectureFacts(repo, ctx.calls, ctx.functions, facts)
}

func skipSourceDirectory(classifier *analyzer.RepoFileClassifier, rel string) bool {
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if classifier.ShouldSkipWalkDirForSource(filepath.ToSlash(dir)) {
			return true
		}
	}
	return false
}

package gotypes

import (
	"bytes"
	"context"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
	"golang.org/x/tools/go/packages"
)

// AnalyzeGoPackageSemantics performs cross-file package-level go/types & inter-procedural checks.
func AnalyzeGoPackageSemantics(ctx context.Context, pkgDir string, rt policy.RuntimeConfig) ([]astcore.Finding, error) {
	findings, _, err := AnalyzeGoPackageSemanticsDetailed(ctx, pkgDir, rt)
	return findings, err
}

// AnalyzeGoPackageSemanticsDetailed performs cross-file package-level checks and surfaces unresolved type errors.
func AnalyzeGoPackageSemanticsDetailed(ctx context.Context, pkgDir string, rt policy.RuntimeConfig) ([]astcore.Finding, []string, error) {
	return NewGoLoads(ctx).AnalyzePackage(pkgDir, rt)
}

type loadedPackageAST struct {
	fset      *token.FileSet
	files     []*ast.File
	filePaths []string
	pkgName   string
	typeErrs  []string
	info      *types.Info
}

func (loads *GoLoads) AnalyzePackage(pkgDir string, rt policy.RuntimeConfig) ([]astcore.Finding, []string, error) {
	loaded, err := loads.loadPackageASTForAudit(pkgDir)
	if err != nil || len(loaded.files) == 0 {
		return nil, loaded.typeErrs, err
	}

	var findings []astcore.Finding
	addPkgFindingWithRelated := newPkgFindingAdder(loaded.fset, loaded.files, loaded.filePaths, &findings)
	addPkgFinding := func(ruleID string, pos token.Pos, sym, msg, conf string) {
		addPkgFindingWithRelated(ruleID, pos, sym, msg, conf, nil)
	}

	guardKeys := rt.EffectiveGuardKeys()
	ctx := newPkgContractAuditCtx(loaded.fset, loaded.info, rt, loaded.files, guardKeys, addPkgFindingWithRelated)
	for _, f := range loaded.files {
		inspectPkgFileContracts(ctx, f)
	}
	reportPkgMethodBloat(ctx, rt.EffectiveThresholds().MaxTypeMethods)
	// 这里只收集调用点；Post-Flight 按实际 diff 归因后再去重。
	for _, f := range loaded.files {
		collectFileLockedHelperFindings(ctx, f)
	}
	checkSiblingConsistency(ctx.stats.siblings, loaded.files, loaded.fset, guardKeys, addPkgFinding)
	return findings, loaded.typeErrs, nil
}

func (loads *GoLoads) loadPackageASTForAudit(pkgDir string) (loadedPackageAST, error) {
	var out loadedPackageAST
	if wsPkg, wsErr, ok := loads.loadWorkspacePackage(pkgDir); ok {
		collectWorkspacePackageFiles(wsPkg, wsErr, &out)
	} else if wsErr != nil {
		out.typeErrs = append(out.typeErrs, wsErr.Error())
	}
	if len(out.files) > 0 {
		return out, nil
	}
	return loads.loadFallbackPackageAST(pkgDir, out.typeErrs)
}

func collectWorkspacePackageFiles(wsPkg *packages.Package, wsErr error, out *loadedPackageAST) {
	out.fset, out.info, out.pkgName = wsPkg.Fset, wsPkg.TypesInfo, wsPkg.Name
	for _, af := range wsPkg.Syntax {
		if af == nil {
			continue
		}
		fp := out.fset.PositionFor(af.Pos(), false).Filename
		if strings.HasSuffix(fp, "_test.go") {
			continue
		}
		out.files = append(out.files, af)
		out.filePaths = append(out.filePaths, fp)
	}
	if wsErr != nil {
		out.typeErrs = append(out.typeErrs, wsErr.Error())
	}
	for _, pe := range wsPkg.Errors {
		if len(out.typeErrs) >= 12 {
			break
		}
		out.typeErrs = append(out.typeErrs, pe.Msg)
	}
	if wsPkg.IllTyped && len(out.typeErrs) == 0 {
		out.typeErrs = append(out.typeErrs, "package "+out.pkgName+" is ill-typed (check dependent packages)")
	}
}

func (loads *GoLoads) loadFallbackPackageAST(pkgDir string, priorErrs []string) (loadedPackageAST, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return loadedPackageAST{typeErrs: priorErrs}, err
	}
	out := loadedPackageAST{fset: token.NewFileSet(), typeErrs: priorErrs}
	var parseErrs []string
	for _, ent := range entries {
		parseFallbackGoEntry(pkgDir, ent, &out, &parseErrs)
	}
	if len(out.files) == 0 {
		if len(parseErrs) > 0 {
			out.typeErrs = parseErrs
		}
		return out, nil
	}
	typeCheckFallbackAST(loads.ctx, pkgDir, parseErrs, &out)
	return out, nil
}

func parseFallbackGoEntry(pkgDir string, ent os.DirEntry, out *loadedPackageAST, parseErrs *[]string) {
	name := ent.Name()
	if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
		return
	}
	fp := filepath.Join(pkgDir, name)
	parsed, err := parser.ParseFile(out.fset, fp, nil, parser.ParseComments)
	if err != nil {
		*parseErrs = append(*parseErrs, name+": "+err.Error())
		return
	}
	if out.pkgName == "" {
		out.pkgName = parsed.Name.Name
	} else if parsed.Name.Name != out.pkgName {
		return
	}
	out.files = append(out.files, parsed)
	out.filePaths = append(out.filePaths, fp)
}

func typeCheckFallbackAST(ctx context.Context, pkgDir string, parseErrs []string, out *loadedPackageAST) {
	out.info = &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	out.typeErrs = append(out.typeErrs, parseErrs...)
	conf := types.Config{
		Importer: newLocalPackageImporter(ctx, pkgDir, out.fset),
		Error: func(e error) {
			if e != nil && len(out.typeErrs) < 12 {
				out.typeErrs = append(out.typeErrs, e.Error())
			}
		},
	}
	if _, checkErr := conf.Check(out.pkgName, out.fset, out.files, out.info); checkErr != nil && len(out.typeErrs) == 0 {
		out.typeErrs = append(out.typeErrs, checkErr.Error())
	}
}

func newPkgFindingAdder(
	fset *token.FileSet,
	files []*ast.File,
	filePaths []string,
	findings *[]astcore.Finding,
) func(string, token.Pos, string, string, string, []astcore.RelatedLocation) *astcore.Finding {
	allowsByFile := make(map[string]map[int]policy.InlineAllow, len(files))
	for i, f := range files {
		allowsByFile[filepath.ToSlash(filePaths[i])] = astcore.CollectCommentAllows(fset, f)
	}
	return func(ruleID string, pos token.Pos, sym, msg, conf string, related []astcore.RelatedLocation) *astcore.Finding {
		p := fset.PositionFor(pos, false)
		normF := filepath.ToSlash(p.Filename)
		finding := astcore.Finding{
			RuleID: ruleID, File: normF, Line: p.Line, Symbol: sym, Message: msg, Confidence: conf, RelatedLocations: related,
		}
		if m, ok := allowsByFile[normF]; ok {
			if allow, hit := m[p.Line]; hit && allow.RuleID == ruleID {
				finding.Waived, finding.WaiveNote = true, allow.Reason
			} else if allow, hit := m[p.Line-1]; hit && allow.RuleID == ruleID {
				finding.Waived, finding.WaiveNote = true, allow.Reason
			}
		}
		*findings = append(*findings, finding)
		return &(*findings)[len(*findings)-1]
	}
}

func newPkgContractAuditCtx(
	fset *token.FileSet,
	info *types.Info,
	rt policy.RuntimeConfig,
	files []*ast.File,
	guardKeys []string,
	addFindingWithRelated func(string, token.Pos, string, string, string, []astcore.RelatedLocation) *astcore.Finding,
) *pkgContractAuditCtx {
	return &pkgContractAuditCtx{
		fset:          fset,
		info:          info,
		rt:            rt,
		pkgHelpers:    CollectPkgHelperFacts(files),
		helpers:       goflow.NewIOHelperIndex(),
		siblingGuards: goflow.NewSiblingGuardAnalysis(files, info, guardKeys),
		stats: pkgContractStats{
			methodCounts: make(map[string]int),
			methodLocs:   make(map[string][]astcore.RelatedLocation),
			typePos:      make(map[string]token.Pos),
		},
		addFinding: func(ruleID string, pos token.Pos, sym, msg, conf string) {
			addFindingWithRelated(ruleID, pos, sym, msg, conf, nil)
		},
		addFindingWithRelated: addFindingWithRelated,
	}
}

func reportPkgMethodBloat(ctx *pkgContractAuditCtx, maxMethods int) {
	for typeName, cnt := range ctx.stats.methodCounts {
		if cnt > maxMethods {
			ctx.addFindingWithRelated(policy.RuleGodStructSRP, ctx.stats.typePos[typeName], typeName,
				"type "+typeName+" defines "+strconv.Itoa(cnt)+" package methods (> threshold "+strconv.Itoa(maxMethods)+"); split cohesive capabilities (SRP)",
				"medium", ctx.stats.methodLocs[typeName])
		}
	}
}

type pkgContractStats struct {
	methodCounts map[string]int
	methodLocs   map[string][]astcore.RelatedLocation
	typePos      map[string]token.Pos
	siblings     []goflow.SiblingSummary
}

type pkgContractAuditCtx struct {
	fset                  *token.FileSet
	info                  *types.Info
	rt                    policy.RuntimeConfig
	pkgHelpers            PkgHelperFacts
	helpers               goflow.IOHelperIndex
	siblingGuards         *goflow.SiblingGuardAnalysis
	stats                 pkgContractStats
	addFinding            func(string, token.Pos, string, string, string)
	addFindingWithRelated func(string, token.Pos, string, string, string, []astcore.RelatedLocation) *astcore.Finding
}

func inspectPkgFileContracts(ctx *pkgContractAuditCtx, f *ast.File) {
	imports := astcore.GoFileImports(f)
	for _, decl := range f.Decls {
		if gd, ok := decl.(*ast.GenDecl); ok {
			inspectPkgGenDeclContracts(ctx, gd)
			continue
		}
		if fn, ok := decl.(*ast.FuncDecl); ok {
			inspectPkgFuncContracts(ctx, imports, fn)
		}
	}
}

func inspectPkgGenDeclContracts(ctx *pkgContractAuditCtx, gd *ast.GenDecl) {
	maxIface := ctx.rt.EffectiveThresholds().MaxInterfaceMethods
	for _, spec := range gd.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		ctx.stats.typePos[ts.Name.Name] = ts.Pos()
		if _, isIface := ts.Type.(*ast.InterfaceType); !isIface || ctx.info == nil || ctx.info.Defs == nil {
			continue
		}
		obj := ctx.info.Defs[ts.Name]
		if obj == nil || obj.Type() == nil {
			continue
		}
		if ifaceType, ok := obj.Type().Underlying().(*types.Interface); ok && ifaceType.IsMethodSet() && ifaceType.NumMethods() > maxIface {
			ctx.addFinding(policy.RuleLargeInterfaceISP, ts.Pos(), ts.Name.Name,
				"interface "+ts.Name.Name+" declares "+strconv.Itoa(ifaceType.NumMethods())+" methods (>"+strconv.Itoa(maxIface)+"); prefer smaller consumer-side interfaces (ISP)",
				"medium")
		}
	}
}

func inspectPkgFuncContracts(ctx *pkgContractAuditCtx, imports map[string]string, fn *ast.FuncDecl) {
	if recvType := astcore.ReceiverTypeName(fn.Recv); recvType != "" {
		ctx.stats.methodCounts[recvType]++
		p := ctx.fset.Position(fn.Pos())
		ctx.stats.methodLocs[recvType] = append(ctx.stats.methodLocs[recvType], astcore.RelatedLocation{
			File: filepath.ToSlash(p.Filename),
			Line: p.Line,
		})
		if _, exists := ctx.stats.typePos[recvType]; !exists {
			ctx.stats.typePos[recvType] = fn.Pos()
		}
	}
	if fn.Body == nil {
		return
	}
	fullName := astcore.QualifiedFnName(fn)
	ctx.helpers.Add(fn, ctx.info, goflow.CollectHelperIO(fn.Body, ctx.fset, ctx.info, imports))
	if ctx.info != nil && ctx.info.Types != nil {
		checkTypedIgnoredErrors(fn.Body, fullName, ctx.info, ctx.addFinding)
	}
	goflow.CheckOnConflictRowsAffected(fn, fullName, ctx.pkgHelpers.RowsAffected, ctx.addFinding)
	goflow.CheckLateValidationAfterWrites(fn, fullName, ctx.addFinding)
	if sib, ok := summarizeSiblingMethod(ctx.fset, fn, ctx.siblingGuards); ok {
		ctx.stats.siblings = append(ctx.stats.siblings, sib)
	}
}

func collectFileLockedHelperFindings(ctx *pkgContractAuditCtx, f *ast.File) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		collectFuncLockedHelperFindings(ctx, fn)
	}
}

func collectFuncLockedHelperFindings(ctx *pkgContractAuditCtx, fn *ast.FuncDecl) {
	caller := astcore.QualifiedFnName(fn)
	for _, hit := range goflow.LockedHelpers(fn.Body, ctx.info, ctx.helpers) {
		pos := ctx.fset.PositionFor(hit.Acquire, false)
		locs := append([]astcore.RelatedLocation{{File: filepath.ToSlash(pos.Filename), Line: pos.Line}}, hit.Helper.Locs...)
		msg := "inter-procedural lock " + hit.Lock + " held in " + caller + " while calling helper " + astcore.ExprName(hit.Call.Fun) + " (performs " + strings.Join(hit.Helper.Calls, ", ") + ")"
		finding := ctx.addFindingWithRelated(policy.RuleIOInsideLock, hit.Call.Pos(), caller, msg, hit.Confidence, locs)
		finding.HeldLock = hit.Lock
	}
}

func newLocalPackageImporter(ctx context.Context, pkgDir string, fset *token.FileSet) *localPackageImporter {
	return &localPackageImporter{
		ctx: ctx, pkgDir: pkgDir, fset: fset, stdImp: importer.Default(),
		localMap: make(map[string]string), cache: make(map[string]*types.Package), visiting: make(map[string]bool),
	}
}

func (li *localPackageImporter) ensureLocalMap() {
	if li.loaded {
		return
	}
	li.loaded = true
	if li.ctx == nil {
		return
	}
	ctx, cancel := context.WithTimeout(li.ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-f", "{{.ImportPath}}={{.Dir}}", "./...")
	cmd.Dir = astcore.FindGoModRoot(li.pkgDir)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if eq := strings.IndexByte(line, '='); eq > 0 {
			li.localMap[strings.TrimSpace(line[:eq])] = strings.TrimSpace(line[eq+1:])
		}
	}
}

func (li *localPackageImporter) Import(path string) (*types.Package, error) {
	if pkg, ok := li.cache[path]; ok {
		return pkg, nil
	}
	li.ensureLocalMap()
	if dir, ok := li.localMap[path]; ok && !li.visiting[path] {
		if checked := li.loadLocalDirPackage(path, dir); checked != nil {
			return checked, nil
		}
	}
	pkg, err := li.stdImp.Import(path)
	if err == nil && pkg != nil {
		li.cache[path] = pkg
	}
	return pkg, err
}

func (li *localPackageImporter) loadLocalDirPackage(path, dir string) *types.Package {
	li.visiting[path] = true
	defer delete(li.visiting, path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	pkgFiles := li.parseDirGoFiles(dir, entries)
	if len(pkgFiles) == 0 {
		return nil
	}
	cfg := types.Config{Importer: li, Error: func(error) {}}
	checked, checkErr := cfg.Check(path, li.fset, pkgFiles, nil)
	if checkErr != nil && checked == nil {
		return nil
	}
	if checked != nil {
		li.cache[path] = checked
	}
	return checked
}

func (li *localPackageImporter) parseDirGoFiles(dir string, entries []os.DirEntry) []*ast.File {
	var pkgFiles []*ast.File
	var pName string
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		pf, err := parser.ParseFile(li.fset, filepath.Join(dir, ent.Name()), nil, 0)
		if err != nil {
			continue
		}
		if pName == "" {
			pName = pf.Name.Name
		}
		if pf.Name.Name == pName {
			pkgFiles = append(pkgFiles, pf)
		}
	}
	return pkgFiles
}

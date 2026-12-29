package gotypes

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// PkgHelperFacts holds single-package inter-procedural helper capabilities used across AST checks.
type PkgHelperFacts struct {
	IoImports       map[string]string
	Funcs           map[string]*ast.FuncDecl
	TxRollback      map[string]bool
	LoopbackChecks  map[string]bool
	RowsAffected    map[string]bool
	ClosesParam     map[string]map[int]bool
	ErrChecksParam  map[string]map[int]bool
	TransfersParam  map[string]map[int]bool
	ResourceHelpers goflow.ResourceHelperSummary
}

var (
	sqlWordSelectRe    = regexp.MustCompile(`\bselect\b`)
	sqlWordFromRe      = regexp.MustCompile(`\bfrom\b`)
	sqlBoundedSelectRe = regexp.MustCompile(`(?:\bwhere\b|\blimit\b|\bfetch\s+(?:first|next)\b|\btop\s+\d+\b|\b(?:count|sum|avg|min|max|bool_or|bool_and|array_agg|string_agg|json_agg|jsonb_agg|unnest|json_array_elements|json_array_elements_text|jsonb_array_elements_text|json_each|generate_series|regexp_split_to_table|string_to_table)\s*\()`)
)

type localPackageImporter struct {
	ctx      context.Context
	pkgDir   string
	fset     *token.FileSet
	stdImp   types.Importer
	localMap map[string]string
	cache    map[string]*types.Package
	visiting map[string]bool
	loaded   bool
}

func matchExprParamIdx(e ast.Expr, paramIdx map[string]int) (int, bool) {
	if e == nil || len(paramIdx) == 0 {
		return -1, false
	}
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.Ident:
			idx, ok := paramIdx[x.Name]
			return idx, ok
		case *ast.SelectorExpr:
			// Match resp.Body and nested wrapper fields like ir.Response.Body passed to a close/drain helper.
			if base := astcore.BodySelectorBaseIdent(x); base != "" {
				idx, hit := paramIdx[base]
				return idx, hit
			}
			return -1, false
		default:
			return -1, false
		}
	}
}

type helperParamCall struct {
	callee   string
	argIdx   int
	paramIdx int
}

type helperFnEntry struct {
	keys       []string
	calls      []string
	paramCalls []helperParamCall
}

type helperCapMask uint8

const (
	helperCapRollback helperCapMask = 1 << iota
	helperCapRowsAffected
	helperCapRemoteAddr
	helperCapLoopbackTrusted
)

type helperFnScan struct {
	paramIdx        map[string]int
	calls           []string
	paramCalls      []helperParamCall
	caps            helperCapMask
	directCloses    map[int]bool
	directErrChecks map[int]bool
	directTransfers map[int]bool
}

// CollectPkgHelperFacts scans files to summarize inter-procedural helper capabilities in a package.
func CollectPkgHelperFacts(files []*ast.File) PkgHelperFacts {
	facts := PkgHelperFacts{
		Funcs:          make(map[string]*ast.FuncDecl),
		TxRollback:     make(map[string]bool),
		LoopbackChecks: make(map[string]bool),
		RowsAffected:   make(map[string]bool),
		ClosesParam:    make(map[string]map[int]bool),
		ErrChecksParam: make(map[string]map[int]bool),
		TransfersParam: make(map[string]map[int]bool),
	}
	var entries []helperFnEntry
	for _, f := range files {
		entries = appendFileHelperFacts(f, &facts, entries)
	}
	// Propagate helper capabilities across same-package function calls (2-hop transitive closure).
	for pass := 0; pass < 2; pass++ {
		for _, ent := range entries {
			propagateHelperEntry(&facts, ent)
		}
	}
	facts.ResourceHelpers = goflow.CollectFilesResourceHelperSummary(files, nil)
	return facts
}

func appendFileHelperFacts(f *ast.File, facts *PkgHelperFacts, entries []helperFnEntry) []helperFnEntry {
	if f == nil {
		return entries
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name == nil {
			continue
		}
		entries = append(entries, collectSingleFuncHelperFacts(fn, facts))
	}
	return entries
}

func collectSingleFuncHelperFacts(fn *ast.FuncDecl, facts *PkgHelperFacts) helperFnEntry {
	keys := make([]string, 0, 2)
	if recv := astcore.ReceiverTypeName(fn.Recv); recv != "" {
		keys = append(keys, recv+"."+fn.Name.Name)
	}
	keys = append(keys, fn.Name.Name)
	for _, k := range keys {
		facts.Funcs[k] = fn
	}
	scan := &helperFnScan{
		paramIdx:        astcore.FlattenFuncParamIndices(fn.Type),
		directCloses:    make(map[int]bool),
		directErrChecks: make(map[int]bool),
		directTransfers: make(map[int]bool),
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		scanHelperBodyNode(n, scan)
		return true
	})
	applyDirectHelperScan(keys, scan, facts)
	return helperFnEntry{keys: keys, calls: scan.calls, paramCalls: scan.paramCalls}
}

func scanHelperAssignStmt(x *ast.AssignStmt, scan *helperFnScan) {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			break
		}
		id, ok := x.Lhs[i].(*ast.Ident)
		if !ok || id.Name == "" || id.Name == "_" {
			continue
		}
		if idx, hit := matchExprParamIdx(rhs, scan.paramIdx); hit {
			if _, exists := scan.paramIdx[id.Name]; !exists {
				scan.paramIdx[id.Name] = idx
			}
		}
	}
}

func scanHelperBodyNode(n ast.Node, scan *helperFnScan) {
	switch x := n.(type) {
	case *ast.AssignStmt:
		scanHelperAssignStmt(x, scan)
	case *ast.CallExpr:
		scanHelperCallExpr(x, scan)
	case *ast.ReturnStmt:
		scanHelperReturnStmt(x, scan)
	case *ast.SelectorExpr:
		scanHelperSelector(x, scan)
	case *ast.Ident:
		lowID := strings.ToLower(x.Name)
		if strings.Contains(lowID, "remoteip") || strings.Contains(lowID, "peerip") {
			scan.caps |= helperCapRemoteAddr
		}
	}
}

func scanHelperCallExpr(x *ast.CallExpr, scan *helperFnScan) {
	c := astcore.ExprName(x.Fun)
	if c != "" {
		scan.calls = append(scan.calls, c)
	}
	if strings.Contains(c, "Rollback") {
		scan.caps |= helperCapRollback
	}
	if strings.HasSuffix(strings.ToLower(c), ".rowsaffected") {
		scan.caps |= helperCapRowsAffected
	}
	scanHelperResourceSuffixes(c, scan)
	if astcore.IsRowsCollectorHelperCall(c) {
		for _, arg := range x.Args {
			if idx, ok := matchExprParamIdx(arg, scan.paramIdx); ok {
				scan.directCloses[idx] = true
				scan.directErrChecks[idx] = true
			}
		}
	}
	if c != "" && len(scan.paramIdx) > 0 {
		for argIdx, arg := range x.Args {
			if idx, ok := matchExprParamIdx(arg, scan.paramIdx); ok {
				scan.paramCalls = append(scan.paramCalls, helperParamCall{callee: c, argIdx: argIdx, paramIdx: idx})
			}
		}
	}
}

func scanHelperResourceSuffixes(c string, scan *helperFnScan) {
	if strings.HasSuffix(c, ".Body.Close") {
		base := strings.TrimSuffix(c, ".Body.Close")
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if idx, ok := scan.paramIdx[base]; ok {
			scan.directCloses[idx] = true
		}
	} else if strings.HasSuffix(c, ".Close") {
		if idx, ok := scan.paramIdx[strings.TrimSuffix(c, ".Close")]; ok {
			scan.directCloses[idx] = true
		}
	}
	if strings.HasSuffix(c, ".Err") {
		if idx, ok := scan.paramIdx[strings.TrimSuffix(c, ".Err")]; ok {
			scan.directErrChecks[idx] = true
		}
	}
}

func scanHelperReturnStmt(x *ast.ReturnStmt, scan *helperFnScan) {
	if len(scan.paramIdx) == 0 {
		return
	}
	for _, r := range x.Results {
		for _, nm := range astcore.CollectOwnershipTransferIdents(r, nil) {
			if idx, ok := scan.paramIdx[nm]; ok {
				scan.directTransfers[idx] = true
			}
		}
	}
}

func scanHelperSelector(x *ast.SelectorExpr, scan *helperFnScan) {
	if x.Sel.Name == "RemoteAddr" {
		scan.caps |= helperCapRemoteAddr
	} else if x.Sel.Name == "IsLoopback" || x.Sel.Name == "trustedLocalNets" {
		scan.caps |= helperCapLoopbackTrusted
	}
	lowSel := strings.ToLower(x.Sel.Name)
	if strings.Contains(lowSel, "remoteip") || strings.Contains(lowSel, "peerip") {
		scan.caps |= helperCapRemoteAddr
	}
}

func applyDirectHelperScan(keys []string, scan *helperFnScan, facts *PkgHelperFacts) {
	for _, k := range keys {
		if scan.caps&helperCapRollback != 0 {
			facts.TxRollback[k] = true
		}
		if scan.caps&helperCapRowsAffected != 0 {
			facts.RowsAffected[k] = true
		}
		if scan.caps&(helperCapRemoteAddr|helperCapLoopbackTrusted) == (helperCapRemoteAddr | helperCapLoopbackTrusted) {
			facts.LoopbackChecks[k] = true
		}
		for idx := range scan.directCloses {
			astcore.SetHelperParamFlag(facts.ClosesParam, k, idx)
		}
		for idx := range scan.directErrChecks {
			astcore.SetHelperParamFlag(facts.ErrChecksParam, k, idx)
		}
		for idx := range scan.directTransfers {
			astcore.SetHelperParamFlag(facts.TransfersParam, k, idx)
		}
	}
}

func propagateHelperEntry(facts *PkgHelperFacts, ent helperFnEntry) {
	for _, c := range ent.calls {
		propagateHelperMapHit(ent.keys, c, facts.TxRollback)
		propagateHelperMapHit(ent.keys, c, facts.RowsAffected)
		propagateHelperMapHit(ent.keys, c, facts.LoopbackChecks)
	}
	for _, pc := range ent.paramCalls {
		propagateHelperParamHit(ent.keys, pc, facts.ClosesParam)
		propagateHelperParamHit(ent.keys, pc, facts.ErrChecksParam)
		propagateHelperParamHit(ent.keys, pc, facts.TransfersParam)
	}
}

func propagateHelperMapHit(keys []string, callee string, flagMap map[string]bool) {
	if !astcore.CalleeMatchesHelperMap(callee, flagMap) {
		return
	}
	for _, k := range keys {
		flagMap[k] = true
	}
}

func propagateHelperParamHit(keys []string, pc helperParamCall, paramMap map[string]map[int]bool) {
	if !astcore.CalleeMatchesHelperParam(pc.callee, pc.argIdx, paramMap) {
		return
	}
	for _, k := range keys {
		astcore.SetHelperParamFlag(paramMap, k, pc.paramIdx)
	}
}

// CheckSemanticFilePatterns runs deterministic AST + domain safety checks on a single parsed Go file.
func CheckSemanticFilePatterns(
	path string,
	fset *token.FileSet,
	f *ast.File,
	rt policy.RuntimeConfig,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
) {
	txResolver := gotx.NewDefaultDiskTxResolver("", path, fset, []astcore.PkgASTFile{{Path: path, Fset: fset, File: f}})
	CheckSemanticFilePatternsWithHelpers(SemanticFileAuditInput{
		Path: path, Fset: fset, File: f, Rt: rt, TxResolver: txResolver,
		PkgHelpers: CollectPkgHelperFacts([]*ast.File{f}), AddTag: addTag, AddFinding: addFinding,
	})
}

// SemanticFileAuditInput bundles inputs for CheckSemanticFilePatternsWithHelpers.
type SemanticFileAuditInput struct {
	Path       string
	Fset       *token.FileSet
	File       *ast.File
	Rt         policy.RuntimeConfig
	TxResolver *gotx.TxPackageResolver
	PkgHelpers PkgHelperFacts
	AddTag     func(string)
	AddFinding func(string, token.Pos, string, string, string)
}

// CheckSemanticFilePatternsWithHelpers runs deterministic AST + domain safety checks using precomputed helpers.
func CheckSemanticFilePatternsWithHelpers(in SemanticFileAuditInput) {
	if in.File == nil || strings.HasSuffix(in.Path, "_test.go") {
		return
	}
	normPath := "/" + strings.TrimPrefix(filepath.ToSlash(in.Path), "./")
	pkgHelpers := in.PkgHelpers
	if pkgHelpers.IoImports == nil {
		pkgHelpers.IoImports = astcore.GoFileImports(in.File)
	}
	importsZip := fileImportsArchiveZip(in.File)
	pkgSQLStrings := astcore.CollectFileSQLStringVars(in.File)
	for _, decl := range in.File.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := astcore.QualifiedFnName(fn)
		checkFunctionSemantics(funcSemanticsInput{
			normPath: normPath, fset: in.Fset, file: in.File, fn: fn, fnName: fnName, importsZip: importsZip,
			pkgSQLStrings: pkgSQLStrings, pkgHelpers: pkgHelpers, txResolver: in.TxResolver, rt: in.Rt,
			addTag: in.AddTag, addFinding: in.AddFinding,
		})
	}
}

func fileImportsArchiveZip(f *ast.File) bool {
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "archive/zip" {
			return true
		}
	}
	return false
}

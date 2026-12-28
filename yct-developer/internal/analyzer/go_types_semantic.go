package analyzer

import (
	"context"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

// SiblingSummary records guard calls inside an exported receiver method for consistency analysis.
type SiblingSummary struct {
	Receiver               string
	Method                 string
	Line                   int
	IsMutating             bool
	Guards                 map[string]bool
	idempotencyInputAbsent bool
}

// pkgHelperFacts holds single-package inter-procedural helper capabilities used across AST checks.
type pkgHelperFacts struct {
	ioImports      map[string]string
	funcs          map[string]*ast.FuncDecl
	txRollback     map[string]bool
	loopbackChecks map[string]bool
	rowsAffected   map[string]bool
	closesParam     map[string]map[int]bool
	errChecksParam  map[string]map[int]bool
	transfersParam  map[string]map[int]bool
	resourceHelpers ResourceHelperSummary
}

var (
	sqlWhitespaceRe    = regexp.MustCompile(`\s+`)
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

func setHelperParamFlag(m map[string]map[int]bool, key string, idx int) {
	if m[key] == nil {
		m[key] = make(map[int]bool)
	}
	m[key][idx] = true
}

func calleeMatchesHelperParam(callee string, argIdx int, m map[string]map[int]bool) bool {
	if callee == "" || argIdx < 0 || len(m) == 0 {
		return false
	}
	if pm, ok := m[callee]; ok && pm[argIdx] {
		return true
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		if pm, ok := m[callee[dot+1:]]; ok && pm[argIdx] {
			return true
		}
	}
	return false
}

func flattenFuncParamIndices(ft *ast.FuncType) map[string]int {
	out := make(map[string]int)
	if ft == nil || ft.Params == nil {
		return out
	}
	idx := 0
	for _, field := range ft.Params.List {
		if len(field.Names) == 0 {
			idx++
			continue
		}
		for _, nm := range field.Names {
			if nm != nil && nm.Name != "" && nm.Name != "_" {
				out[nm.Name] = idx
			}
			idx++
		}
	}
	return out
}

func isRowsCollectorHelperCall(callee string) bool {
	return callee == "pgx.CollectRows" || callee == "pgx.CollectOneRow" || callee == "pgx.CollectExactlyOneRow" ||
		callee == "pgx.ForEachRow" || strings.HasSuffix(callee, ".CollectRows") ||
		strings.HasSuffix(callee, ".CollectOneRow") || strings.HasSuffix(callee, ".CollectExactlyOneRow") ||
		strings.HasSuffix(callee, ".ForEachRow")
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
			if base := bodySelectorBaseIdent(x); base != "" {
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

func collectPkgHelperFacts(files []*ast.File) pkgHelperFacts {
	facts := pkgHelperFacts{
		funcs:          make(map[string]*ast.FuncDecl),
		txRollback:     make(map[string]bool),
		loopbackChecks: make(map[string]bool),
		rowsAffected:   make(map[string]bool),
		closesParam:    make(map[string]map[int]bool),
		errChecksParam: make(map[string]map[int]bool),
		transfersParam: make(map[string]map[int]bool),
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
	facts.resourceHelpers = CollectFilesResourceHelperSummary(files, nil)
	return facts
}

func appendFileHelperFacts(f *ast.File, facts *pkgHelperFacts, entries []helperFnEntry) []helperFnEntry {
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

func collectSingleFuncHelperFacts(fn *ast.FuncDecl, facts *pkgHelperFacts) helperFnEntry {
	keys := make([]string, 0, 2)
	if recv := receiverTypeName(fn.Recv); recv != "" {
		keys = append(keys, recv+"."+fn.Name.Name)
	}
	keys = append(keys, fn.Name.Name)
	for _, k := range keys {
		facts.funcs[k] = fn
	}
	scan := &helperFnScan{
		paramIdx:        flattenFuncParamIndices(fn.Type),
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
	c := exprName(x.Fun)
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
	if isRowsCollectorHelperCall(c) {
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
		for _, nm := range collectOwnershipTransferIdents(r, nil) {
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

func applyDirectHelperScan(keys []string, scan *helperFnScan, facts *pkgHelperFacts) {
	for _, k := range keys {
		if scan.caps&helperCapRollback != 0 {
			facts.txRollback[k] = true
		}
		if scan.caps&helperCapRowsAffected != 0 {
			facts.rowsAffected[k] = true
		}
		if scan.caps&(helperCapRemoteAddr|helperCapLoopbackTrusted) == (helperCapRemoteAddr | helperCapLoopbackTrusted) {
			facts.loopbackChecks[k] = true
		}
		for idx := range scan.directCloses {
			setHelperParamFlag(facts.closesParam, k, idx)
		}
		for idx := range scan.directErrChecks {
			setHelperParamFlag(facts.errChecksParam, k, idx)
		}
		for idx := range scan.directTransfers {
			setHelperParamFlag(facts.transfersParam, k, idx)
		}
	}
}

func propagateHelperEntry(facts *pkgHelperFacts, ent helperFnEntry) {
	for _, c := range ent.calls {
		propagateHelperMapHit(ent.keys, c, facts.txRollback)
		propagateHelperMapHit(ent.keys, c, facts.rowsAffected)
		propagateHelperMapHit(ent.keys, c, facts.loopbackChecks)
	}
	for _, pc := range ent.paramCalls {
		propagateHelperParamHit(ent.keys, pc, facts.closesParam)
		propagateHelperParamHit(ent.keys, pc, facts.errChecksParam)
		propagateHelperParamHit(ent.keys, pc, facts.transfersParam)
	}
}

func propagateHelperMapHit(keys []string, callee string, flagMap map[string]bool) {
	if !calleeMatchesHelperMap(callee, flagMap) {
		return
	}
	for _, k := range keys {
		flagMap[k] = true
	}
}

func propagateHelperParamHit(keys []string, pc helperParamCall, paramMap map[string]map[int]bool) {
	if !calleeMatchesHelperParam(pc.callee, pc.argIdx, paramMap) {
		return
	}
	for _, k := range keys {
		setHelperParamFlag(paramMap, k, pc.paramIdx)
	}
}

func calleeMatchesHelperMap(callee string, m map[string]bool) bool {
	if callee == "" || len(m) == 0 {
		return false
	}
	if m[callee] {
		return true
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		return m[callee[dot+1:]]
	}
	return false
}

func lookupPkgHelperFunc(callee string, funcs map[string]*ast.FuncDecl) *ast.FuncDecl {
	if callee == "" || len(funcs) == 0 {
		return nil
	}
	if fn, ok := funcs[callee]; ok {
		return fn
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		return funcs[callee[dot+1:]]
	}
	return nil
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
	txResolver := newDefaultDiskTxResolver("", path, fset, []pkgASTFile{{path: path, fset: fset, file: f}})
	checkSemanticFilePatternsWithHelpers(semanticFileAuditInput{
		path: path, fset: fset, file: f, rt: rt, txResolver: txResolver,
		pkgHelpers: collectPkgHelperFacts([]*ast.File{f}), addTag: addTag, addFinding: addFinding,
	})
}

type semanticFileAuditInput struct {
	path       string
	fset       *token.FileSet
	file       *ast.File
	rt         policy.RuntimeConfig
	txResolver *TxPackageResolver
	pkgHelpers pkgHelperFacts
	addTag     func(string)
	addFinding func(string, token.Pos, string, string, string)
}

func checkSemanticFilePatternsWithHelpers(in semanticFileAuditInput) {
	if in.file == nil || strings.HasSuffix(in.path, "_test.go") {
		return
	}
	normPath := "/" + strings.TrimPrefix(filepath.ToSlash(in.path), "./")
	pkgHelpers := in.pkgHelpers
	if pkgHelpers.ioImports == nil {
		pkgHelpers.ioImports = GoFileImports(in.file)
	}
	importsZip := fileImportsArchiveZip(in.file)
	pkgSQLStrings := collectFileSQLStringVars(in.file)
	for _, decl := range in.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := qualifiedFnName(fn)
		checkFunctionSemantics(funcSemanticsInput{
			normPath: normPath, fset: in.fset, file: in.file, fn: fn, fnName: fnName, importsZip: importsZip,
			pkgSQLStrings: pkgSQLStrings, pkgHelpers: pkgHelpers, txResolver: in.txResolver, rt: in.rt,
			addTag: in.addTag, addFinding: in.addFinding,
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

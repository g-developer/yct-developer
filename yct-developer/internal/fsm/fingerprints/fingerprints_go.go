package fingerprints

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

func extractGoFileSites(relPath, blobSHA string, src []byte) state.BlobFingerprintResult {
	return extractGoFileSitesWithResolver(relPath, blobSHA, src, nil)
}

func extractGoFileSitesWithResolver(relPath, blobSHA string, src []byte, resolver *analyzer.TxPackageResolver) state.BlobFingerprintResult {
	res := state.BlobFingerprintResult{
		BlobSHA256:  blobSHA,
		ParseStatus: state.ParseStatusOK,
		Sites:       []state.SiteObservationV2{},
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		// P0-C IRON LAW: Syntax error MUST report parse_status="syntax_error" and NEVER empty OK!
		res.ParseStatus = state.ParseStatusSyntaxError
		return res
	}
	res.Imports = make([]string, 0, len(pf.Imports))
	for _, imp := range pf.Imports {
		res.Imports = append(res.Imports, strings.Trim(imp.Path.Value, `"`))
	}

	if resolver == nil {
		resolver = analyzer.NewTxPackageResolver(nil, relPath)
	}
	resolver.SeedFile(relPath, fset, pf)

	// Track per-construct occurrence counter to distinguish multiple distinct sites of the same fingerprint in one file.
	seenKey := make(map[string]int)
	addSite := func(symbol, fp, conf, constructBasis string) {
		baseKey := fp + "|" + constructBasis
		occ := seenKey[baseKey]
		seenKey[baseKey]++
		cid := StableConstructID(fp, constructBasis+"#"+strconv.Itoa(occ))
		res.Sites = append(res.Sites, state.SiteObservationV2{
			SiteID:            "site_" + cid[:12],
			RelPath:           relPath,
			QualifiedSymbol:   symbol,
			ConstructIdentity: cid,
			Fingerprint:       fp,
			Confidence:        conf,
		})
	}

	res.WireShape = analyzer.ExtractGoWireShape(relPath, fset, pf)
	imports := goImportBindings(pf)
	srcStr := string(src)
	for _, decl := range pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		sym := qualifiedGoFuncName(fn)
		for _, producer := range LegacyGoProducers {
			producer.run(fn, sym, srcStr, fset, addSite)
		}
		detectGoTxRollbackSitesWithFile(pf, fn, sym, fset, resolver, addSite)
		g := goSiteContext{fn: fn, imports: imports}
		for _, producer := range NarrowGoProducers {
			producer.detect(g, func(basis string) { addSite(sym, producer.id, "medium", basis) })
		}
	}

	sort.Slice(res.Sites, func(i, j int) bool {
		return state.SiteScopeKey(res.Sites[i]) < state.SiteScopeKey(res.Sites[j])
	})
	return res
}

func extractGoTxSitesOnly(relPath string, src []byte, resolver *analyzer.TxPackageResolver) []state.SiteObservationV2 {
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil
	}
	if resolver == nil {
		resolver = analyzer.NewTxPackageResolver(nil, relPath)
	}
	resolver.SeedFile(relPath, fset, pf)
	var sites []state.SiteObservationV2
	seenKey := make(map[string]int)
	addSite := func(symbol, fp, conf, constructBasis string) {
		baseKey := fp + "|" + constructBasis
		occ := seenKey[baseKey]
		seenKey[baseKey]++
		cid := StableConstructID(fp, constructBasis+"#"+strconv.Itoa(occ))
		sites = append(sites, state.SiteObservationV2{
			SiteID:            "site_" + cid[:12],
			RelPath:           relPath,
			QualifiedSymbol:   symbol,
			ConstructIdentity: cid,
			Fingerprint:       fp,
			Confidence:        conf,
		})
	}
	for _, decl := range pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		detectGoTxRollbackSitesWithFile(pf, fn, qualifiedGoFuncName(fn), fset, resolver, addSite)
	}
	return sites
}

func qualifiedGoFuncName(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		recv := exprTypeName(fn.Recv.List[0].Type)
		if recv != "" {
			return recv + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func exprTypeName(expr ast.Expr) string {
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		return exprTypeName(star.X)
	}
	if idx, ok := expr.(*ast.IndexExpr); ok {
		return exprTypeName(idx.X)
	}
	if idxList, ok := expr.(*ast.IndexListExpr); ok {
		return exprTypeName(idxList.X)
	}
	return ""
}

func funcHasContextParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, f := range fn.Type.Params.List {
		if sel, ok := f.Type.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "context" && sel.Sel.Name == "Context" {
				return true
			}
		}
	}
	return false
}

func nodeSourceSlice(fset *token.FileSet, src string, n ast.Node) string {
	if n == nil {
		return ""
	}
	start := fset.Position(n.Pos()).Offset
	end := fset.Position(n.End()).Offset
	if start < 0 || end > len(src) || start >= end {
		return ""
	}
	return src[start:end]
}

func detectGoNegativeResultCaching(fn *ast.FuncDecl, sym, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	// Look for `if err != nil { ... }` without return followed by cache.Set/SetEx/Put, OR cache.Set inside an err!=nil block.
	sawNonReturningErrGuard := false
	for _, st := range fn.Body.List {
		if ifStmt, ok := st.(*ast.IfStmt); ok {
			if checkErrGuardCacheSet(ifStmt, sym, src, fset, addSite, &sawNonReturningErrGuard) {
				continue
			}
		}
		if sawNonReturningErrGuard {
			stText := nodeSourceSlice(fset, src, st)
			if isCacheSetCallText(stText) {
				addSite(sym, "negative_result_caching", "high", "ast_cache_set_after_err:"+NormalizeSnippetKey(stText))
				sawNonReturningErrGuard = false
			}
		}
	}
}

func checkErrGuardCacheSet(ifStmt *ast.IfStmt, sym, src string, fset *token.FileSet, addSite func(string, string, string, string), sawNonReturningErrGuard *bool) bool {
	condText := NormalizeSnippetKey(nodeSourceSlice(fset, src, ifStmt.Cond))
	if !strings.Contains(condText, "err!=nil") {
		return false
	}
	bodyText := nodeSourceSlice(fset, src, ifStmt.Body)
	// Case A: cache.Set called directly inside `if err != nil` (excluding explicit ErrNoRows / ErrNotFound).
	if isCacheSetCallText(bodyText) && !isExplicitNotFoundCheck(condText+bodyText) {
		addSite(sym, "negative_result_caching", "high", "ast_cache_set_in_err_branch:"+NormalizeSnippetKey(bodyText))
		return true
	}
	if !blockAlwaysReturns(ifStmt.Body) && !isExplicitNotFoundCheck(condText+bodyText) {
		*sawNonReturningErrGuard = true
	}
	return false
}

func isCacheSetCallText(s string) bool {
	low := strings.ToLower(s)
	return (strings.Contains(low, "cache") || strings.Contains(low, "redis") || strings.Contains(low, "rdb")) &&
		(strings.Contains(low, ".set(") || strings.Contains(low, ".setex(") || strings.Contains(low, ".put("))
}

func isExplicitNotFoundCheck(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "errnorows") || strings.Contains(low, "errnotfound") || strings.Contains(low, "notfound")
}

func blockAlwaysReturns(blk *ast.BlockStmt) bool {
	if blk == nil || len(blk.List) == 0 {
		return false
	}
	_, ok := blk.List[len(blk.List)-1].(*ast.ReturnStmt)
	return ok
}

func detectGoTimeoutSites(fn *ast.FuncDecl, sym string, hasCtxParam bool, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			inspectGoTimeoutCall(node, sym, hasCtxParam, src, fset, addSite)
		case *ast.CompositeLit:
			inspectGoTimeoutClientLit(node, sym, src, fset, addSite)
		}
		return true
	})
}

func inspectGoTimeoutCall(node *ast.CallExpr, sym string, hasCtxParam bool, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	callText := nodeSourceSlice(fset, src, node)
	if hasCtxParam && (strings.Contains(callText, "context.Background()") || strings.Contains(callText, "context.TODO()")) {
		// Detached background context inside a ctx-bearing function (excluding intentional WithTimeout cleanup/rollback).
		addSite(sym, "nested_timeout_truncation", "high", "ast_detached_bg_ctx:"+NormalizeSnippetKey(callText))
	}
	sel, ok := node.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := sel.X.(*ast.Ident)
	if ok && id.Name == "http" && (sel.Sel.Name == "Get" || sel.Sel.Name == "Post" || sel.Sel.Name == "Do") {
		addSite(sym, "missing_deadline_propagation", "high", "ast_http_default_client:"+NormalizeSnippetKey(callText))
	}
}

func inspectGoTimeoutClientLit(node *ast.CompositeLit, sym, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	sel, ok := node.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != "http" || sel.Sel.Name != "Client" {
		return
	}
	if !compositeLitHasField(node, "Timeout") {
		litText := nodeSourceSlice(fset, src, node)
		addSite(sym, "missing_deadline_propagation", "high", "ast_http_client_no_timeout:"+NormalizeSnippetKey(litText))
	}
}

func compositeLitHasField(lit *ast.CompositeLit, name string) bool {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == name {
				return true
			}
		}
	}
	return false
}

func detectGoLockIOSites(fn *ast.FuncDecl, sym, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	locked := false
	deferredUnlock := false
	for _, st := range fn.Body.List {
		stText := nodeSourceSlice(fset, src, st)
		switch classifyLockStmt(stText) {
		case "lock":
			locked = true
		case "defer_unlock":
			deferredUnlock = true
		case "unlock":
			if !deferredUnlock {
				locked = false
			}
		default:
			if locked && isBlockingIOCallText(stText) {
				addSite(sym, "lock_across_blocking_io", "high", "ast_io_under_lock:"+NormalizeSnippetKey(stText))
			}
		}
	}
}

func classifyLockStmt(stText string) string {
	if strings.Contains(stText, ".Lock()") || strings.Contains(stText, ".RLock()") {
		return "lock"
	}
	if strings.Contains(stText, "defer") && (strings.Contains(stText, ".Unlock()") || strings.Contains(stText, ".RUnlock()")) {
		return "defer_unlock"
	}
	if strings.Contains(stText, ".Unlock()") || strings.Contains(stText, ".RUnlock()") {
		return "unlock"
	}
	return ""
}

func isBlockingIOCallText(s string) bool {
	return strings.Contains(s, "http.") || strings.Contains(s, ".Do(") ||
		strings.Contains(s, ".Query") || strings.Contains(s, ".Exec") ||
		strings.Contains(s, "time.Sleep(") || strings.Contains(s, "net.Dial")
}

func detectGoTxRollbackSitesWithFile(
	pf *ast.File,
	fn *ast.FuncDecl,
	sym string,
	fset *token.FileSet,
	resolver *analyzer.TxPackageResolver,
	addSite func(string, string, string, string),
) {
	for _, iss := range analyzer.AnalyzeGoFuncTxRollback(fset, pf, fn, sym, resolver) {
		basis := "ast_tx_missing_rollback:" + sym
		if iss.Kind == "unsafe_rollback_ctx" {
			basis = "ast_tx_rollback_ctx:" + sym
		}
		addSite(sym, TxBoundaryFingerprint, "high", basis)
	}
}

func detectGoOtherDeterministicSites(fn *ast.FuncDecl, sym, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	bodyText := nodeSourceSlice(fset, src, fn.Body)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			inspectOtherDeterministicCall(call, sym, bodyText, src, fset, addSite)
		}
		return true
	})
	if sqlUpsertNoCoalesceRe.MatchString(bodyText) && !strings.Contains(strings.ToUpper(bodyText), "COALESCE(") {
		addSite(sym, "sql_upsert_partial_overwrite", "high", "ast_sql_upsert_overwrite:"+sym)
	}
}

func inspectOtherDeterministicCall(call *ast.CallExpr, sym, bodyText, src string, fset *token.FileSet, addSite func(string, string, string, string)) {
	callText := nodeSourceSlice(fset, src, call)
	if strings.Contains(callText, "io.ReadAll(") && !strings.Contains(bodyText, "LimitReader") && !strings.Contains(bodyText, "MaxBytesReader") {
		addSite(sym, "unbounded_payload_memory", "high", "ast_unbounded_readall:"+NormalizeSnippetKey(callText))
	}
	if strings.Contains(callText, "exec.Command(") && !strings.Contains(callText, "exec.CommandContext(") {
		addSite(sym, "unbounded_subprocess_pipe", "high", "ast_exec_no_ctx:"+NormalizeSnippetKey(callText))
	}
	if strings.Contains(callText, "os.Open(") && strings.Contains(callText, "filepath.Join(") &&
		!strings.Contains(bodyText, "O_NOFOLLOW") && !strings.Contains(bodyText, "filepath.Rel") {
		addSite(sym, "symlink_traversal_guard", "medium", "ast_open_join_no_guard:"+NormalizeSnippetKey(callText))
	}
}

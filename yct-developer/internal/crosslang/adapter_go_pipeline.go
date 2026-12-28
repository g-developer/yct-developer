package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

var upsertMonotonicColRe = regexp.MustCompile(`(?i)^(?:version|revision|rev|seq(?:uence)?|generation|epoch|timestamp|[a-z][a-z0-9_]*(?:_at|_at_utc|_time|_ts))$`)

func sqlHasExcludedColumnRef(tokens []analyzer.SQLToken) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			return true
		}
	}
	return false
}

func sqlHasTargetColumnRef(tokens []analyzer.SQLToken) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && i+2 < len(tokens) && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			i += 2
			continue
		}
		if !tokens[i].IsIdent() || sqlNonColumnWords[tokens[i].Upper()] {
			continue
		}
		if i+1 < len(tokens) && tokens[i+1].IsLParen() {
			continue
		}
		if strings.HasPrefix(tokens[i].Raw(), "$") {
			continue
		}
		return true
	}
	return false
}

func sqlHasTargetMonotonicColumn(tokens []analyzer.SQLToken) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i].IsWord("EXCLUDED") && i+2 < len(tokens) && tokens[i+1].IsDot() && tokens[i+2].IsIdent() {
			i += 2
			continue
		}
		if tokens[i].IsIdent() && upsertMonotonicColRe.MatchString(tokens[i].Raw()) {
			if i+1 < len(tokens) && tokens[i+1].IsLParen() {
				continue
			}
			return true
		}
	}
	return false
}

func sqlIsNonZeroComparator(tokens []analyzer.SQLToken) bool {
	tokens = unwrapSQLOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if len(tokens) == 1 && tokens[0].IsNumber() && (tokens[0].Raw() == "0" || tokens[0].Raw() == "0.0") {
		return false
	}
	return true
}

func isSQLOrderingOp(tok analyzer.SQLToken) bool {
	return tok.IsOp(">") || tok.IsOp(">=") || tok.IsOp("<") || tok.IsOp("<=")
}

func sqlDisjunctHasMonotonicGuard(tokens []analyzer.SQLToken) bool {
	tokens = unwrapSQLOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if orBranches := splitSQLTopLevelKeyword(tokens, "OR"); len(orBranches) > 1 {
		for _, br := range orBranches {
			if !sqlDisjunctHasMonotonicGuard(br) {
				return false
			}
		}
		return true
	}
	if andBranches := splitSQLTopLevelKeyword(tokens, "AND"); len(andBranches) > 1 {
		for _, br := range andBranches {
			if sqlDisjunctHasMonotonicGuard(br) {
				return true
			}
		}
		return false
	}
	depth := 0
	for i, tok := range tokens {
		if tok.IsLParen() {
			depth++
			continue
		}
		if tok.IsRParen() {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 || !isSQLOrderingOp(tok) {
			continue
		}
		lhs, rhs := tokens[:i], tokens[i+1:]
		if (sqlHasExcludedColumnRef(lhs) && sqlHasTargetColumnRef(rhs)) ||
			(sqlHasExcludedColumnRef(rhs) && sqlHasTargetColumnRef(lhs)) {
			return true
		}
		if (sqlHasTargetMonotonicColumn(lhs) && sqlIsNonZeroComparator(rhs)) ||
			(sqlHasTargetMonotonicColumn(rhs) && sqlIsNonZeroComparator(lhs)) {
			return true
		}
	}
	return false
}

func whereClauseHasMonotonicGuard(tokens []analyzer.SQLToken) bool {
	if len(tokens) == 0 || sqlWhereHasTautology(tokens, true) {
		return false
	}
	return sqlDisjunctHasMonotonicGuard(tokens)
}

func hasPreciseUpsertVersionGuard(statement string) bool {
	clauses := extractSQLUpsertClauses(analyzer.TokenizeSQL(statement))
	if len(clauses) == 0 {
		return false
	}
	for _, clause := range clauses {
		if !whereClauseHasMonotonicGuard(clause.whereTokens) {
			return false
		}
	}
	return true
}

func collectErrorResultPositions(fn *ast.FuncDecl) ([]int, int) {
	var errorResults []int
	resultCount := 0
	if fn.Type.Results == nil {
		return nil, 0
	}
	for _, field := range fn.Type.Results.List {
		count := max(1, len(field.Names))
		if typ, ok := ast.Unparen(field.Type).(*ast.Ident); ok && typ.Name == "error" {
			for i := 0; i < count; i++ {
				errorResults = append(errorResults, resultCount+i)
			}
		}
		resultCount += count
	}
	return errorResults, resultCount
}

func isZeroOrEmptyBasicLit(value *ast.BasicLit) bool {
	if value == nil {
		return false
	}
	switch value.Kind {
	case token.INT, token.FLOAT:
		return value.Value == "0" || value.Value == "0.0"
	case token.STRING:
		text, err := strconv.Unquote(value.Value)
		return err == nil && text == ""
	}
	return false
}

func blockReturnsZeroNilError(body *ast.BlockStmt, errorResults []int, resultCount int) bool {
	hasZeroNilReturn := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(errorResults) == 0 || len(ret.Results) != resultCount {
			return true
		}
		for _, errorResult := range errorResults {
			errValue, ok := ast.Unparen(ret.Results[errorResult]).(*ast.Ident)
			if !ok || errValue.Name != "nil" {
				return true
			}
		}
		if value, ok := ast.Unparen(ret.Results[0]).(*ast.BasicLit); ok && isZeroOrEmptyBasicLit(value) {
			hasZeroNilReturn = true
		}
		return true
	})
	return hasZeroNilReturn
}

func inspectGoSilentNullFallback(env goInspectEnv) {
	errorResults, resultCount := collectErrorResultPositions(env.fn)
	fnLine := env.fset.Position(env.fn.Pos()).Line
	fnCol := env.fset.Position(env.fn.Pos()).Column
	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		condTxt := strings.ReplaceAll(goNodeText(env.fset, env.src, ifStmt.Cond), " ", "")
		if !strings.Contains(condTxt, "err!=nil") || !blockReturnsZeroNilError(ifStmt.Body, errorResults, resultCount) {
			return true
		}
		bLow := strings.ToLower(goNodeText(env.fset, env.src, ifStmt.Body))
		if strings.Contains(bLow, "errnorows") || strings.Contains(bLow, "notfound") {
			return true
		}
		ln, col := env.fset.Position(ifStmt.Pos()).Line, env.fset.Position(ifStmt.Pos()).Column
		env.add(SigPipeSilentNullFallback, DomainDataPipeline, env.sym, ln, ln, "audit_required", "high",
			"error branch silently falls back to zero/empty value with nil error, masking missing upstream data as real 0",
			"Return the error or an explicit nullable/status wrapper distinguishing missingness from a true zero value.")
		env.mark("go-silent-null-fallback", func(sig *HighLevelSignal) {
			sig.GoPipeline = &GoPipelineEvidence{
				FunctionAnchor:      archfacts.Anchor{File: env.relPath, Line: fnLine, Column: fnCol},
				BranchAnchor:        archfacts.Anchor{File: env.relPath, Line: ln, Column: col},
				Operation:           "error-zero-nil-fallback",
				ErrorReturnsZeroNil: true,
				Detail:              "err != nil branch returns zero/empty value with nil error",
			}
		})
		return true
	})
}

func upsertStatementTokensHaveGuard(tokens []analyzer.SQLToken) (hasAssign, hasGuard bool) {
	clauses := extractSQLUpsertClauses(tokens)
	if len(clauses) == 0 {
		return false, false
	}
	allGuarded := true
	for _, clause := range clauses {
		cAssign, allCoalesced := sqlSetAssignmentsGuardStatus(clause.setTokens, false)
		if cAssign {
			hasAssign = true
		}
		if !cAssign || (!allCoalesced && !whereClauseHasMonotonicGuard(clause.whereTokens)) {
			allGuarded = false
		}
	}
	return hasAssign, hasAssign && allGuarded
}

func upsertStatementHasGuard(statement string) (hasAssign bool, hasGuard bool) {
	return upsertStatementTokensHaveGuard(analyzer.TokenizeSQL(statement))
}

func inspectGoUpsertOverwrite(env goInspectEnv) {
	fnLine, fnCol := env.fset.Position(env.fn.Pos()).Line, env.fset.Position(env.fn.Pos()).Column
	emit := func(pos token.Pos, raw string) {
		ln, col := env.fset.Position(pos).Line, env.fset.Position(pos).Column
		for _, stmt := range analyzer.SplitSQLStatements(analyzer.TokenizeSQL(raw)) {
			hasAssign, hasGuard := upsertStatementTokensHaveGuard(stmt)
			if !hasAssign || hasGuard {
				continue
			}
			env.add(SigPipeIdempotencyKeyOverwrite, DomainDataPipeline, env.sym, ln, ln, "audit_required", "high",
				"SQL ON CONFLICT DO UPDATE overwrites columns unconditionally without COALESCE or monotonic version guard",
				"Guard partial/out-of-order upserts with COALESCE(EXCLUDED.col, existing.col) and version/timestamp predicates.")
			env.mark("go-upsert-partial-overwrite", func(sig *HighLevelSignal) {
				sig.GoPipeline = &GoPipelineEvidence{
					FunctionAnchor: archfacts.Anchor{File: env.relPath, Line: fnLine, Column: fnCol},
					BranchAnchor:   archfacts.Anchor{File: env.relPath, Line: ln, Column: col},
					Operation:      "sql-upsert", HasOnConflict: true, HasDoUpdateSet: true, HasGuard: false,
					Detail: "ON CONFLICT DO UPDATE SET has no field-preserving COALESCE or precise monotonic version guard",
				}
			})
		}
	}
	w := &sqlFoldWalker{
		fset:   env.fset,
		info:   env.typesInfo,
		pkgSQL: env.pkgSQL,
		onSQLCall: func(call *ast.CallExpr, sqlArg ast.Expr, val string, ok bool) {
			if ok {
				emit(sqlArg.Pos(), val)
			}
		},
		onStatic: func(node ast.Node, raw string, startLine, _ int) {
			pos := env.fn.Body.Pos()
			if node != nil && node.Pos().IsValid() {
				pos = node.Pos()
			} else if startLine > 0 {
				if tf := env.fset.File(env.fn.Pos()); tf != nil && startLine <= tf.LineCount() {
					pos = tf.LineStart(startLine)
				}
			}
			emit(pos, raw)
		},
	}
	w.walkFunc(env.fn.Body)
}

var (
	watermarkMaxRe      = regexp.MustCompile(`(?:max|greatest)\s*\([^)]*\b(?:event(?:_time|_ts|time|ts)?|watermark|cursor|previous|last|occurred(?:_at|at)?|updated(?:_at|at)?)\b[^)]*\)`)
	watermarkSourceName = regexp.MustCompile(`\b(?:event(?:_time|_ts|time|ts)?|watermark|cursor|previous|last|occurred(?:_at|at)?|updated(?:_at|at)?)\b`)
)

func hasWatermarkName(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "watermark") || strings.Contains(low, "cursor") || strings.Contains(low, "checkpoint")
}

func hasWatermarkGuard(text string) bool {
	low := strings.ToLower(text)
	return watermarkMaxRe.MatchString(low) || (strings.Contains(low, "lookback") && watermarkSourceName.MatchString(low))
}

func inspectGoWatermarkRollback(env goInspectEnv) {
	fnLine, fnCol := env.fset.Position(env.fn.Pos()).Line, env.fset.Position(env.fn.Pos()).Column
	report := func(anchor ast.Node, branchText string) {
		if !strings.Contains(branchText, "time.Now()") || hasWatermarkGuard(branchText) {
			return
		}
		ln, col := env.fset.Position(anchor.Pos()).Line, env.fset.Position(anchor.Pos()).Column
		env.add(SigPipeWatermarkRollback, DomainDataPipeline, env.sym, ln, ln, "audit_required", "high",
			"sync watermark/checkpoint updated using wall-clock time.Now() without monotonic max(event_time) or lookback guard",
			"Advance watermark strictly monotonically from processed event timestamps with a bounded late-arrival lookback window.")
		env.mark("go-watermark-rollback", func(sig *HighLevelSignal) {
			sig.GoPipeline = &GoPipelineEvidence{
				FunctionAnchor: archfacts.Anchor{File: env.relPath, Line: fnLine, Column: fnCol},
				BranchAnchor:   archfacts.Anchor{File: env.relPath, Line: ln, Column: col},
				Operation:      "watermark-time-now", UsesWatermark: true, UsesTimeNow: true, HasGuard: false,
				Detail: "watermark/cursor/checkpoint uses time.Now without max/greatest/lookback guard",
			}
		})
	}
	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) > 0 && len(x.Rhs) > 0 && hasWatermarkName(goNodeText(env.fset, env.src, x.Lhs[0])) {
				report(x, goNodeText(env.fset, env.src, x.Rhs[0]))
			}
		case *ast.CallExpr:
			if hasWatermarkName(goNodeText(env.fset, env.src, x.Fun)) {
				report(x, goNodeText(env.fset, env.src, x))
			}
		}
		return true
	})
}

func goExprIdentName(expr ast.Expr) string {
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

var (
	sqlReadOnlyPrefixes = []string{"select", "show", "explain", "pragma", "begin", "commit", "rollback", "vacuum", "analyze"}
	sqlWritePrefixes    = []string{"insert", "update", "delete", "merge", "replace"}
)

func sqlHasAnyPrefix(statement string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(statement, prefix+" ") || statement == prefix {
			return true
		}
	}
	return false
}

func classifySQLWriteText(raw string, ok bool) (isWrite, proven bool) {
	if !ok {
		return true, false
	}
	statement := strings.ToLower(strings.TrimSpace(raw))
	if sqlHasAnyPrefix(statement, sqlReadOnlyPrefixes) {
		return false, true
	}
	if sqlHasAnyPrefix(statement, sqlWritePrefixes) {
		return true, true
	}
	return true, false
}

func classifySQLWriteStmt(call *ast.CallExpr, info *types.Info, locals map[types.Object]foldedSQLVar, pkgSQL fileSQLBindings) (isWrite, proven bool) {
	sqlArg, ok := sqlCallQueryArg(call, info)
	if !ok {
		return true, false
	}
	raw, rawOK := evalGoSQLStringExpr(sqlArg, info, pkgSQL, locals)
	return classifySQLWriteText(raw, rawOK)
}

type sqlWriteClass struct {
	isWrite bool
	proven  bool
}

func collectFuncSQLWriteClasses(env goInspectEnv) map[*ast.CallExpr]sqlWriteClass {
	classes := make(map[*ast.CallExpr]sqlWriteClass)
	w := &sqlFoldWalker{
		fset:   env.fset,
		info:   env.typesInfo,
		pkgSQL: env.pkgSQL,
		onSQLCall: func(call *ast.CallExpr, _ ast.Expr, val string, ok bool) {
			isWrite, proven := classifySQLWriteText(val, ok)
			classes[call] = sqlWriteClass{isWrite: isWrite, proven: proven}
		},
	}
	w.walkFunc(env.fn.Body)
	return classes
}

func trackBeginTxAssign(assign *ast.AssignStmt, txVars map[string]bool) {
	beginSource := false
	if len(assign.Rhs) > 0 {
		if call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr); ok {
			if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && (sel.Sel.Name == "Begin" || sel.Sel.Name == "BeginTx") {
				beginSource = true
			}
		}
	}
	if len(assign.Lhs) == 0 {
		return
	}
	name := goExprIdentName(assign.Lhs[0])
	if name == "" {
		return
	}
	if beginSource || (len(assign.Rhs) > 0 && txVars[goExprIdentName(assign.Rhs[0])]) {
		txVars[name] = true
	} else {
		delete(txVars, name)
	}
}

func collectParamTxVars(fn *ast.FuncDecl) map[string]bool {
	txVars := make(map[string]bool)
	if fn.Type == nil || fn.Type.Params == nil {
		return txVars
	}
	for _, field := range fn.Type.Params.List {
		if !goTypeLooksLikeTx(goExprIdent(field.Type)) {
			continue
		}
		for _, id := range field.Names {
			if id != nil && id.Name != "_" {
				txVars[id.Name] = true
			}
		}
	}
	return txVars
}

func isTxExecSelector(sel *ast.SelectorExpr, txVars map[string]bool) bool {
	receiver := goExprIdentName(sel.X)
	if receiver != "" && txVars[receiver] {
		return true
	}
	txSel, isSel := ast.Unparen(sel.X).(*ast.SelectorExpr)
	return isSel && strings.EqualFold(txSel.Sel.Name, "tx")
}

func inspectGoMultiWriteIsolation(env goInspectEnv) {
	type writeSite struct {
		call *ast.CallExpr
		line int
	}
	var unguardedWrites []writeSite
	allWritesProven := true
	txVars := collectParamTxVars(env.fn)
	writeClasses := collectFuncSQLWriteClasses(env)

	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok {
			trackBeginTxAssign(assign, txVars)
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Exec" && sel.Sel.Name != "ExecContext") || isTxExecSelector(sel, txVars) {
			return true
		}
		cls, found := writeClasses[call]
		if !found {
			isW, prov := classifySQLWriteStmt(call, env.typesInfo, nil, env.pkgSQL)
			cls = sqlWriteClass{isWrite: isW, proven: prov}
		}
		if cls.isWrite {
			allWritesProven = allWritesProven && cls.proven
			unguardedWrites = append(unguardedWrites, writeSite{call: call, line: env.fset.Position(call.Pos()).Line})
		}
		return true
	})
	if len(unguardedWrites) < 2 {
		return
	}
	second := unguardedWrites[1]
	env.add(SigPipeDirtyWriteIsolation, DomainDataPipeline, env.sym, second.line, second.line, "audit_required", "medium",
		fmt.Sprintf("function executes %d separate DB writes without a transaction boundary (partial dirty write risk)", len(unguardedWrites)),
		"Wrap multi-statement writes in an explicit transaction with defer Rollback or staging-table atomic swap.")
	if !allWritesProven {
		return
	}
	fnLine, fnCol := env.fset.Position(env.fn.Pos()).Line, env.fset.Position(env.fn.Pos()).Column
	brLine, brCol := env.fset.Position(second.call.Pos()).Line, env.fset.Position(second.call.Pos()).Column
	env.mark("go-write-isolation", func(sig *HighLevelSignal) {
		sig.GoPipeline = &GoPipelineEvidence{
			FunctionAnchor: archfacts.Anchor{File: env.relPath, Line: fnLine, Column: fnCol},
			BranchAnchor:   archfacts.Anchor{File: env.relPath, Line: brLine, Column: brCol},
			Operation:      "multi-write-no-transaction", ExecCount: len(unguardedWrites), HasGuard: false,
			Detail: "multiple direct DB Exec/ExecContext writes have no transaction boundary",
		}
	})
}

func inspectGoPipelineSignals(env goInspectEnv) {
	inspectGoSilentNullFallback(env)
	inspectGoUpsertOverwrite(env)
	inspectGoWatermarkRollback(env)
	inspectGoMultiWriteIsolation(env)
	fnStartLine := env.fset.Position(env.fn.Body.Pos()).Line
	inspectGenericPipelineExtras(env.sym, fnStartLine, strings.Split(env.bodyText, "\n"), env.bodyLow, func(f genericPipelineFinding) {
		env.add(f.signalID, f.domain, f.sym, f.line, f.line, f.sev, f.conf, f.detail, f.action)
	})
}

func normalizeSQLSchemaDomain(schema string) string {
	s := strings.ToLower(strings.TrimSpace(schema))
	for _, pfx := range sqlSchemaNamespacePrefixes {
		if strings.HasPrefix(s, pfx) && len(s) > len(pfx) {
			s = strings.TrimPrefix(s, pfx)
			break
		}
	}
	for _, sfx := range sqlSchemaNamespaceSuffixes {
		if strings.HasSuffix(s, sfx) && len(s) > len(sfx) {
			s = strings.TrimSuffix(s, sfx)
			break
		}
	}
	return s
}

func isPublicContractSQLSchema(schema string) bool {
	s := strings.ToLower(strings.TrimSpace(schema))
	return strings.HasPrefix(s, "pub_") || strings.HasSuffix(s, "_pub")
}

func isReadOnlyContractSQLView(table string) bool {
	t := strings.ToLower(strings.TrimSpace(table))
	if strings.HasPrefix(t, "v_") || strings.HasPrefix(t, "vw_") {
		return true
	}
	for _, sfx := range sqlReadOnlyViewSuffixes {
		if strings.HasSuffix(t, sfx) {
			return true
		}
	}
	return false
}

var goIgnoredSQLSchemas = map[string]bool{
	"public": true, "pg_catalog": true, "information_schema": true,
	"excluded": true, "old": true, "new": true, "tmp": true, "temp": true,
}

func shouldSkipForeignSQLAccess(access sqlTableAccess, currentMod, normCurrentMod string) bool {
	schema, table := access.schema, access.table
	if goIgnoredSQLSchemas[schema] || strings.HasPrefix(schema, "sys_") || len(schema) < 3 || isSharedOutboxTable(table) {
		return true
	}
	normSchema := normalizeSQLSchemaDomain(schema)
	if schema == currentMod || (normSchema != "" && normSchema == normCurrentMod) {
		return true
	}
	return !access.write && (isPublicContractSQLSchema(schema) || isReadOnlyContractSQLView(table))
}

type foreignSQLSignalArgs struct {
	access             sqlTableAccess
	startLine, endLine int
	sym, currentMod    string
	ownership          *TableOwnershipIndex
	add                goFileAddFn
}

func emitForeignSQLAccessSignal(in foreignSQLSignalArgs) {
	endLine := max(in.endLine, in.startLine)
	if in.access.write && in.ownership != nil && in.ownership.writeIndexInEdit != nil {
		in.ownership = in.ownership.writeIndexInEdit(in.startLine, endLine)
		if in.ownership == nil {
			return
		}
	}
	severity, confidence, extra := in.ownership.sqlDecision(in.currentMod, in.access)
	if severity == "" {
		return
	}
	schema, table := in.access.schema, in.access.table
	if in.access.write {
		detail := fmt.Sprintf("module %q directly writes foreign domain schema %s.%s (%s) across module boundary%s", in.currentMod, schema, table, in.access.verb, extra)
		action := "Verify physical schema and logical ownership; encapsulate foreign-domain writes behind the owning service/command port."
		if severity == "advisory" {
			detail = fmt.Sprintf("module %q writes %s.%s (%s) without confirmed foreign ownership%s", in.currentMod, schema, table, in.access.verb, extra)
			if in.ownership != nil && in.ownership.WritersByTable[schema+"."+table][in.currentMod] {
				detail = fmt.Sprintf("module %q is the only observed writing module for %s.%s (%s)%s", in.currentMod, schema, table, in.access.verb, extra)
			}
			action = "Verify whether the physical schema name reflects logical module ownership before changing the write boundary."
		}
		in.add(SigArchCrossLayerCoupling, DomainArchitecture, in.sym, in.startLine, endLine, severity, confidence, detail, action)
		return
	}
	in.add(SigArchCrossLayerCoupling, DomainArchitecture, in.sym, in.startLine, endLine, severity, confidence,
		fmt.Sprintf("module %q directly reads foreign private base table %s.%s across module boundary%s", in.currentMod, schema, table, extra),
		"Read foreign-domain data through an explicit read-only contract view (v_*/pub_*) or the owning module's service port.")
}

type foreignSQLInspectInput struct {
	fset            *token.FileSet
	node            ast.Node
	info            *types.Info
	pkgSQL          fileSQLBindings
	sym, currentMod string
	ownership       *TableOwnershipIndex
	add             goFileAddFn
}

func inspectGoForeignSchemaSQL(in foreignSQLInspectInput) {
	normCurrentMod := normalizeSQLSchemaDomain(in.currentMod)
	inspectGoSQLStrings(in.fset, in.node, in.info, in.pkgSQL, func(raw string, startLine, endLine int) {
		seen := map[string]bool{}
		for _, access := range sqlTableAccesses(raw) {
			if shouldSkipForeignSQLAccess(access, in.currentMod, normCurrentMod) {
				continue
			}
			kind := "read"
			if access.write {
				kind = "write"
			}
			key := kind + ":" + access.schema + "." + access.table
			if !seen[key] {
				seen[key] = true
				emitForeignSQLAccessSignal(foreignSQLSignalArgs{
					access: access, startLine: startLine, endLine: endLine,
					sym: in.sym, currentMod: in.currentMod, ownership: in.ownership, add: in.add,
				})
			}
		}
	})
}

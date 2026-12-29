package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/sql"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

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

func inspectGoSilentNullFallback(env astutil.GoInspectEnv) {
	errorResults, resultCount := collectErrorResultPositions(env.Fn)
	fnLine := env.Fset.Position(env.Fn.Pos()).Line
	fnCol := env.Fset.Position(env.Fn.Pos()).Column
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		condTxt := strings.ReplaceAll(protocol.GoNodeText(env.Fset, env.Src, ifStmt.Cond), " ", "")
		if !strings.Contains(condTxt, "err!=nil") || !blockReturnsZeroNilError(ifStmt.Body, errorResults, resultCount) {
			return true
		}
		bLow := strings.ToLower(protocol.GoNodeText(env.Fset, env.Src, ifStmt.Body))
		if strings.Contains(bLow, "errnorows") || strings.Contains(bLow, "notfound") {
			return true
		}
		ln, col := env.Fset.Position(ifStmt.Pos()).Line, env.Fset.Position(ifStmt.Pos()).Column
		env.Add(protocol.SigPipeSilentNullFallback, protocol.DomainDataPipeline, env.Sym, ln, ln, "audit_required", "high",
			"error branch silently falls back to zero/empty value with nil error, masking missing upstream data as real 0",
			"Return the error or an explicit nullable/status wrapper distinguishing missingness from a true zero value.")
		env.Mark("go-silent-null-fallback", func(sig *protocol.HighLevelSignal) {
			sig.GoPipeline = &protocol.GoPipelineEvidence{
				FunctionAnchor:      archfacts.Anchor{File: env.RelPath, Line: fnLine, Column: fnCol},
				BranchAnchor:        archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
				Operation:           "error-zero-nil-fallback",
				ErrorReturnsZeroNil: true,
				Detail:              "err != nil branch returns zero/empty value with nil error",
			}
		})
		return true
	})
}

func inspectGoUpsertOverwrite(env astutil.GoInspectEnv) {
	fnLine, fnCol := env.Fset.Position(env.Fn.Pos()).Line, env.Fset.Position(env.Fn.Pos()).Column
	emit := func(pos token.Pos, raw string) {
		ln, col := env.Fset.Position(pos).Line, env.Fset.Position(pos).Column
		for _, stmt := range analyzer.SplitSQLStatements(analyzer.TokenizeSQL(raw)) {
			hasAssign, hasGuard := sql.UpsertStatementTokensHaveGuard(stmt)
			if !hasAssign || hasGuard {
				continue
			}
			env.Add(protocol.SigPipeIdempotencyKeyOverwrite, protocol.DomainDataPipeline, env.Sym, ln, ln, "audit_required", "high",
				"SQL ON CONFLICT DO UPDATE overwrites columns unconditionally without COALESCE or monotonic version guard",
				"Guard partial/out-of-order upserts with COALESCE(EXCLUDED.col, existing.col) and version/timestamp predicates.")
			env.Mark("go-upsert-partial-overwrite", func(sig *protocol.HighLevelSignal) {
				sig.GoPipeline = &protocol.GoPipelineEvidence{
					FunctionAnchor: archfacts.Anchor{File: env.RelPath, Line: fnLine, Column: fnCol},
					BranchAnchor:   archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
					Operation:      "sql-upsert", HasOnConflict: true, HasDoUpdateSet: true, HasGuard: false,
					Detail: "ON CONFLICT DO UPDATE SET has no field-preserving COALESCE or precise monotonic version guard",
				}
			})
		}
	}
	w := &sql.SQLFoldWalker{
		Fset:   env.Fset,
		Info:   env.TypesInfo,
		PkgSQL: env.PkgSQL,
		OnSQLCall: func(call *ast.CallExpr, sqlArg ast.Expr, val string, ok bool) {
			if ok {
				emit(sqlArg.Pos(), val)
			}
		},
		OnStatic: func(node ast.Node, raw string, startLine, _ int) {
			pos := env.Fn.Body.Pos()
			if node != nil && node.Pos().IsValid() {
				pos = node.Pos()
			} else if startLine > 0 {
				if tf := env.Fset.File(env.Fn.Pos()); tf != nil && startLine <= tf.LineCount() {
					pos = tf.LineStart(startLine)
				}
			}
			emit(pos, raw)
		},
	}
	w.WalkFunc(env.Fn.Body)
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

func inspectGoWatermarkRollback(env astutil.GoInspectEnv) {
	fnLine, fnCol := env.Fset.Position(env.Fn.Pos()).Line, env.Fset.Position(env.Fn.Pos()).Column
	report := func(anchor ast.Node, branchText string) {
		if !strings.Contains(branchText, "time.Now()") || hasWatermarkGuard(branchText) {
			return
		}
		ln, col := env.Fset.Position(anchor.Pos()).Line, env.Fset.Position(anchor.Pos()).Column
		env.Add(protocol.SigPipeWatermarkRollback, protocol.DomainDataPipeline, env.Sym, ln, ln, "audit_required", "high",
			"sync watermark/checkpoint updated using wall-clock time.Now() without monotonic max(event_time) or lookback guard",
			"Advance watermark strictly monotonically from processed event timestamps with a bounded late-arrival lookback window.")
		env.Mark("go-watermark-rollback", func(sig *protocol.HighLevelSignal) {
			sig.GoPipeline = &protocol.GoPipelineEvidence{
				FunctionAnchor: archfacts.Anchor{File: env.RelPath, Line: fnLine, Column: fnCol},
				BranchAnchor:   archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
				Operation:      "watermark-time-now", UsesWatermark: true, UsesTimeNow: true, HasGuard: false,
				Detail: "watermark/cursor/checkpoint uses time.Now without max/greatest/lookback guard",
			}
		})
	}
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) > 0 && len(x.Rhs) > 0 && hasWatermarkName(protocol.GoNodeText(env.Fset, env.Src, x.Lhs[0])) {
				report(x, protocol.GoNodeText(env.Fset, env.Src, x.Rhs[0]))
			}
		case *ast.CallExpr:
			if hasWatermarkName(protocol.GoNodeText(env.Fset, env.Src, x.Fun)) {
				report(x, protocol.GoNodeText(env.Fset, env.Src, x))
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

func classifySQLWriteStmt(call *ast.CallExpr, info *types.Info, locals map[types.Object]sql.FoldedSQLVar, pkgSQL sql.FileSQLBindings) (isWrite, proven bool) {
	sqlArg, ok := sql.SQLCallQueryArg(call, info)
	if !ok {
		return true, false
	}
	raw, rawOK := sql.EvalGoSQLStringExpr(sqlArg, info, pkgSQL, locals)
	return classifySQLWriteText(raw, rawOK)
}

type sqlWriteClass struct {
	isWrite bool
	proven  bool
}

func collectFuncSQLWriteClasses(env astutil.GoInspectEnv) map[*ast.CallExpr]sqlWriteClass {
	classes := make(map[*ast.CallExpr]sqlWriteClass)
	w := &sql.SQLFoldWalker{
		Fset:   env.Fset,
		Info:   env.TypesInfo,
		PkgSQL: env.PkgSQL,
		OnSQLCall: func(call *ast.CallExpr, _ ast.Expr, val string, ok bool) {
			isWrite, proven := classifySQLWriteText(val, ok)
			classes[call] = sqlWriteClass{isWrite: isWrite, proven: proven}
		},
	}
	w.WalkFunc(env.Fn.Body)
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
		if !astutil.GoTypeLooksLikeTx(protocol.GoExprIdent(field.Type)) {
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

func inspectGoMultiWriteIsolation(env astutil.GoInspectEnv) {
	type writeSite struct {
		call *ast.CallExpr
		line int
	}
	var unguardedWrites []writeSite
	allWritesProven := true
	txVars := collectParamTxVars(env.Fn)
	writeClasses := collectFuncSQLWriteClasses(env)

	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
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
			isW, prov := classifySQLWriteStmt(call, env.TypesInfo, nil, env.PkgSQL)
			cls = sqlWriteClass{isWrite: isW, proven: prov}
		}
		if cls.isWrite {
			allWritesProven = allWritesProven && cls.proven
			unguardedWrites = append(unguardedWrites, writeSite{call: call, line: env.Fset.Position(call.Pos()).Line})
		}
		return true
	})
	if len(unguardedWrites) < 2 {
		return
	}
	second := unguardedWrites[1]
	env.Add(protocol.SigPipeDirtyWriteIsolation, protocol.DomainDataPipeline, env.Sym, second.line, second.line, "audit_required", "medium",
		fmt.Sprintf("function executes %d separate DB writes without a transaction boundary (partial dirty write risk)", len(unguardedWrites)),
		"Wrap multi-statement writes in an explicit transaction with defer Rollback or staging-table atomic swap.")
	if !allWritesProven {
		return
	}
	fnLine, fnCol := env.Fset.Position(env.Fn.Pos()).Line, env.Fset.Position(env.Fn.Pos()).Column
	brLine, brCol := env.Fset.Position(second.call.Pos()).Line, env.Fset.Position(second.call.Pos()).Column
	env.Mark("go-write-isolation", func(sig *protocol.HighLevelSignal) {
		sig.GoPipeline = &protocol.GoPipelineEvidence{
			FunctionAnchor: archfacts.Anchor{File: env.RelPath, Line: fnLine, Column: fnCol},
			BranchAnchor:   archfacts.Anchor{File: env.RelPath, Line: brLine, Column: brCol},
			Operation:      "multi-write-no-transaction", ExecCount: len(unguardedWrites), HasGuard: false,
			Detail: "multiple direct DB Exec/ExecContext writes have no transaction boundary",
		}
	})
}

func InspectGoPipelineSignals(env astutil.GoInspectEnv) {
	inspectGoSilentNullFallback(env)
	inspectGoUpsertOverwrite(env)
	inspectGoWatermarkRollback(env)
	inspectGoMultiWriteIsolation(env)
	fnStartLine := env.Fset.Position(env.Fn.Body.Pos()).Line
	generic.InspectGenericPipelineExtras(env.Sym, fnStartLine, strings.Split(env.BodyText, "\n"), env.BodyLow, func(f generic.GenericPipelineFinding) {
		env.Add(f.SignalID, f.Domain, f.Sym, f.Line, f.Line, f.Sev, f.Conf, f.Detail, f.Action)
	})
}

var goIgnoredSQLSchemas = map[string]bool{
	"public": true, "pg_catalog": true, "information_schema": true,
	"excluded": true, "old": true, "new": true, "tmp": true, "temp": true,
}

func shouldSkipForeignSQLAccess(access sql.SQLTableAccess, currentMod, normCurrentMod string) bool {
	schema, table := access.Schema, access.Table
	if goIgnoredSQLSchemas[schema] || strings.HasPrefix(schema, "sys_") || len(schema) < 3 || sql.IsSharedOutboxTable(table) {
		return true
	}
	normSchema := protocol.NormalizeSQLSchemaDomain(schema)
	if schema == currentMod || (normSchema != "" && normSchema == normCurrentMod) {
		return true
	}
	return !access.Write && (protocol.IsPublicContractSQLSchema(schema) || protocol.IsReadOnlyContractSQLView(table))
}

type foreignSQLSignalArgs struct {
	access             sql.SQLTableAccess
	startLine, endLine int
	sym, currentMod    string
	ownership          *sql.TableOwnershipIndex
	add                astutil.GoFileAddFn
}

func emitForeignSQLAccessSignal(in foreignSQLSignalArgs) {
	endLine := max(in.endLine, in.startLine)
	if in.access.Write && in.ownership != nil {
		in.ownership = in.ownership.ResolveWriteIndexInEdit(in.startLine, endLine)
		if in.ownership == nil {
			return
		}
	}
	severity, confidence, extra := in.ownership.SQLDecision(in.currentMod, in.access)
	if severity == "" {
		return
	}
	schema, table := in.access.Schema, in.access.Table
	if in.access.Write {
		detail := fmt.Sprintf("module %q directly writes foreign domain schema %s.%s (%s) across module boundary%s", in.currentMod, schema, table, in.access.Verb, extra)
		action := "Verify physical schema and logical ownership; encapsulate foreign-domain writes behind the owning service/command port."
		if severity == "advisory" {
			detail = fmt.Sprintf("module %q writes %s.%s (%s) without confirmed foreign ownership%s", in.currentMod, schema, table, in.access.Verb, extra)
			if in.ownership != nil && in.ownership.WritersByTable[schema+"."+table][in.currentMod] {
				detail = fmt.Sprintf("module %q is the only observed writing module for %s.%s (%s)%s", in.currentMod, schema, table, in.access.Verb, extra)
			}
			action = "Verify whether the physical schema name reflects logical module ownership before changing the write boundary."
		}
		in.add(protocol.SigArchCrossLayerCoupling, protocol.DomainArchitecture, in.sym, in.startLine, endLine, severity, confidence, detail, action)
		return
	}
	in.add(protocol.SigArchCrossLayerCoupling, protocol.DomainArchitecture, in.sym, in.startLine, endLine, severity, confidence,
		fmt.Sprintf("module %q directly reads foreign private base table %s.%s across module boundary%s", in.currentMod, schema, table, extra),
		"Read foreign-domain data through an explicit read-only contract view (v_*/pub_*) or the owning module's service port.")
}

type ForeignSQLInspectInput struct {
	fset            *token.FileSet
	node            ast.Node
	info            *types.Info
	pkgSQL          sql.FileSQLBindings
	sym, currentMod string
	ownership       *sql.TableOwnershipIndex
	add             astutil.GoFileAddFn
}

func InspectGoForeignSchemaSQL(in ForeignSQLInspectInput) {
	normCurrentMod := protocol.NormalizeSQLSchemaDomain(in.currentMod)
	sql.InspectGoSQLStrings(in.fset, in.node, in.info, in.pkgSQL, func(raw string, startLine, endLine int) {
		seen := map[string]bool{}
		for _, access := range sql.SQLTableAccesses(raw) {
			if shouldSkipForeignSQLAccess(access, in.currentMod, normCurrentMod) {
				continue
			}
			kind := "read"
			if access.Write {
				kind = "write"
			}
			key := kind + ":" + access.Schema + "." + access.Table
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

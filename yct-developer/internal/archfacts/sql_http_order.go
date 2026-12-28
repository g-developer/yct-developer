package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

type SQLHTTPOrderFact struct {
	Transaction, Method BoundaryEntity
	HoldState           string
	Reason              string
	Anchors             []Anchor
}

type sqlOrderSymbols struct {
	begin, beginTx, rollback types.Object
	txPointer                types.Type
}

func resolveSQLOrderSymbols(pkgs []*packages.Package) (sqlOrderSymbols, bool) {
	std := loadedStandardPackage(pkgs, "database/sql")
	if std == nil {
		return sqlOrderSymbols{}, false
	}
	db, _ := std.Scope().Lookup("DB").(*types.TypeName)
	tx, _ := std.Scope().Lookup("Tx").(*types.TypeName)
	if db == nil || tx == nil {
		return sqlOrderSymbols{}, false
	}
	dbPointer, txPointer := types.NewPointer(db.Type()), types.NewPointer(tx.Type())
	begin, _, _ := types.LookupFieldOrMethod(dbPointer, false, nil, "Begin")
	beginTx, _, _ := types.LookupFieldOrMethod(dbPointer, false, nil, "BeginTx")
	rollback, _, _ := types.LookupFieldOrMethod(txPointer, false, nil, "Rollback")
	return sqlOrderSymbols{begin: begin, beginTx: beginTx, rollback: rollback, txPointer: txPointer}, true
}

func collectSQLHTTPOrders(root string, pkgs []*packages.Package, calls, requests []callSource) []SQLHTTPOrderFact {
	if len(requests) == 0 {
		return nil
	}
	sym, ok := resolveSQLOrderSymbols(pkgs)
	if !ok {
		return nil
	}
	direct := directCallIndex(calls)
	var facts []SQLHTTPOrderFact
	for _, request := range requests {
		if fact, ok := collectSQLHTTPOrderForRequest(root, request, sym, direct); ok {
			facts = append(facts, fact)
		}
	}
	return facts
}

func collectSQLHTTPOrderForRequest(root string, request callSource, sym sqlOrderSymbols, direct map[*ast.CallExpr]callSource) (SQLHTTPOrderFact, bool) {
	src := request.source
	first, acquisition, call, handle, ok := matchSQLBeginEntryStmt(src, sym, direct)
	if !ok {
		return SQLHTTPOrderFact{}, false
	}
	at := func(node ast.Node) Anchor { return exprAnchor(root, src, node) }
	fact := SQLHTTPOrderFact{
		Transaction: boundaryObject(root, src, acquisition, "Transaction", "*database/sql.Tx"),
		Method:      BoundaryEntity{"Method", request.fn.FullName(), request.fn.Pkg().Path()},
		Anchors:     []Anchor{call.At, at(first.Lhs[0]), at(first.Lhs[1])},
		HoldState:   "unknown",
	}
	errVar, _ := identObject(src, first.Lhs[1]).(*types.Var)
	ctx := sqlHTTPHoldCtx{
		request:     request,
		errVar:      errVar,
		handle:      handle,
		rollback:    sym.rollback,
		cancellable: call.fn == sym.beginTx,
		direct:      direct,
	}
	fact.Reason = sqlHTTPHoldGap(ctx, at, &fact)
	fact.Anchors = append(fact.Anchors, request.At)
	if fact.Reason == "" {
		fact.HoldState = "held_at_call_entry"
	}
	return fact, true
}

func matchSQLBeginEntryStmt(src functionSource, sym sqlOrderSymbols, direct map[*ast.CallExpr]callSource) (*ast.AssignStmt, *ast.CallExpr, callSource, *types.Var, bool) {
	first, ok := src.decl.Body.List[0].(*ast.AssignStmt)
	if !ok || first.Tok != token.DEFINE || len(first.Lhs) != 2 || len(first.Rhs) != 1 {
		return nil, nil, callSource{}, nil, false
	}
	acquisition, call, okCall := resolveSQLBeginDBCall(first.Rhs[0], sym, direct)
	if !okCall {
		return nil, nil, callSource{}, nil, false
	}
	handle, _ := identObject(src, first.Lhs[0]).(*types.Var)
	if handle == nil || handle.Name() == "_" || !types.Identical(handle.Type(), sym.txPointer) {
		return nil, nil, callSource{}, nil, false
	}
	return first, acquisition, call, handle, true
}

func resolveSQLBeginDBCall(rhs ast.Expr, sym sqlOrderSymbols, direct map[*ast.CallExpr]callSource) (*ast.CallExpr, callSource, bool) {
	acquisition, _ := ast.Unparen(rhs).(*ast.CallExpr)
	call := direct[acquisition]
	ok := call.fn != nil && (call.fn == sym.begin || call.fn == sym.beginTx) && methodReceiver(call, "database/sql", "DB") != nil
	return acquisition, call, ok
}

type sqlHTTPHoldCtx struct {
	request     callSource
	errVar      *types.Var
	handle      *types.Var
	rollback    types.Object
	cancellable bool
	direct      map[*ast.CallExpr]callSource
}

func sqlHTTPHoldGap(ctx sqlHTTPHoldCtx, at func(ast.Node) Anchor, fact *SQLHTTPOrderFact) string {
	src := ctx.request.source
	body := src.decl.Body.List
	// 请求已由同一类型视图收录。只在相邻的入口语句中证明连接占用。
	if reason := checkSQLGuardAndRollback(ctx, body, at, fact); reason != "" {
		return reason
	}
	if len(body) < 4 {
		return "http_call_outside_supported_entry_sequence"
	}
	if reason := checkDirectHTTPCall(ctx, body[3], at, fact); reason != "" {
		return reason
	}
	// 调用前会求值接收者和实参，包括可能执行的闭包。
	if id, found := findTxHandleRef(src.pkg.TypesInfo, ctx.request.expr, ctx.handle); found {
		fact.Anchors = append(fact.Anchors, at(id))
		return "http_call_operand_references_transaction"
	}
	if ctx.cancellable {
		return "begin_tx_context_may_roll_back"
	}
	return ""
}

func checkSQLGuardAndRollback(ctx sqlHTTPHoldCtx, body []ast.Stmt, at func(ast.Node) Anchor, fact *SQLHTTPOrderFact) string {
	src := ctx.request.source
	if len(body) < 2 {
		return "unproven_transaction_error_guard"
	}
	guard, ok := body[1].(*ast.IfStmt)
	if !ok || guard.Init != nil || ctx.errVar == nil || returningErrorGuard(src, guard) != ctx.errVar {
		fact.Anchors = append(fact.Anchors, at(body[1]))
		return "unproven_transaction_error_guard"
	}
	fact.Anchors = append(fact.Anchors, at(guard.Cond))
	if len(body) < 3 {
		return "unproven_deferred_transaction_rollback"
	}
	deferStmt, ok := body[2].(*ast.DeferStmt)
	if !ok {
		fact.Anchors = append(fact.Anchors, at(body[2]))
		return "unproven_deferred_transaction_rollback"
	}
	cleanup := ctx.direct[deferStmt.Call]
	fact.Anchors = append(fact.Anchors, at(deferStmt.Call))
	if cleanup.fn == nil || cleanup.fn != ctx.rollback || identObject(src, methodReceiver(cleanup, "database/sql", "Tx")) != ctx.handle {
		return "unproven_deferred_transaction_rollback"
	}
	return ""
}

func checkDirectHTTPCall(ctx sqlHTTPHoldCtx, next ast.Stmt, at func(ast.Node) Anchor, fact *SQLHTTPOrderFact) string {
	switch stmt := next.(type) {
	case *ast.GoStmt:
		if stmt.Call == ctx.request.expr {
			return "asynchronous_http_call"
		}
	case *ast.DeferStmt:
		if stmt.Call == ctx.request.expr {
			return "deferred_http_call"
		}
	}
	if !httpDirectCall(next, ctx.request.expr, false) {
		fact.Anchors = append(fact.Anchors, at(next))
		if next.Pos() <= ctx.request.expr.Pos() && ctx.request.expr.End() <= next.End() {
			return "http_call_not_direct_top_level"
		}
		return "http_call_outside_supported_entry_sequence"
	}
	if !httpDirectCall(next, ctx.request.expr, true) {
		fact.Anchors = append(fact.Anchors, at(next))
		return "http_assignment_target_evaluation_unproven"
	}
	return ""
}

func findTxHandleRef(info *types.Info, call *ast.CallExpr, handle *types.Var) (*ast.Ident, bool) {
	if id, found := findHandleInExpr(info, call.Fun, handle); found {
		return id, true
	}
	for _, expr := range call.Args {
		if id, found := findHandleInExpr(info, expr, handle); found {
			return id, true
		}
	}
	return nil, false
}

func findHandleInExpr(info *types.Info, expr ast.Expr, handle *types.Var) (*ast.Ident, bool) {
	for node := range ast.Preorder(expr) {
		if id, ok := node.(*ast.Ident); ok && info.Uses[id] == handle {
			return id, true
		}
	}
	return nil, false
}

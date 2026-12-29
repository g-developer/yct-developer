package runtime

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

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

func CollectSQLHTTPOrders(root string, pkgs []*packages.Package, calls, requests []model.CallSource) []model.SQLHTTPOrderFact {
	if len(requests) == 0 {
		return nil
	}
	sym, ok := resolveSQLOrderSymbols(pkgs)
	if !ok {
		return nil
	}
	direct := model.DirectCallIndex(calls)
	var facts []model.SQLHTTPOrderFact
	for _, request := range requests {
		if fact, ok := collectSQLHTTPOrderForRequest(root, request, sym, direct); ok {
			facts = append(facts, fact)
		}
	}
	return facts
}

func collectSQLHTTPOrderForRequest(root string, request model.CallSource, sym sqlOrderSymbols, direct map[*ast.CallExpr]model.CallSource) (model.SQLHTTPOrderFact, bool) {
	src := request.Source
	first, acquisition, call, handle, ok := matchSQLBeginEntryStmt(src, sym, direct)
	if !ok {
		return model.SQLHTTPOrderFact{}, false
	}
	at := func(node ast.Node) model.Anchor { return model.ExprAnchor(root, src, node) }
	fact := model.SQLHTTPOrderFact{
		Transaction: model.BoundaryObject(root, src, acquisition, "Transaction", "*database/sql.Tx"),
		Method:      model.BoundaryEntity{Kind: "Method", Name: request.Fn.FullName(), Package: request.Fn.Pkg().Path()},
		Anchors:     []model.Anchor{call.At, at(first.Lhs[0]), at(first.Lhs[1])},
		HoldState:   "unknown",
	}
	errVar, _ := model.IdentObject(src, first.Lhs[1]).(*types.Var)
	ctx := sqlHTTPHoldCtx{
		request:     request,
		errVar:      errVar,
		handle:      handle,
		rollback:    sym.rollback,
		cancellable: call.Fn == sym.beginTx,
		direct:      direct,
	}
	fact.Reason = sqlHTTPHoldGap(ctx, at, &fact)
	fact.Anchors = append(fact.Anchors, request.At)
	if fact.Reason == "" {
		fact.HoldState = "held_at_call_entry"
	}
	return fact, true
}

func matchSQLBeginEntryStmt(src model.FunctionSource, sym sqlOrderSymbols, direct map[*ast.CallExpr]model.CallSource) (*ast.AssignStmt, *ast.CallExpr, model.CallSource, *types.Var, bool) {
	first, ok := src.Decl.Body.List[0].(*ast.AssignStmt)
	if !ok || first.Tok != token.DEFINE || len(first.Lhs) != 2 || len(first.Rhs) != 1 {
		return nil, nil, model.CallSource{}, nil, false
	}
	acquisition, call, okCall := resolveSQLBeginDBCall(first.Rhs[0], sym, direct)
	if !okCall {
		return nil, nil, model.CallSource{}, nil, false
	}
	handle, _ := model.IdentObject(src, first.Lhs[0]).(*types.Var)
	if handle == nil || handle.Name() == "_" || !types.Identical(handle.Type(), sym.txPointer) {
		return nil, nil, model.CallSource{}, nil, false
	}
	return first, acquisition, call, handle, true
}

func resolveSQLBeginDBCall(rhs ast.Expr, sym sqlOrderSymbols, direct map[*ast.CallExpr]model.CallSource) (*ast.CallExpr, model.CallSource, bool) {
	acquisition, _ := ast.Unparen(rhs).(*ast.CallExpr)
	call := direct[acquisition]
	ok := call.Fn != nil && (call.Fn == sym.begin || call.Fn == sym.beginTx) && model.MethodReceiver(call, "database/sql", "DB") != nil
	return acquisition, call, ok
}

type sqlHTTPHoldCtx struct {
	request     model.CallSource
	errVar      *types.Var
	handle      *types.Var
	rollback    types.Object
	cancellable bool
	direct      map[*ast.CallExpr]model.CallSource
}

func sqlHTTPHoldGap(ctx sqlHTTPHoldCtx, at func(ast.Node) model.Anchor, fact *model.SQLHTTPOrderFact) string {
	src := ctx.request.Source
	body := src.Decl.Body.List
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
	if id, found := findTxHandleRef(src.Pkg.TypesInfo, ctx.request.Expr, ctx.handle); found {
		fact.Anchors = append(fact.Anchors, at(id))
		return "http_call_operand_references_transaction"
	}
	if ctx.cancellable {
		return "begin_tx_context_may_roll_back"
	}
	return ""
}

func checkSQLGuardAndRollback(ctx sqlHTTPHoldCtx, body []ast.Stmt, at func(ast.Node) model.Anchor, fact *model.SQLHTTPOrderFact) string {
	src := ctx.request.Source
	if len(body) < 2 {
		return "unproven_transaction_error_guard"
	}
	guard, ok := body[1].(*ast.IfStmt)
	if !ok || guard.Init != nil || ctx.errVar == nil || model.ReturningErrorGuard(src, guard) != ctx.errVar {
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
	if cleanup.Fn == nil || cleanup.Fn != ctx.rollback || model.IdentObject(src, model.MethodReceiver(cleanup, "database/sql", "Tx")) != ctx.handle {
		return "unproven_deferred_transaction_rollback"
	}
	return ""
}

func checkDirectHTTPCall(ctx sqlHTTPHoldCtx, next ast.Stmt, at func(ast.Node) model.Anchor, fact *model.SQLHTTPOrderFact) string {
	switch stmt := next.(type) {
	case *ast.GoStmt:
		if stmt.Call == ctx.request.Expr {
			return "asynchronous_http_call"
		}
	case *ast.DeferStmt:
		if stmt.Call == ctx.request.Expr {
			return "deferred_http_call"
		}
	}
	if !httpDirectCall(next, ctx.request.Expr, false) {
		fact.Anchors = append(fact.Anchors, at(next))
		if next.Pos() <= ctx.request.Expr.Pos() && ctx.request.Expr.End() <= next.End() {
			return "http_call_not_direct_top_level"
		}
		return "http_call_outside_supported_entry_sequence"
	}
	if !httpDirectCall(next, ctx.request.Expr, true) {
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

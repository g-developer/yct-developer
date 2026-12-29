package arch

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func TransactionFacts(root string, calls []model.CallSource, functions map[string]model.FunctionSource, declarations map[*types.TypeName]model.Anchor, g *model.Go) {
	direct := model.DirectCallIndex(calls)
	ports := localPortUses(root, calls, declarations, g.TypeCoverage)
	ioMethods := txMethodIO(calls)
	for _, src := range model.OrderedFunctions(functions) {
		if !model.LinearEntry(src) {
			continue
		}
		w := &txFuncWalker{
			root:      root,
			src:       src,
			functions: functions,
			ports:     ports,
			ioMethods: ioMethods,
			direct:    direct,
			g:         g,
			local:     model.UnescapedLocals(src, nil),
			txs:       make(map[types.Object]txValue),
			repos:     make(map[types.Object]txRepository),
		}
		w.walk()
	}
}

type txFuncWalker struct {
	root          string
	src           model.FunctionSource
	functions     map[string]model.FunctionSource
	ports         map[*types.Package][]portUse
	ioMethods     map[*types.Func][]txMethod
	direct        map[*ast.CallExpr]model.CallSource
	g             *model.Go
	local         func(ast.Expr) types.Object
	txs           map[types.Object]txValue
	repos         map[types.Object]txRepository
	previousBegin txValue
}

func (w *txFuncWalker) retire(expr ast.Expr) {
	ast.Inspect(expr, func(node ast.Node) bool {
		id, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		if repo, ok := w.repos[w.local(id)]; ok {
			w.deleteRepoByObject(repo.object)
		}
		return true
	})
}

func (w *txFuncWalker) deleteRepoByObject(target model.BoundaryEntity) {
	for variable, alias := range w.repos {
		if alias.object == target {
			delete(w.repos, variable)
		}
	}
}

func (w *txFuncWalker) repository(expr ast.Expr) txRepository {
	ctor, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return w.repos[w.local(expr)]
	}
	call := w.direct[ctor]
	if call.Fn == nil || call.Fn.Signature().Variadic() || len(ctor.Args) != call.Fn.Signature().Params().Len() {
		return txRepository{}
	}
	target := w.functions[call.To]
	if target.Fn != call.Fn.Origin() {
		return txRepository{}
	}
	for _, field := range returnedFieldParameters(w.root, target) {
		tx := w.txs[w.local(ctor.Args[field.index])]
		if tx.object.Name != "" && tx.pending == nil && model.PointerTo(field.field.Type(), "database/sql", "Tx") {
			typ := model.TypeID(w.src.Pkg.TypesInfo.TypeOf(ctor))
			return txRepository{model.BoundaryObject(w.root, w.src, ctor, "Resource", typ), tx, field.field, call.At, field.at}
		}
	}
	return txRepository{}
}

func (w *txFuncWalker) walk() {
	for _, stmt := range w.src.Decl.Body.List {
		if !w.stepStmt(stmt) {
			return
		}
	}
}

func (w *txFuncWalker) stepStmt(stmt ast.Stmt) bool {
	immediate := w.previousBegin
	w.previousBegin = txValue{}
	if guard, ok := stmt.(*ast.IfStmt); ok {
		if w.checkImmediateTxGuard(guard, immediate) {
			return true
		}
		stmt = checkedErrorInitializer(w.src, guard)
	}
	deferred, ok := w.unwrapExecutableStmt(stmt)
	if !ok {
		return true
	}
	if model.HasShortCircuit(stmt) {
		if _, terminal := stmt.(*ast.ReturnStmt); terminal {
			return false
		}
		clear(w.txs)
		clear(w.repos)
		return true
	}
	w.visitStmtEvaluatedCalls(stmt, deferred)
	return w.handleStmtCompletion(stmt)
}

func (w *txFuncWalker) checkImmediateTxGuard(guard *ast.IfStmt, immediate txValue) bool {
	err := model.ReturningErrorGuard(w.src, guard)
	if err == nil || guard.Init != nil {
		return false
	}
	// 相邻校验只证明刚取得的事务。后续复用 err 不影响本次校验。
	stable := model.StableVariable(w.src, err)
	for variable, tx := range w.txs {
		if tx.pending == err && (stable || tx.object == immediate.object) {
			tx.pending = nil
			tx.checked = model.ExprAnchor(w.root, w.src, guard.Cond)
			w.txs[variable] = tx
		}
	}
	return stable || immediate.pending == err
}

func (w *txFuncWalker) unwrapExecutableStmt(stmt ast.Stmt) (*ast.CallExpr, bool) {
	switch s := stmt.(type) {
	case *ast.AssignStmt, *ast.ReturnStmt, *ast.ExprStmt:
		return nil, true
	case *ast.DeferStmt:
		return s.Call, true
	default:
		if !model.EmptyLocalDeclaration(stmt) {
			clear(w.txs)
			clear(w.repos)
		}
		return nil, false
	}
}

func (w *txFuncWalker) visitStmtEvaluatedCalls(stmt ast.Stmt, deferred *ast.CallExpr) {
	model.VisitEvaluatedCalls(stmt, func(expr *ast.CallExpr) {
		call := w.direct[expr]
		if call.Fn != nil {
			w.recordTxBoundaryCall(expr, call, deferred)
			target := w.functions[call.To]
			if expr != deferred && target.Fn == call.Fn.Origin() && call.Package != w.src.Pkg.PkgPath && packageRole(w.g, call.Package) == "domain" {
				addTransactionCrossings(w.g, txCrossingCtx{
					root: w.root, call: call, target: target,
					ports: w.ports[target.Pkg.Types], methods: w.ioMethods,
					txs: w.txs, local: w.local, repository: w.repository,
				})
			}
		}
		for _, arg := range expr.Args {
			w.retire(arg)
		}
		w.retire(expr.Fun)
	})
}

func (w *txFuncWalker) recordTxBoundaryCall(expr *ast.CallExpr, call model.CallSource, deferred *ast.CallExpr) {
	recv := model.MethodReceiver(call, "database/sql", "Tx")
	if recv == nil || (call.Fn.Name() != "Commit" && call.Fn.Name() != "Rollback") {
		return
	}
	kind, scope := "Commits", "go-sql-tx-commit"
	if call.Fn.Name() == "Rollback" {
		kind, scope = "Releases", "go-sql-tx-rollback"
	}
	if expr == deferred {
		scope += "-deferred"
	}
	fact := model.BoundaryFact{
		Kind: kind, Scope: scope, FrameworkOrigin: "database/sql",
		Source: model.BoundaryFunction(w.src), Anchors: []model.Anchor{call.At, model.ExprAnchor(w.root, w.src, recv)},
	}
	tx := w.txs[w.local(recv)]
	if tx.object.Name != "" && tx.pending == nil {
		fact.Target = tx.object
		fact.Anchors = append(fact.Anchors, tx.begin, tx.checked)
	} else {
		fact.Reason = "transaction_acquisition_unproven"
	}
	w.g.Boundaries = append(w.g.Boundaries, fact)
}

func (w *txFuncWalker) handleStmtCompletion(stmt ast.Stmt) bool {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		// 只读取可达的词法前缀。
		return false
	case *ast.AssignStmt:
		if w.tryRecordBeginTxAssign(s) {
			return true
		}
		w.updateTxAssignOrigins(s)
	}
	return true
}

func (w *txFuncWalker) tryRecordBeginTxAssign(s *ast.AssignStmt) bool {
	if len(s.Rhs) != 1 || len(s.Lhs) != 2 {
		return false
	}
	origin, _ := ast.Unparen(s.Rhs[0]).(*ast.CallExpr)
	call := w.direct[origin]
	if call.Fn == nil || call.Fn.Name() != "BeginTx" || model.MethodReceiver(call, "database/sql", "DB") == nil {
		return false
	}
	handle, failure := w.local(s.Lhs[0]), w.local(s.Lhs[1])
	if handle == nil || failure == nil || failure.Name() == "_" || !model.PointerTo(handle.Type(), "database/sql", "Tx") {
		return false
	}
	tx := txValue{
		object:  model.BoundaryObject(w.root, w.src, origin, "Transaction", "*database/sql.Tx"),
		begin:   call.At,
		pending: failure,
	}
	w.txs[handle] = tx
	w.previousBegin = tx
	w.g.Boundaries = append(w.g.Boundaries, model.BoundaryFact{
		Kind: "Acquires", Scope: "go-sql-db-begin-tx", FrameworkOrigin: "database/sql",
		Source: model.BoundaryFunction(w.src), Target: tx.object, Anchors: []model.Anchor{call.At, model.ExprAnchor(w.root, w.src, s.Lhs[0])},
	})
	return true
}

func (w *txFuncWalker) updateTxAssignOrigins(s *ast.AssignStmt) {
	for _, lhs := range s.Lhs {
		if w.local(lhs) == nil {
			w.retire(lhs)
		}
		if deref, ok := ast.Unparen(lhs).(*ast.StarExpr); ok {
			w.invalidateDerefTx(deref.X)
		}
	}
	newTxs, newRepos := w.computeAssignedTxOrigins(s)
	for i, lhs := range s.Lhs {
		variable := w.local(lhs)
		if variable == nil {
			continue
		}
		delete(w.txs, variable)
		delete(w.repos, variable)
		if newTxs[i].object.Name != "" {
			w.txs[variable] = newTxs[i]
		}
		if newRepos[i].object.Name != "" {
			w.repos[variable] = newRepos[i]
		}
	}
}

func (w *txFuncWalker) invalidateDerefTx(target ast.Expr) {
	tx := w.txs[w.local(target)]
	if tx.object.Name == "" {
		return
	}
	for variable, alias := range w.txs {
		if alias.object == tx.object {
			delete(w.txs, variable)
		}
	}
	for variable, repo := range w.repos {
		if repo.tx.object == tx.object {
			delete(w.repos, variable)
		}
	}
}

func (w *txFuncWalker) computeAssignedTxOrigins(s *ast.AssignStmt) ([]txValue, []txRepository) {
	newTxs, newRepos := make([]txValue, len(s.Lhs)), make([]txRepository, len(s.Lhs))
	if len(s.Lhs) != len(s.Rhs) || (s.Tok != token.ASSIGN && s.Tok != token.DEFINE) {
		for _, rhs := range s.Rhs {
			w.retire(rhs)
		}
		return newTxs, newRepos
	}
	for i, rhs := range s.Rhs {
		lhs := w.local(s.Lhs[i])
		if lhs == nil || !types.Identical(lhs.Type(), w.src.Pkg.TypesInfo.TypeOf(rhs)) {
			w.retire(rhs)
			continue
		}
		if _, alias := ast.Unparen(rhs).(*ast.Ident); !alias && w.repository(rhs).object.Name == "" {
			w.retire(rhs)
		}
		newTxs[i], newRepos[i] = w.txs[w.local(rhs)], w.repository(rhs)
	}
	return newTxs, newRepos
}

type txCrossingCtx struct {
	root       string
	call       model.CallSource
	target     model.FunctionSource
	ports      []portUse
	methods    map[*types.Func][]txMethod
	txs        map[types.Object]txValue
	local      func(ast.Expr) types.Object
	repository func(ast.Expr) txRepository
}

func addTransactionCrossings(g *model.Go, ctx txCrossingCtx) {
	sig := ctx.target.Fn.Signature()
	if sig.Variadic() || len(ctx.call.Expr.Args) != sig.Params().Len() {
		return
	}
	fields := returnedFieldParameters(ctx.root, ctx.target)
	for i, arg := range ctx.call.Expr.Args {
		addSingleArgTxCrossing(g, ctx, fields, i, arg, sig.Params().At(i))
	}
}

func addSingleArgTxCrossing(g *model.Go, ctx txCrossingCtx, fields []fieldParameter, i int, arg ast.Expr, param *types.Var) {
	typ := ctx.call.Source.Pkg.TypesInfo.TypeOf(arg)
	if !types.Identical(typ, param.Type()) || types.IsInterface(typ) {
		return
	}
	site := []model.Anchor{ctx.call.At, model.ExprAnchor(ctx.root, ctx.call.Source, arg), model.AnchorAt(ctx.root, ctx.target.Pkg.Fset, param.Pos())}
	if model.PointerTo(typ, "database/sql", "Tx") {
		addDirectTxArgBoundary(g, ctx, fields, i, arg, site)
		return
	}
	capture := slices.IndexFunc(fields, func(field fieldParameter) bool { return field.index == i })
	if capture < 0 {
		return
	}
	addRepoPortTxBoundaries(g, ctx, typ, site, ctx.repository(arg), fields[capture].at)
}

func addDirectTxArgBoundary(g *model.Go, ctx txCrossingCtx, fields []fieldParameter, argIndex int, arg ast.Expr, site []model.Anchor) {
	tx := ctx.txs[ctx.local(arg)]
	fact := model.BoundaryFact{
		Kind: "Injects", Scope: "go-sql-tx-domain-argument", Rule: transactionBoundary, FrameworkOrigin: "database/sql",
		Source: tx.object, Target: model.BoundaryFunction(ctx.target), Anchors: site,
	}
	if tx.object.Name == "" || tx.pending != nil {
		fact.Source, fact.Reason = model.BoundaryFunction(ctx.call.Source), "transaction_acquisition_unproven"
	} else {
		fact.Anchors = append(fact.Anchors, tx.begin, tx.checked)
	}
	for _, field := range fields {
		if field.index == argIndex {
			fact.Anchors = append(fact.Anchors, field.at)
		}
	}
	g.Boundaries = append(g.Boundaries, fact)
}

func addRepoPortTxBoundaries(g *model.Go, ctx txCrossingCtx, typ types.Type, site []model.Anchor, repo txRepository, captureAt model.Anchor) {
	for _, port := range ctx.ports {
		if iface, ok := port.iface.Underlying().(*types.Interface); !ok || !types.Implements(typ, iface) {
			continue
		}
		actual, index, _ := types.LookupFieldOrMethod(typ, false, port.call.Fn.Pkg(), port.call.Fn.Name())
		method, ok := actual.(*types.Func)
		if !ok || len(index) != 1 {
			continue
		}
		if emitRepoPortTxFacts(g, ctx, method, port, repo, site, captureAt) {
			break
		}
	}
}

func emitRepoPortTxFacts(g *model.Go, ctx txCrossingCtx, method *types.Func, port portUse, repo txRepository, site []model.Anchor, captureAt model.Anchor) bool {
	io := ctx.methods[method.Origin()]
	fact := model.BoundaryFact{
		Kind: "Injects", Scope: "go-local-port-sql-tx-field", Rule: repositoryBoundary, FrameworkOrigin: "database/sql",
		Source: repo.object, Target: model.BoundaryFunction(ctx.target), Anchors: append(slices.Clone(site), captureAt, port.at, port.call.At),
	}
	witness := slices.IndexFunc(io, func(method txMethod) bool { return method.field == repo.field })
	switch {
	case !port.reachable:
		fact.Source, fact.Reason = model.BoundaryFunction(ctx.call.Source), "repository_port_reachability_unproven"
	case witness < 0:
		fact.Source, fact.Reason = model.BoundaryFunction(ctx.call.Source), "repository_transaction_field_unproven"
	default:
		fact.Anchors = append(fact.Anchors, repo.tx.begin, repo.tx.checked, repo.at, repo.init, io[witness].io)
	}
	g.Boundaries = append(g.Boundaries, fact)
	if fact.Reason != "" {
		return false
	}
	g.Boundaries = append(g.Boundaries, model.BoundaryFact{
		Kind: "DependsOn", Scope: "go-constructor-sql-tx-field", FrameworkOrigin: "database/sql",
		Source: repo.object, Target: repo.tx.object, Anchors: []model.Anchor{repo.tx.begin, repo.tx.checked, repo.at, repo.init, io[witness].io},
	})
	return true
}

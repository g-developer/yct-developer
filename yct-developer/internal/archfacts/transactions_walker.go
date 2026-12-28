package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

func transactionFacts(root string, calls []callSource, functions map[string]functionSource, declarations map[*types.TypeName]Anchor, g *Go) {
	direct := directCallIndex(calls)
	ports := localPortUses(root, calls, declarations, g.TypeCoverage)
	ioMethods := txMethodIO(calls)
	for _, src := range orderedFunctions(functions) {
		if !linearEntry(src) {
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
			local:     unescapedLocals(src, nil),
			txs:       make(map[types.Object]txValue),
			repos:     make(map[types.Object]txRepository),
		}
		w.walk()
	}
}

type txFuncWalker struct {
	root          string
	src           functionSource
	functions     map[string]functionSource
	ports         map[*types.Package][]portUse
	ioMethods     map[*types.Func][]txMethod
	direct        map[*ast.CallExpr]callSource
	g             *Go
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

func (w *txFuncWalker) deleteRepoByObject(target BoundaryEntity) {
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
	if call.fn == nil || call.fn.Signature().Variadic() || len(ctor.Args) != call.fn.Signature().Params().Len() {
		return txRepository{}
	}
	target := w.functions[call.To]
	if target.fn != call.fn.Origin() {
		return txRepository{}
	}
	for _, field := range returnedFieldParameters(w.root, target) {
		tx := w.txs[w.local(ctor.Args[field.index])]
		if tx.object.Name != "" && tx.pending == nil && pointerTo(field.field.Type(), "database/sql", "Tx") {
			typ := typeID(w.src.pkg.TypesInfo.TypeOf(ctor))
			return txRepository{boundaryObject(w.root, w.src, ctor, "Resource", typ), tx, field.field, call.At, field.at}
		}
	}
	return txRepository{}
}

func (w *txFuncWalker) walk() {
	for _, stmt := range w.src.decl.Body.List {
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
	if hasShortCircuit(stmt) {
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
	err := returningErrorGuard(w.src, guard)
	if err == nil || guard.Init != nil {
		return false
	}
	// 相邻校验只证明刚取得的事务。后续复用 err 不影响本次校验。
	stable := stableVariable(w.src, err)
	for variable, tx := range w.txs {
		if tx.pending == err && (stable || tx.object == immediate.object) {
			tx.pending = nil
			tx.checked = exprAnchor(w.root, w.src, guard.Cond)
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
		if !emptyLocalDeclaration(stmt) {
			clear(w.txs)
			clear(w.repos)
		}
		return nil, false
	}
}

func (w *txFuncWalker) visitStmtEvaluatedCalls(stmt ast.Stmt, deferred *ast.CallExpr) {
	visitEvaluatedCalls(stmt, func(expr *ast.CallExpr) {
		call := w.direct[expr]
		if call.fn != nil {
			w.recordTxBoundaryCall(expr, call, deferred)
			target := w.functions[call.To]
			if expr != deferred && target.fn == call.fn.Origin() && call.Package != w.src.pkg.PkgPath && w.g.role(call.Package) == "domain" {
				w.g.addTransactionCrossings(txCrossingCtx{
					root: w.root, call: call, target: target,
					ports: w.ports[target.pkg.Types], methods: w.ioMethods,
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

func (w *txFuncWalker) recordTxBoundaryCall(expr *ast.CallExpr, call callSource, deferred *ast.CallExpr) {
	recv := methodReceiver(call, "database/sql", "Tx")
	if recv == nil || (call.fn.Name() != "Commit" && call.fn.Name() != "Rollback") {
		return
	}
	kind, scope := "Commits", "go-sql-tx-commit"
	if call.fn.Name() == "Rollback" {
		kind, scope = "Releases", "go-sql-tx-rollback"
	}
	if expr == deferred {
		scope += "-deferred"
	}
	fact := BoundaryFact{
		Kind: kind, Scope: scope, FrameworkOrigin: "database/sql",
		Source: boundaryFunction(w.src), Anchors: []Anchor{call.At, exprAnchor(w.root, w.src, recv)},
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
	if call.fn == nil || call.fn.Name() != "BeginTx" || methodReceiver(call, "database/sql", "DB") == nil {
		return false
	}
	handle, failure := w.local(s.Lhs[0]), w.local(s.Lhs[1])
	if handle == nil || failure == nil || failure.Name() == "_" || !pointerTo(handle.Type(), "database/sql", "Tx") {
		return false
	}
	tx := txValue{
		object:  boundaryObject(w.root, w.src, origin, "Transaction", "*database/sql.Tx"),
		begin:   call.At,
		pending: failure,
	}
	w.txs[handle] = tx
	w.previousBegin = tx
	w.g.Boundaries = append(w.g.Boundaries, BoundaryFact{
		Kind: "Acquires", Scope: "go-sql-db-begin-tx", FrameworkOrigin: "database/sql",
		Source: boundaryFunction(w.src), Target: tx.object, Anchors: []Anchor{call.At, exprAnchor(w.root, w.src, s.Lhs[0])},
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
		if lhs == nil || !types.Identical(lhs.Type(), w.src.pkg.TypesInfo.TypeOf(rhs)) {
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
	call       callSource
	target     functionSource
	ports      []portUse
	methods    map[*types.Func][]txMethod
	txs        map[types.Object]txValue
	local      func(ast.Expr) types.Object
	repository func(ast.Expr) txRepository
}

func (g *Go) addTransactionCrossings(ctx txCrossingCtx) {
	sig := ctx.target.fn.Signature()
	if sig.Variadic() || len(ctx.call.expr.Args) != sig.Params().Len() {
		return
	}
	fields := returnedFieldParameters(ctx.root, ctx.target)
	for i, arg := range ctx.call.expr.Args {
		g.addSingleArgTxCrossing(ctx, fields, i, arg, sig.Params().At(i))
	}
}

func (g *Go) addSingleArgTxCrossing(ctx txCrossingCtx, fields []fieldParameter, i int, arg ast.Expr, param *types.Var) {
	typ := ctx.call.source.pkg.TypesInfo.TypeOf(arg)
	if !types.Identical(typ, param.Type()) || types.IsInterface(typ) {
		return
	}
	site := []Anchor{ctx.call.At, exprAnchor(ctx.root, ctx.call.source, arg), anchor(ctx.root, ctx.target.pkg.Fset, param.Pos())}
	if pointerTo(typ, "database/sql", "Tx") {
		g.addDirectTxArgBoundary(ctx, fields, i, arg, site)
		return
	}
	capture := slices.IndexFunc(fields, func(field fieldParameter) bool { return field.index == i })
	if capture < 0 {
		return
	}
	g.addRepoPortTxBoundaries(ctx, typ, site, ctx.repository(arg), fields[capture].at)
}

func (g *Go) addDirectTxArgBoundary(ctx txCrossingCtx, fields []fieldParameter, argIndex int, arg ast.Expr, site []Anchor) {
	tx := ctx.txs[ctx.local(arg)]
	fact := BoundaryFact{
		Kind: "Injects", Scope: "go-sql-tx-domain-argument", Rule: transactionBoundary, FrameworkOrigin: "database/sql",
		Source: tx.object, Target: boundaryFunction(ctx.target), Anchors: site,
	}
	if tx.object.Name == "" || tx.pending != nil {
		fact.Source, fact.Reason = boundaryFunction(ctx.call.source), "transaction_acquisition_unproven"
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

func (g *Go) addRepoPortTxBoundaries(ctx txCrossingCtx, typ types.Type, site []Anchor, repo txRepository, captureAt Anchor) {
	for _, port := range ctx.ports {
		if iface, ok := port.iface.Underlying().(*types.Interface); !ok || !types.Implements(typ, iface) {
			continue
		}
		actual, index, _ := types.LookupFieldOrMethod(typ, false, port.call.fn.Pkg(), port.call.fn.Name())
		method, ok := actual.(*types.Func)
		if !ok || len(index) != 1 {
			continue
		}
		if g.emitRepoPortTxFacts(ctx, method, port, repo, site, captureAt) {
			break
		}
	}
}

func (g *Go) emitRepoPortTxFacts(ctx txCrossingCtx, method *types.Func, port portUse, repo txRepository, site []Anchor, captureAt Anchor) bool {
	io := ctx.methods[method.Origin()]
	fact := BoundaryFact{
		Kind: "Injects", Scope: "go-local-port-sql-tx-field", Rule: repositoryBoundary, FrameworkOrigin: "database/sql",
		Source: repo.object, Target: boundaryFunction(ctx.target), Anchors: append(slices.Clone(site), captureAt, port.at, port.call.At),
	}
	witness := slices.IndexFunc(io, func(method txMethod) bool { return method.field == repo.field })
	switch {
	case !port.reachable:
		fact.Source, fact.Reason = boundaryFunction(ctx.call.source), "repository_port_reachability_unproven"
	case witness < 0:
		fact.Source, fact.Reason = boundaryFunction(ctx.call.source), "repository_transaction_field_unproven"
	default:
		fact.Anchors = append(fact.Anchors, repo.tx.begin, repo.tx.checked, repo.at, repo.init, io[witness].io)
	}
	g.Boundaries = append(g.Boundaries, fact)
	if fact.Reason != "" {
		return false
	}
	g.Boundaries = append(g.Boundaries, BoundaryFact{
		Kind: "DependsOn", Scope: "go-constructor-sql-tx-field", FrameworkOrigin: "database/sql",
		Source: repo.object, Target: repo.tx.object, Anchors: []Anchor{repo.tx.begin, repo.tx.checked, repo.at, repo.init, io[witness].io},
	})
	return true
}

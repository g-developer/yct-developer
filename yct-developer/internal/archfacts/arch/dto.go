package arch

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type dtoOrigin struct {
	call    model.Call
	typ     types.Type
	mapping *model.Anchor
	storage *scannedResult
	pending types.Object
	checked *model.Anchor
}

func namedStruct(t types.Type) types.Type {
	if t == nil {
		return nil
	}
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if named, ok := t.(*types.Named); ok {
		if _, ok := named.Underlying().(*types.Struct); ok {
			return named
		}
	}
	return nil
}

func DTOFacts(root string, calls []model.CallSource, functions map[string]model.FunctionSource) []model.DTOFlow {
	return DTOFlows(root, calls, functions, nil)
}

func DTOFlows(root string, calls []model.CallSource, functions map[string]model.FunctionSource, semantic *model.Go) []model.DTOFlow {
	byExpr := model.DirectCallIndex(calls)
	if semantic == nil {
		for expr, call := range byExpr {
			if call.Kind != "direct" {
				delete(byExpr, expr)
			}
		}
	}
	var scanned map[*types.Func]scannedResult
	if semantic != nil {
		scanned = scannedResults(root, functions, byExpr)
	}
	var out []model.DTOFlow
	for _, src := range model.OrderedFunctions(functions) {
		if semantic != nil && !model.LinearEntry(src) {
			continue
		}
		w := newDTOFlowWalker(dtoFlowWalkerConfig{
			root:      root,
			src:       src,
			functions: functions,
			semantic:  semantic,
			byExpr:    byExpr,
			scanned:   scanned,
			out:       &out,
		})
		w.walk()
	}
	return out
}

type dtoFlowWalkerConfig struct {
	root      string
	src       model.FunctionSource
	functions map[string]model.FunctionSource
	semantic  *model.Go
	byExpr    map[*ast.CallExpr]model.CallSource
	scanned   map[*types.Func]scannedResult
	out       *[]model.DTOFlow
}

type dtoFlowWalker struct {
	root         string
	src          model.FunctionSource
	functions    map[string]model.FunctionSource
	semantic     *model.Go
	byExpr       map[*ast.CallExpr]model.CallSource
	scanned      map[*types.Func]scannedResult
	inbound      map[types.Object]dtoOrigin
	outbound     map[types.Object]dtoOrigin
	decodedTypes map[types.Type]model.Call
	local        func(ast.Expr) types.Object
	out          *[]model.DTOFlow
}

func newDTOFlowWalker(cfg dtoFlowWalkerConfig) *dtoFlowWalker {
	local := func(expr ast.Expr) types.Object { return model.IdentObject(cfg.src, expr) }
	var decodedTypes map[types.Type]model.Call
	if cfg.semantic != nil {
		local = model.UnescapedLocals(cfg.src, checkedJSONDestinations(cfg.src, cfg.byExpr))
		decodedTypes = make(map[types.Type]model.Call)
	}
	return &dtoFlowWalker{
		root:         cfg.root,
		src:          cfg.src,
		functions:    cfg.functions,
		semantic:     cfg.semantic,
		byExpr:       cfg.byExpr,
		scanned:      cfg.scanned,
		inbound:      make(map[types.Object]dtoOrigin),
		outbound:     make(map[types.Object]dtoOrigin),
		decodedTypes: decodedTypes,
		local:        local,
		out:          cfg.out,
	}
}

func dtoIsCrossing(w *dtoFlowWalker, call model.CallSource) bool {
	return call.Fn != nil && call.Package != w.src.Pkg.PkgPath && w.functions[call.To].Fn != nil
}

func dtoCrossingResult(w *dtoFlowWalker, expr ast.Expr) dtoOrigin {
	c, _ := ast.Unparen(expr).(*ast.CallExpr)
	if call := w.byExpr[c]; c != nil && dtoIsCrossing(w, call) && w.semantic == nil {
		return dtoOrigin{call: call.Call, typ: namedStruct(w.src.Pkg.TypesInfo.TypeOf(c))}
	}
	return w.outbound[w.local(expr)]
}

func dtoDecodedOrigin(w *dtoFlowWalker, expr ast.Expr) dtoOrigin {
	return w.inbound[w.local(expr)]
}

func (w *dtoFlowWalker) walk() {
	for _, stmt := range w.src.Decl.Body.List {
		if !w.stepStmt(stmt) {
			break
		}
	}
}

func (w *dtoFlowWalker) stepStmt(stmt ast.Stmt) bool {
	var checkedDecode ast.Expr
	if guard, ok := stmt.(*ast.IfStmt); ok {
		var consumed bool
		stmt, checkedDecode, consumed = w.unwrapGuardStmt(guard)
		if consumed {
			return true
		}
	}
	callsInStmt, stop, handled := w.extractStmtCalls(stmt)
	if !handled {
		return true
	}
	if stop {
		return false
	}
	for _, expr := range callsInStmt {
		w.processCallExpr(expr, checkedDecode)
	}
	if w.semantic != nil {
		if _, terminal := stmt.(*ast.ReturnStmt); terminal {
			return false
		}
	}
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return true
	}
	if w.semantic != nil {
		updateDTOOrigins(dtoOriginUpdateCtx{
			root:           w.root,
			src:            w.src,
			calls:          w.byExpr,
			scanned:        w.scanned,
			local:          w.local,
			inbound:        w.inbound,
			outbound:       w.outbound,
			decoded:        func(expr ast.Expr) dtoOrigin { return dtoDecodedOrigin(w, expr) },
			crossingResult: func(expr ast.Expr) dtoOrigin { return dtoCrossingResult(w, expr) },
		}, assign)
		return true
	}
	w.updateNonSemanticOrigins(assign)
	return true
}

func (w *dtoFlowWalker) unwrapGuardStmt(guard *ast.IfStmt) (ast.Stmt, ast.Expr, bool) {
	if w.semantic != nil {
		if result := model.CheckedErrorObject(w.src, guard); result != nil && guard.Init == nil {
			w.markCheckedOutboundError(guard, result)
			return nil, nil, true
		}
	}
	// The initializer is observable on the continuation only when the
	// error branch exits and there is no alternate body.
	stmt := checkedErrorInitializer(w.src, guard)
	var checkedDecode ast.Expr
	if assign, ok := stmt.(*ast.AssignStmt); w.semantic != nil && ok && model.CheckedErrorObject(w.src, guard) != nil {
		checkedDecode = ast.Unparen(assign.Rhs[0])
	}
	return stmt, checkedDecode, false
}

func (w *dtoFlowWalker) markCheckedOutboundError(guard *ast.IfStmt, result types.Object) {
	for variable, origin := range w.outbound {
		if origin.pending != result {
			continue
		}
		origin.pending = nil
		at := model.ExprAnchor(w.root, w.src, guard.Cond)
		origin.checked = &at
		w.outbound[variable] = origin
	}
}

func (w *dtoFlowWalker) extractStmtCalls(stmt ast.Stmt) ([]*ast.CallExpr, bool, bool) {
	switch stmt.(type) {
	case *ast.ExprStmt, *ast.ReturnStmt, *ast.AssignStmt:
		if w.semantic != nil && model.HasShortCircuit(stmt) {
			if _, terminal := stmt.(*ast.ReturnStmt); terminal {
				return nil, true, true
			}
			clear(w.inbound)
			clear(w.outbound)
			return nil, false, false
		}
		return collectNonBranchingCalls(stmt), false, true
	default:
		if w.semantic != nil && model.EmptyLocalDeclaration(stmt) {
			return nil, false, false
		}
		clear(w.inbound)
		clear(w.outbound)
		return nil, false, false
	}
}

func collectNonBranchingCalls(stmt ast.Stmt) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(stmt, func(node ast.Node) bool {
		switch expr := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			if expr.Op == token.LAND || expr.Op == token.LOR {
				return false
			}
		case *ast.CallExpr:
			calls = append(calls, expr)
		}
		return true
	})
	return calls
}

func (w *dtoFlowWalker) processCallExpr(expr *ast.CallExpr, checkedDecode ast.Expr) {
	call := w.byExpr[expr]
	switch call.To {
	case "encoding/json.Unmarshal", "(*encoding/json.Decoder).Decode":
		w.handleUnmarshalCall(expr, call, checkedDecode)
	case "encoding/json.Marshal", "(*encoding/json.Encoder).Encode":
		w.handleMarshalCall(expr, call)
	default:
		w.handleCrossingCall(expr, call)
	}
}

func (w *dtoFlowWalker) handleUnmarshalCall(expr *ast.CallExpr, call model.CallSource, checkedDecode ast.Expr) {
	if len(expr.Args) == 0 {
		return
	}
	address, ok := ast.Unparen(expr.Args[len(expr.Args)-1]).(*ast.UnaryExpr)
	if !ok || address.Op != token.AND {
		return
	}
	typ := namedStruct(w.src.Pkg.TypesInfo.TypeOf(address.X))
	if w.semantic != nil && checkedDecode == expr && typ != nil {
		w.decodedTypes[typ] = call.Call
	}
	w.recordUnmarshalInbound(address.X, expr, call, checkedDecode, typ)
}

func (w *dtoFlowWalker) recordUnmarshalInbound(target ast.Expr, expr *ast.CallExpr, call model.CallSource, checkedDecode ast.Expr, typ types.Type) {
	variable := w.local(target)
	if variable == nil {
		return
	}
	if w.semantic != nil {
		delete(w.inbound, variable)
		delete(w.outbound, variable)
		if checkedDecode != expr || !plainDTO(w.src.Pkg.TypesInfo.TypeOf(target)) {
			return
		}
	}
	if typ != nil {
		w.inbound[variable] = dtoOrigin{call: call.Call, typ: typ}
	}
}

func (w *dtoFlowWalker) handleMarshalCall(expr *ast.CallExpr, call model.CallSource) {
	if w.semantic != nil && call.To != "encoding/json.Marshal" && model.MethodReceiver(call, "encoding/json", "Encoder") == nil {
		return
	}
	if len(expr.Args) != 1 {
		return
	}
	arg := expr.Args[0]
	origin, transfer, mapping := w.resolveDTOOrigin(arg, func(expr ast.Expr) dtoOrigin {
		return dtoCrossingResult(w, expr)
	})
	wire := namedStruct(w.src.Pkg.TypesInfo.TypeOf(arg))
	if wire == nil {
		return
	}
	if origin.typ != nil && (mapping != nil || types.Identical(wire, origin.typ)) {
		w.emitMatchedMarshalFlow(call, arg, wire, origin, transfer, mapping)
		return
	}
	if w.semantic != nil {
		addDTOBoundary(w.semantic, w.root, w.src, call, arg, dtoOrigin{}, "")
	}
}

func (w *dtoFlowWalker) emitMatchedMarshalFlow(call model.CallSource, arg ast.Expr, wire types.Type, origin dtoOrigin, transfer string, mapping *model.Anchor) {
	if w.semantic == nil {
		*w.out = append(*w.out, model.DTOFlow{Direction: "outbound", Transfer: transfer, WireType: model.TypeID(wire), ConsumerType: model.TypeID(origin.typ), Boundary: call.Call, Crossing: origin.call, Mapping: mapping})
		return
	}
	if origin.pending != nil {
		origin = dtoOrigin{}
		transfer = ""
	}
	addDTOBoundary(w.semantic, w.root, w.src, call, arg, origin, transfer)
}

func (w *dtoFlowWalker) handleCrossingCall(expr *ast.CallExpr, call model.CallSource) {
	if !dtoIsCrossing(w, call) {
		return
	}
	info := w.src.Pkg.TypesInfo
	for _, arg := range expr.Args {
		origin, transfer, mapping := w.resolveDTOOrigin(arg, func(expr ast.Expr) dtoOrigin {
			return dtoDecodedOrigin(w, expr)
		})
		typ := namedStruct(info.TypeOf(arg))
		if typ != nil && origin.typ != nil && (mapping != nil || types.Identical(typ, origin.typ)) {
			if w.semantic == nil {
				*w.out = append(*w.out, model.DTOFlow{Direction: "inbound", Transfer: transfer, WireType: model.TypeID(origin.typ), ConsumerType: model.TypeID(typ), Boundary: origin.call, Crossing: call.Call, Mapping: mapping})
			} else {
				addDTOBoundary(w.semantic, w.root, w.src, call, arg, origin, transfer)
			}
		} else if w.semantic != nil && packageRole(w.semantic, call.Package) == "domain" {
			if prior, seen := w.decodedTypes[typ]; seen {
				addDTOBoundary(w.semantic, w.root, w.src, call, arg, dtoOrigin{call: prior}, "")
			}
		}
	}
}

func (w *dtoFlowWalker) resolveDTOOrigin(arg ast.Expr, lookup func(ast.Expr) dtoOrigin) (dtoOrigin, string, *model.Anchor) {
	origin := lookup(arg)
	if origin.typ == nil {
		mapped, mapping := dtoMapping(w.root, w.src, arg, lookup)
		if w.semantic != nil {
			mapped.mapping = mapping
		}
		return mapped, "mapped", mapping
	}
	if origin.mapping != nil {
		return origin, "mapped", origin.mapping
	}
	return origin, "same_type", nil
}

func (w *dtoFlowWalker) updateNonSemanticOrigins(assign *ast.AssignStmt) {
	if len(assign.Lhs) != len(assign.Rhs) {
		for _, lhs := range assign.Lhs {
			variable := model.IdentObject(w.src, lhs)
			delete(w.inbound, variable)
			delete(w.outbound, variable)
		}
		return
	}
	for i, lhs := range assign.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == "_" {
			continue
		}
		variable := model.IdentObject(w.src, lhs)
		if variable == nil {
			clear(w.inbound)
			clear(w.outbound)
			continue
		}
		assignNonSemanticDTOVar(w, variable, assign.Rhs[i])
	}
}

func assignNonSemanticDTOVar(w *dtoFlowWalker, variable types.Object, rhs ast.Expr) {
	before := w.inbound[model.IdentObject(w.src, rhs)]
	after := dtoCrossingResult(w, rhs)
	if before.typ == nil {
		before, before.mapping = dtoMapping(w.root, w.src, rhs, func(expr ast.Expr) dtoOrigin {
			return w.inbound[model.IdentObject(w.src, expr)]
		})
	}
	if after.typ == nil {
		after, after.mapping = dtoMapping(w.root, w.src, rhs, func(expr ast.Expr) dtoOrigin {
			return dtoCrossingResult(w, expr)
		})
	}
	delete(w.inbound, variable)
	delete(w.outbound, variable)
	if before.typ != nil {
		w.inbound[variable] = before
	}
	if after.typ != nil {
		w.outbound[variable] = after
	}
}

func checkedErrorInitializer(src model.FunctionSource, guard *ast.IfStmt) ast.Stmt {
	init, ok := guard.Init.(*ast.AssignStmt)
	cond, compared := ast.Unparen(guard.Cond).(*ast.BinaryExpr)
	if !ok || !compared || cond.Op != token.NEQ || guard.Else != nil ||
		len(init.Lhs) != 1 || len(init.Rhs) != 1 || len(guard.Body.List) == 0 {
		return nil
	}
	result, ok := model.IdentObject(src, init.Lhs[0]).(*types.Var)
	if !ok || !isErrorVarComparison(src, result, cond) {
		return nil
	}
	if _, ok := guard.Body.List[len(guard.Body.List)-1].(*ast.ReturnStmt); !ok {
		return nil
	}
	return init
}

func isErrorVarComparison(src model.FunctionSource, result *types.Var, cond *ast.BinaryExpr) bool {
	return types.Identical(result.Type(), types.Universe.Lookup("error").Type()) &&
		model.IdentObject(src, cond.X) == result &&
		model.IdentObject(src, cond.Y) == types.Universe.Lookup("nil")
}

func dtoMapping(root string, src model.FunctionSource, arg ast.Expr, lookup func(ast.Expr) dtoOrigin) (dtoOrigin, *model.Anchor) {
	lit, ok := ast.Unparen(arg).(*ast.CompositeLit)
	if !ok {
		return dtoOrigin{}, nil
	}
	dest := namedStruct(src.Pkg.TypesInfo.TypeOf(lit))
	if dest == nil {
		return dtoOrigin{}, nil
	}
	for _, item := range lit.Elts {
		if keyed, ok := item.(*ast.KeyValueExpr); ok {
			item = keyed.Value
		}
		selector, ok := ast.Unparen(item).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		origin := lookup(selector.X)
		if origin.typ != nil && origin.mapping == nil && !types.Identical(origin.typ, dest) {
			at := model.AnchorAt(root, src.Pkg.Fset, lit.Pos())
			return origin, &at
		}
	}
	return dtoOrigin{}, nil
}

package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"

	"golang.org/x/tools/go/packages"
)

type PoolConfigValue struct {
	Setter   Anchor  `json:"setter"`
	Argument Anchor  `json:"argument"`
	Field    string  `json:"field,omitempty"`
	Source   *Anchor `json:"initializer,omitempty"`
	Declared *int64  `json:"declared,omitempty"`
}

type PoolConfigFact struct {
	Caller, Receiver BoundaryEntity
	Open, Idle       PoolConfigValue
	ConstructorCall  *Anchor
	Constructor      *Anchor
	Anchors          []Anchor
	Reason           string
}

type poolSetter struct {
	callSource
	receiver *ast.Ident
}

type poolSetters struct {
	receiver   *types.Var
	open, idle []poolSetter
}

func partialPoolFileCalls(root string, pkg *packages.Package, file *ast.File) []callSource {
	if pkg.TypesInfo == nil {
		return nil
	}
	var calls []callSource
	for _, decl := range file.Decls {
		fnDecl, ok := decl.(*ast.FuncDecl)
		if !ok || fnDecl.Body == nil {
			continue
		}
		fn, ok := pkg.TypesInfo.Defs[fnDecl.Name].(*types.Func)
		if !ok {
			continue
		}
		src := functionSource{fn, fnDecl, pkg, anchor(root, pkg.Fset, fnDecl.Pos())}
		calls = append(calls, functionCalls(root, src)...)
	}
	return calls
}

type poolGroupKey struct {
	caller, receiver types.Object
}

func collectPoolConfigs(root string, calls, partial []callSource, functions map[string]functionSource) []PoolConfigFact {
	groups := make(map[poolGroupKey]*poolSetters)
	var ordered []*poolSetters
	addSetterList(calls, groups, &ordered)
	addSetterList(partial, groups, &ordered)
	var facts []PoolConfigFact
	for _, group := range ordered {
		if len(group.open) == 0 || len(group.idle) == 0 || !group.hasNonconstantArgument() {
			continue
		}
		facts = append(facts, group.prove(root, functions))
	}
	return facts
}

func addSetterList(list []callSource, groups map[poolGroupKey]*poolSetters, ordered *[]*poolSetters) {
	for _, call := range list {
		addPoolSetterCall(call, groups, ordered)
	}
}

func addPoolSetterCall(call callSource, groups map[poolGroupKey]*poolSetters, ordered *[]*poolSetters) {
	if call.fn == nil || call.fn.Pkg() == nil || len(call.expr.Args) != 1 {
		return
	}
	name := call.fn.Name()
	if name != "SetMaxOpenConns" && name != "SetMaxIdleConns" {
		return
	}
	receiver := methodReceiver(call, "database/sql", "DB")
	if receiver == nil {
		return
	}
	id, ok := ast.Unparen(receiver).(*ast.Ident)
	if !ok {
		return
	}
	obj, ok := call.source.pkg.TypesInfo.Uses[id].(*types.Var)
	if !ok {
		return
	}
	k := poolGroupKey{call.source.fn, obj}
	group := groups[k]
	if group == nil {
		group = &poolSetters{receiver: obj}
		groups[k] = group
		*ordered = append(*ordered, group)
	}
	setter := poolSetter{call, id}
	if name == "SetMaxOpenConns" {
		group.open = append(group.open, setter)
	} else {
		group.idle = append(group.idle, setter)
	}
}

func (g poolSetters) hasNonconstantArgument() bool {
	return hasNonconstantSetterArg(g.open) || hasNonconstantSetterArg(g.idle)
}

func hasNonconstantSetterArg(list []poolSetter) bool {
	for _, setter := range list {
		if setter.source.pkg.TypesInfo.Types[setter.expr.Args[0]].Value == nil {
			return true
		}
	}
	return false
}

func (g poolSetters) prove(root string, functions map[string]functionSource) PoolConfigFact {
	open, idle := g.open[0], g.idle[0]
	src := open.source
	fact, decl := g.initFact(root, src, open, idle)
	fail := func(reason string, site Anchor) PoolConfigFact {
		if fact.Reason == "" {
			fact.Reason = reason
		}
		if site.File != "" {
			fact.Anchors = append(fact.Anchors, site)
		}
		return fact
	}
	config, openField, idleField, reason, site := g.validatePoolConfigInputs(root, src, open, idle, decl, &fact)
	if reason != "" {
		return fail(reason, site)
	}
	first := min(open.expr.Pos(), idle.expr.Pos())
	if reason, badSite := poolSetterPrefix(src, first); reason != "" {
		fact = fail(reason, exprAnchor(root, src, badSite))
	} else if reason := poolReceiverReason(src, g.receiver, first); reason != "" {
		fact = fail(reason, Anchor{})
	}
	return g.populateConstructorPoolValues(poolCtorPopulateInput{
		root: root, src: src, config: config, openField: openField, idleField: idleField,
		first: first, functions: functions, fact: &fact, fail: fail,
	})
}

func (g poolSetters) initFact(root string, src functionSource, open, idle poolSetter) (PoolConfigFact, Anchor) {
	at := func(node ast.Node) Anchor { return exprAnchor(root, src, node) }
	decl := anchor(root, src.pkg.Fset, g.receiver.Pos())
	fact := PoolConfigFact{
		Caller: boundaryFunction(src),
		Open:   PoolConfigValue{Setter: open.At, Argument: at(open.expr.Args[0])},
		Idle:   PoolConfigValue{Setter: idle.At, Argument: at(idle.expr.Args[0])},
	}
	if decl.File != "" {
		module := g.receiver.Pkg().Path()
		if src.pkg.Module != nil && g.receiver.Pkg() == src.pkg.Types {
			module = src.pkg.Module.Path
		}
		name := g.receiver.Pkg().Path() + "." + g.receiver.Name() + "@" + decl.File + ":" +
			strconv.Itoa(decl.Line) + ":" + strconv.Itoa(decl.Column)
		fact.Receiver = BoundaryEntity{"Resource", name, module}
		fact.Anchors = append(fact.Anchors, decl)
	}
	fact.Anchors = append(fact.Anchors, open.At, fact.Open.Argument, idle.At, fact.Idle.Argument)
	return fact, decl
}

func (g poolSetters) validatePoolConfigInputs(root string, src functionSource, open, idle poolSetter, decl Anchor, fact *PoolConfigFact) (*types.Var, *types.Var, *types.Var, string, Anchor) {
	at := func(node ast.Node) Anchor { return exprAnchor(root, src, node) }
	if reason, site := g.validatePoolReceiverEntry(src, decl); reason != "" {
		return nil, nil, nil, reason, site
	}
	last := max(open.expr.End(), idle.expr.End())
	if use := otherPoolUse(src, g.receiver, last, open.receiver, idle.receiver); use != nil {
		return nil, nil, nil, "sql_pool_receiver_rebound_or_aliased", at(use)
	}
	config, openField, idleField, reason, site := resolveSharedPoolConfigFields(src, open, idle, last, fact, at)
	if reason != "" {
		return nil, nil, nil, reason, site
	}
	if !adjacentPoolSetters(src, open.expr, idle.expr) || !linearEntry(src) {
		return nil, nil, nil, "sql_pool_setters_not_linear", src.at
	}
	return config, openField, idleField, "", Anchor{}
}

func (g poolSetters) validatePoolReceiverEntry(src functionSource, decl Anchor) (string, Anchor) {
	if src.pkg.Types == nil || len(src.pkg.Errors) != 0 {
		return "sql_pool_caller_type_coverage_partial", src.at
	}
	if len(g.open) > 1 {
		return "sql_pool_repeated_setter", g.open[1].At
	}
	if len(g.idle) > 1 {
		return "sql_pool_repeated_setter", g.idle[1].At
	}
	if !poolLocal(src, g.receiver) || decl.File == "" {
		return "sql_pool_receiver_declaration_unproven", decl
	}
	return "", Anchor{}
}

func resolveSharedPoolConfigFields(src functionSource, open, idle poolSetter, last token.Pos, fact *PoolConfigFact, at func(ast.Node) Anchor) (*types.Var, *types.Var, *types.Var, string, Anchor) {
	openBase, openField := poolField(src, open.expr.Args[0])
	idleBase, idleField := poolField(src, idle.expr.Args[0])
	if openField == nil || idleField == nil {
		return nil, nil, nil, "sql_pool_arguments_not_direct_field_reads", Anchor{}
	}
	config, ok := src.pkg.TypesInfo.Uses[openBase].(*types.Var)
	if !ok || config != src.pkg.TypesInfo.Uses[idleBase] || !poolLocal(src, config) {
		return nil, nil, nil, "sql_pool_shared_local_config_unproven", fact.Idle.Argument
	}
	if use := otherPoolUse(src, config, last, openBase, idleBase); use != nil {
		return nil, nil, nil, "sql_pool_config_modified_or_escaped", at(use)
	}
	return config, openField, idleField, "", Anchor{}
}

type poolCtorPopulateInput struct {
	root      string
	src       functionSource
	config    *types.Var
	openField *types.Var
	idleField *types.Var
	first     token.Pos
	functions map[string]functionSource
	fact      *PoolConfigFact
	fail      func(string, Anchor) PoolConfigFact
}

func (g poolSetters) populateConstructorPoolValues(in poolCtorPopulateInput) PoolConfigFact {
	at := func(node ast.Node) Anchor { return exprAnchor(in.root, in.src, node) }
	init, _ := poolInitializer(in.src, in.config, in.first)
	call, ok := init.(*ast.CallExpr)
	if !ok {
		return in.fail("sql_pool_config_constructor_unproven", anchor(in.root, in.src.pkg.Fset, in.config.Pos()))
	}
	callAt := at(call)
	in.fact.ConstructorCall = &callAt
	in.fact.Anchors = append(in.fact.Anchors, callAt)
	constructor := calledFunction(in.src.pkg.TypesInfo, call.Fun)
	if constructor == nil || constructor.Signature().Recv() != nil || constructor.Signature().TypeParams().Len() != 0 ||
		constructor.Signature().Params().Len() != 0 || len(call.Args) != 0 {
		return in.fail("sql_pool_config_constructor_unproven", callAt)
	}
	body := in.functions[constructor.FullName()]
	if body.fn != constructor {
		return in.fail("sql_pool_config_constructor_not_loaded", callAt)
	}
	in.fact.Constructor = &body.at
	in.fact.Anchors = append(in.fact.Anchors, body.at)
	values, ok := poolLiteralValues(body, in.config.Type())
	if !ok {
		return in.fail("sql_pool_constructor_not_constant_struct_return", body.at)
	}
	openValue, openOK := values[in.openField]
	idleValue, idleOK := values[in.idleField]
	if !openOK || !idleOK {
		return in.fail("sql_pool_field_initializer_unproven", body.at)
	}
	assignPoolTargetValue(in.root, body, in.openField, openValue, &in.fact.Open, in.fact)
	assignPoolTargetValue(in.root, body, in.idleField, idleValue, &in.fact.Idle, in.fact)
	return *in.fact
}

func assignPoolTargetValue(root string, body functionSource, field *types.Var, value poolLiteralValue, target *PoolConfigValue, fact *PoolConfigFact) {
	source := exprAnchor(root, body, value.expr)
	target.Field, target.Source = field.Name(), &source
	if fact.Reason == "" {
		target.Declared = &value.integer
	}
	fact.Anchors = append(fact.Anchors, source)
}

func poolLocal(src functionSource, obj *types.Var) bool {
	return obj.Pkg() == src.pkg.Types && src.decl.Pos() < obj.Pos() && obj.Pos() < src.decl.End()
}

func otherPoolUse(src functionSource, obj *types.Var, end token.Pos, allowed ...*ast.Ident) *ast.Ident {
	var unexpected *ast.Ident
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
		if node == nil || unexpected != nil || node.Pos() >= end {
			return false
		}
		if id, ok := node.(*ast.Ident); ok && src.pkg.TypesInfo.Uses[id] == obj {
			for _, use := range allowed {
				if id == use {
					return false
				}
			}
			unexpected = id
		}
		return true
	})
	return unexpected
}

func poolField(src functionSource, arg ast.Expr) (*ast.Ident, *types.Var) {
	sel, ok := ast.Unparen(arg).(*ast.SelectorExpr)
	if !ok {
		return nil, nil
	}
	base, ok := ast.Unparen(sel.X).(*ast.Ident)
	selection := src.pkg.TypesInfo.Selections[sel]
	if !ok || selection == nil || selection.Kind() != types.FieldVal || len(selection.Index()) != 1 || selection.Indirect() {
		return nil, nil
	}
	field, _ := selection.Obj().(*types.Var)
	return base, field
}

func adjacentPoolSetters(src functionSource, open, idle *ast.CallExpr) bool {
	var previous ast.Expr
	for _, stmt := range src.decl.Body.List {
		if expr, ok := stmt.(*ast.ExprStmt); ok {
			current := ast.Unparen(expr.X)
			if (previous == open && current == idle) || (previous == idle && current == open) {
				return true
			}
			previous = current
		} else {
			previous = nil
		}
	}
	return false
}

func poolSetterPrefix(src functionSource, first token.Pos) (string, ast.Stmt) {
	for _, stmt := range statementsThroughReturn(src.decl.Body.List) {
		if stmt.End() > first {
			return "", nil
		}
		switch stmt.(type) {
		case *ast.ReturnStmt:
			return "sql_pool_setters_unreachable", stmt
		case *ast.AssignStmt, *ast.DeclStmt, *ast.EmptyStmt:
		default:
			return "sql_pool_setter_prefix_unproven", stmt
		}
	}
	return "sql_pool_setter_prefix_unproven", src.decl.Body
}

func poolReceiverReason(src functionSource, obj *types.Var, before token.Pos) string {
	params := src.fn.Signature().Params()
	for i := 0; i < params.Len(); i++ {
		if params.At(i) == obj {
			// 对传入的池证明设置边界，不推断调用方传值一定非 nil。
			return ""
		}
	}
	init, zero := poolInitializer(src, obj, before)
	if zero || poolNilInitializer(src.pkg.TypesInfo, init) {
		return "sql_pool_receiver_nil"
	}
	return "sql_pool_receiver_value_unproven"
}

func poolNilInitializer(info *types.Info, expr ast.Expr) bool {
	for expr != nil {
		if info.Types[expr].IsNil() {
			return true
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !info.Types[call.Fun].IsType() {
			break
		}
		expr = ast.Unparen(call.Args[0])
	}
	return false
}

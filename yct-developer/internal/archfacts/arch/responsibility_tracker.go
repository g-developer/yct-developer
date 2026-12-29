package arch

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type receiverTrackerMeta struct {
	root    string
	src     model.FunctionSource
	recv    *types.Var
	id      string
	owner   *types.Named
	pointer bool
}

type receiverUseTracker struct {
	meta                receiverTrackerMeta
	v                   responsibilityVertex
	vertices            map[*types.Func]responsibilityVertex
	calls               map[*ast.CallExpr]model.CallSource
	receiverUses        map[*ast.Ident]bool
	methodSelections    map[*ast.SelectorExpr]bool
	writes              map[ast.Expr]bool
	guarded             map[ast.Expr]ast.Expr
	receiverIdentifiers []*ast.Ident
}

func (t *receiverUseTracker) at(node ast.Node) model.Anchor {
	return model.AnchorAt(t.meta.root, t.meta.src.Pkg.Fset, node.Pos())
}

func (t *receiverUseTracker) gap(node ast.Node, reason string) {
	t.v.group.gaps = append(t.v.group.gaps, model.ResponsibilityGap{Method: t.meta.id, Reason: reason, At: t.at(node)})
}

func collectReceiverUses(root string, src model.FunctionSource, recv *types.Var, v responsibilityVertex, vertices map[*types.Func]responsibilityVertex, calls map[*ast.CallExpr]model.CallSource) {
	if recv.Name() == "" || recv.Name() == "_" {
		return
	}
	_, pointer := types.Unalias(recv.Type()).(*types.Pointer)
	t := &receiverUseTracker{
		meta: receiverTrackerMeta{
			root: root, src: src, recv: recv, id: src.Fn.FullName(),
			owner: model.ObjectType(recv.Type()).Origin(), pointer: pointer,
		},
		v: v, vertices: vertices, calls: calls,
		receiverUses: make(map[*ast.Ident]bool), methodSelections: make(map[*ast.SelectorExpr]bool),
		writes: make(map[ast.Expr]bool), guarded: guardedReceiverUpdates(src, recv),
	}
	if !model.StableVariable(src, recv) {
		t.gap(src.Decl, "receiver_reassigned_or_address_taken")
		return
	}
	// 对象标识的其它用途可能跨越直接 selector 的证据边界。
	visitResponsibilityBody(src, t.visitNode)
	for _, ident := range t.receiverIdentifiers {
		if !t.receiverUses[ident] {
			t.gap(ident, "receiver_use_outside_direct_selection")
		}
	}
}

func (t *receiverUseTracker) visitNode(node ast.Node) bool {
	if t.visitWriteOrCapture(node) {
		return true
	}
	switch n := node.(type) {
	case *ast.Ident:
		if t.meta.src.Pkg.TypesInfo.Uses[n] == t.meta.recv {
			t.receiverIdentifiers = append(t.receiverIdentifiers, n)
		}
	case *ast.SelectorExpr:
		t.handleSelector(n)
	case *ast.CallExpr:
		t.handleCall(n)
	}
	return true
}

func (t *receiverUseTracker) visitWriteOrCapture(node ast.Node) bool {
	switch n := node.(type) {
	case *ast.FuncLit:
		ast.Inspect(n.Body, func(child ast.Node) bool {
			if id, ok := child.(*ast.Ident); ok && t.meta.src.Pkg.TypesInfo.Uses[id] == t.meta.recv {
				t.gap(id, "receiver_captured")
			}
			return true
		})
		return true
	case *ast.AssignStmt:
		for _, lhs := range n.Lhs {
			t.recordWrite(lhs)
		}
		return true
	case *ast.IncDecStmt:
		t.recordWrite(n.X)
		return true
	case *ast.UnaryExpr:
		if n.Op == token.AND && updateBase(t.meta.src, n.X) == t.meta.recv {
			t.gap(n, "receiver_field_address_taken")
		}
		return true
	}
	return false
}

func (t *receiverUseTracker) recordWrite(expr ast.Expr) {
	expr = ast.Unparen(expr)
	field, object := model.DirectField(t.meta.src, expr)
	if field != nil && object == t.meta.recv {
		t.writes[expr] = true
	} else if updateBase(t.meta.src, expr) == t.meta.recv {
		t.gap(expr, "indirect_receiver_write")
	}
}

func (t *receiverUseTracker) handleSelector(node *ast.SelectorExpr) {
	info := t.meta.src.Pkg.TypesInfo
	base := model.SelectionBase(node.X)
	if info.Uses[base] != t.meta.recv {
		return
	}
	t.receiverUses[base] = true
	field, _ := model.DirectField(t.meta.src, node)
	if field == nil {
		t.reportNonFieldSelector(node, info.Selections[node])
		return
	}
	field = field.Origin()
	if head, seen := t.v.group.fields[field]; seen {
		t.v.group.sets.join(t.v.index, head)
	} else {
		t.v.group.fields[field] = t.v.index
	}
	use := model.ResponsibilityFieldUse{
		Method: t.meta.id, Field: model.InterfaceField{Owner: model.TypeID(t.meta.owner), Module: t.meta.src.Pkg.PkgPath, Name: field.Name(), At: model.AnchorAt(t.meta.root, t.meta.src.Pkg.Fset, field.Pos())},
		At: t.at(node), Access: t.fieldAccessKind(node),
	}
	if use.Access == "write" {
		if guard := t.guarded[node]; guard != nil {
			where := t.at(guard)
			use.Guard = &where
		}
	}
	t.v.group.uses = append(t.v.group.uses, indexedFieldUse{t.v.index, use})
}

func (t *receiverUseTracker) reportNonFieldSelector(node *ast.SelectorExpr, selection *types.Selection) {
	if selection != nil && selection.Kind() == types.MethodVal && len(selection.Index()) == 1 {
		if !t.methodSelections[node] {
			t.gap(node, "receiver_method_value")
		}
		return
	}
	t.gap(node, "promoted_receiver_selection")
}

func (t *receiverUseTracker) fieldAccessKind(node *ast.SelectorExpr) string {
	if !t.writes[node] {
		return "read"
	}
	if t.meta.pointer {
		return "write"
	}
	return "local_write"
}

func (t *receiverUseTracker) handleCall(node *ast.CallExpr) {
	call, found := t.calls[node]
	if !found {
		return
	}
	if call.Kind == "unresolved" || call.Kind == "interface" || call.Kind == "reflective" {
		t.gap(node, "unresolved_call")
		return
	}
	selector, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	selection := t.meta.src.Pkg.TypesInfo.Selections[selector]
	if selection == nil || len(selection.Index()) != 1 {
		return
	}
	baseID := model.SelectionBase(callSelectionReceiver(selection, selector, node))
	if t.meta.src.Pkg.TypesInfo.Uses[baseID] != t.meta.recv {
		return
	}
	t.methodSelections[selector] = true
	t.receiverUses[baseID] = true
	if target := t.vertices[call.Fn.Origin()]; target.group == t.v.group {
		t.v.link(target, call.Call)
	} else {
		t.gap(node, "receiver_callee_outside_view")
	}
}

func callSelectionReceiver(selection *types.Selection, selector *ast.SelectorExpr, node *ast.CallExpr) ast.Expr {
	switch selection.Kind() {
	case types.MethodVal:
		return selector.X
	case types.MethodExpr:
		if len(node.Args) != 0 {
			return node.Args[0]
		}
	}
	return nil
}

func updateBase(src model.FunctionSource, expr ast.Expr) types.Object {
	for {
		switch e := ast.Unparen(expr).(type) {
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		default:
			return model.IdentObject(src, e)
		}
	}
}

// 简单的参数校验后更新提供比 getter/setter 或无条件计数更强的职责证据。
func guardedReceiverUpdates(src model.FunctionSource, recv *types.Var) map[ast.Expr]ast.Expr {
	out := make(map[ast.Expr]ast.Expr)
	var guards []ast.Expr
	updating := false
	for _, stmt := range src.Decl.Body.List {
		switch stmt := stmt.(type) {
		case *ast.IfStmt:
			guard, ok := extractConstantReturnGuard(src, stmt, updating)
			if !ok {
				return out
			}
			guards = append(guards, guard)
		case *ast.AssignStmt:
			lhs, ok := recordGuardedFieldDelta(src, recv, stmt, guards, out)
			if !ok {
				return out
			}
			updating = lhs != nil || updating
		default:
			return out
		}
	}
	return out
}

func extractConstantReturnGuard(src model.FunctionSource, stmt *ast.IfStmt, updating bool) (ast.Expr, bool) {
	if updating || stmt.Init != nil || stmt.Else != nil || len(stmt.Body.List) != 1 {
		return nil, false
	}
	ret, ok := stmt.Body.List[0].(*ast.ReturnStmt)
	if !ok || slices.ContainsFunc(ret.Results, func(expr ast.Expr) bool {
		return src.Pkg.TypesInfo.Types[expr].Value == nil
	}) {
		return nil, false
	}
	return stmt.Cond, true
}

func recordGuardedFieldDelta(src model.FunctionSource, recv *types.Var, stmt *ast.AssignStmt, guards []ast.Expr, out map[ast.Expr]ast.Expr) (ast.Expr, bool) {
	if len(guards) == 0 || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 ||
		(stmt.Tok != token.ADD_ASSIGN && stmt.Tok != token.SUB_ASSIGN) {
		return nil, false
	}
	lhs := ast.Unparen(stmt.Lhs[0])
	field, object := model.DirectField(src, lhs)
	param := receiverMethodParameter(src, stmt.Rhs[0])
	if object != recv || param == nil {
		return nil, false
	}
	basic := integerBasic(param.Type())
	if basic == nil {
		return lhs, true
	}
	if allGuardsAllowSignedDelta(src, recv, field, param, basic, guards) {
		out[lhs] = guards[len(guards)-1]
	}
	return lhs, true
}

func allGuardsAllowSignedDelta(src model.FunctionSource, recv, field, param *types.Var, basic *types.Basic, guards []ast.Expr) bool {
	// 用具体非零值检验所有提前返回条件。字段比较使用同一个初始字段值。
	for _, delta := range []int64{1, -1} {
		if delta < 0 && basic.Info()&types.IsUnsigned != 0 {
			continue
		}
		value := constant.MakeInt64(delta)
		if !slices.ContainsFunc(guards, func(guard ast.Expr) bool {
			rejects, known := guardComparison(src, recv, field, param, guard, value)
			return !known || rejects
		}) {
			return true
		}
	}
	return false
}

func receiverMethodParameter(src model.FunctionSource, expr ast.Expr) *types.Var {
	object := model.IdentObject(src, expr)
	params := src.Fn.Signature().Params()
	for param := range params.Variables() {
		if param == object {
			return param
		}
	}
	return nil
}

func integerBasic(typ types.Type) *types.Basic {
	basic, ok := typ.Underlying().(*types.Basic)
	if ok && basic.Info()&types.IsInteger != 0 {
		return basic
	}
	return nil
}

func guardComparison(src model.FunctionSource, recv, field, param *types.Var, expr ast.Expr, delta constant.Value) (bool, bool) {
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return false, false
	}
	if binary.Op == token.LAND || binary.Op == token.LOR {
		left, leftKnown := guardComparison(src, recv, field, param, binary.X, delta)
		right, rightKnown := guardComparison(src, recv, field, param, binary.Y, delta)
		if binary.Op == token.LAND {
			return left && right, leftKnown && rightKnown
		}
		return left || right, leftKnown && rightKnown
	}
	return evalRelationalGuard(src, recv, field, param, binary, delta)
}

func evalRelationalGuard(src model.FunctionSource, recv, field, param *types.Var, binary *ast.BinaryExpr, delta constant.Value) (bool, bool) {
	switch binary.Op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		if model.IdentObject(src, binary.X) == param {
			if right := guardOtherOperand(src, recv, field, binary.Y, delta); right != nil {
				return constant.Compare(delta, binary.Op, right), true
			}
		}
		if model.IdentObject(src, binary.Y) == param {
			if left := guardOtherOperand(src, recv, field, binary.X, delta); left != nil {
				return constant.Compare(left, binary.Op, delta), true
			}
		}
	}
	return false, false
}

func guardOtherOperand(src model.FunctionSource, recv, field *types.Var, expr ast.Expr, delta constant.Value) constant.Value {
	if value := src.Pkg.TypesInfo.Types[expr].Value; value != nil && value.Kind() == constant.Int {
		return value
	}
	selected, object := model.DirectField(src, expr)
	if object == recv && selected == field {
		return delta
	}
	return nil
}

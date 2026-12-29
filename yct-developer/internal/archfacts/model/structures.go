package model

import (
	"go/ast"
	"go/types"
	"slices"
	"sort"
	"strings"
)

type MethodUse struct {
	Method string `json:"method"`
	At     Anchor `json:"at"`
}

type InterfaceUse struct {
	Interface       string      `json:"interface"`
	Consumer        string      `json:"consumer"`
	Declaration     Anchor      `json:"declaration"`
	Declared        []string    `json:"declared_methods"`
	Used            []MethodUse `json:"used_methods"`
	ObservedMethods []string    `json:"observed_method_names"`
	Coverage        string      `json:"coverage"`
}

type EnumCase struct {
	Value string `json:"value"`
	At    Anchor `json:"at"`
}

type Dispatch struct {
	Type     string     `json:"type"`
	Function string     `json:"function"`
	At       Anchor     `json:"at"`
	Cases    []EnumCase `json:"cases"`
	Form     string     `json:"form"`
}

type Guard struct {
	At    Anchor `json:"at"`
	Truth bool   `json:"truth"`
}

type Transition struct {
	Function   string    `json:"function"`
	ObjectType string    `json:"object_type"`
	Field      string    `json:"field"`
	StateType  string    `json:"state_type"`
	From       *EnumCase `json:"from,omitempty"`
	Event      *EnumCase `json:"event,omitempty"`
	Guards     []Guard   `json:"guards,omitempty"`
	WriteAt    *Anchor   `json:"write_at,omitempty"`
	To         *EnumCase `json:"to,omitempty"`
}

type StateWrite struct {
	Routing Transition `json:"routing"`
	Edge    Call       `json:"edge"`
	Write   Transition `json:"write"`
}

type StateAssignment struct {
	Transition
	FieldVar  *types.Var
	ObjectVar *types.Var
}

func OrderedFunctions(functions map[string]FunctionSource) []FunctionSource {
	names := make([]string, 0, len(functions))
	for name := range functions {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]FunctionSource, 0, len(names))
	for _, name := range names {
		out = append(out, functions[name])
	}
	return out
}

func (g *Go) CollectStructures(root string, calls []CallSource, functions map[string]FunctionSource, declarations map[*types.TypeName]Anchor) map[string][]StateAssignment {
	g.EnumValues = enumValues(root, functions)
	g.Interfaces = interfaceUses(calls, declarations)
	ordered := OrderedFunctions(functions)
	writes := make(map[string][]StateAssignment, len(ordered))
	for _, src := range ordered {
		dispatch, assignments := stateFacts(root, src)
		g.Dispatch = append(g.Dispatch, dispatch...)
		writes[src.Fn.FullName()] = assignments
		for _, write := range assignments {
			if write.From != nil {
				g.Transitions = append(g.Transitions, write.Transition)
			}
		}
		g.Protocols = append(g.Protocols, protocolFacts(root, src)...)
	}
	g.StateWrites = crossPackageWrites(calls, writes, stateRoutes(root, calls), functions)
	return writes
}

func enumValues(root string, functions map[string]FunctionSource) map[string][]EnumCase {
	out := make(map[string][]EnumCase)
	seen := make(map[string]map[string]bool)
	for _, src := range OrderedFunctions(functions) {
		collectFunctionPackageEnums(root, src, out, seen)
	}
	for key := range out {
		slices.SortFunc(out[key], func(a, b EnumCase) int { return strings.Compare(a.Value, b.Value) })
	}
	return out
}

func collectFunctionPackageEnums(root string, src FunctionSource, out map[string][]EnumCase, seen map[string]map[string]bool) {
	if src.Pkg.Types == nil || src.Pkg.Fset == nil {
		return
	}
	for _, name := range src.Pkg.Types.Scope().Names() {
		obj, ok := src.Pkg.Types.Scope().Lookup(name).(*types.Const)
		if !ok {
			continue
		}
		named := EnumType(obj.Type())
		if named == nil || named.Obj().Pkg() != src.Pkg.Types {
			continue
		}
		key := TypeID(named)
		if seen[key] == nil {
			seen[key] = make(map[string]bool)
		}
		if seen[key][obj.Name()] {
			continue
		}
		seen[key][obj.Name()] = true
		out[key] = append(out[key], EnumCase{Value: obj.Pkg().Path() + "." + obj.Name(), At: AnchorAt(root, src.Pkg.Fset, obj.Pos())})
	}
}

func interfaceUses(calls []CallSource, declarations map[*types.TypeName]Anchor) []InterfaceUse {
	uses := make(map[string]int)
	var out []InterfaceUse
	for _, call := range calls {
		named := interfaceCallNamedType(call)
		if named == nil {
			continue
		}
		decl, ok := declarations[named.Obj()]
		if !ok {
			continue
		}
		key := call.From + "|" + call.Interface
		i, found := uses[key]
		if !found {
			iface, ok := named.Underlying().(*types.Interface)
			if !ok {
				continue
			}
			i = len(out)
			uses[key] = i
			out = append(out, InterfaceUse{
				Interface: call.Interface, Consumer: call.From, Declaration: decl,
				Declared: declaredInterfaceMethods(iface), Coverage: "observed_direct_uses",
			})
		}
		out[i].Used = append(out[i].Used, MethodUse{call.Fn.Name(), call.At})
	}
	for i := range out {
		methods := make(map[string]bool)
		for _, use := range out[i].Used {
			methods[use.Method] = true
		}
		for name := range methods {
			out[i].ObservedMethods = append(out[i].ObservedMethods, name)
		}
		sort.Strings(out[i].ObservedMethods)
	}
	return out
}

func EnumType(t types.Type) *types.Named {
	if t == nil {
		return nil
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return nil
	}
	basic, ok := named.Underlying().(*types.Basic)
	if !ok || basic.Info()&(types.IsInteger|types.IsString) == 0 {
		return nil
	}
	return named
}

func EnumCaseValue(root string, src FunctionSource, expr ast.Expr, typ *types.Named) *EnumCase {
	id := CallableIdent(expr)
	if typ == nil || id == nil {
		return nil
	}
	value, ok := src.Pkg.TypesInfo.Uses[id].(*types.Const)
	if !ok || !types.Identical(value.Type(), typ) {
		return nil
	}
	return &EnumCase{value.Pkg().Path() + "." + value.Name(), AnchorAt(root, src.Pkg.Fset, expr.Pos())}
}

func DirectStateField(src FunctionSource, expr ast.Expr) (*types.Var, *types.Var) {
	selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return nil, nil
	}
	if _, ok := ast.Unparen(selector.X).(*ast.Ident); !ok {
		return nil, nil
	}
	field, object := DirectField(src, expr)
	if object == nil {
		return nil, nil
	}
	ptr, ok := types.Unalias(object.Type()).(*types.Pointer)
	if !ok || NamedType(ptr.Elem()) == nil {
		return nil, nil
	}
	return field, object
}

func DirectField(src FunctionSource, expr ast.Expr) (*types.Var, *types.Var) {
	selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return nil, nil
	}
	sel := src.Pkg.TypesInfo.Selections[selector]
	if sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 {
		return nil, nil
	}
	object, _ := src.Pkg.TypesInfo.Uses[SelectionBase(selector.X)].(*types.Var)
	field, _ := sel.Obj().(*types.Var)
	if object == nil || field == nil {
		return nil, nil
	}
	return field, object
}

func interfaceCallNamedType(call CallSource) *types.Named {
	if call.Kind != "interface" || call.Fn == nil || call.Source.Pkg == nil || call.Source.Pkg.TypesInfo == nil {
		return nil
	}
	if call.Param >= 0 {
		param := call.Source.Fn.Signature().Params().At(call.Param)
		named, _ := types.Unalias(param.Type()).(*types.Named)
		return named
	}
	selector, ok := ast.Unparen(call.Expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if sel := call.Source.Pkg.TypesInfo.Selections[selector]; sel != nil && types.IsInterface(sel.Recv()) {
		named, _ := types.Unalias(sel.Recv()).(*types.Named)
		return named
	}
	return nil
}

func declaredInterfaceMethods(iface *types.Interface) []string {
	methods := make([]string, 0, iface.NumMethods())
	for n := 0; n < iface.NumMethods(); n++ {
		methods = append(methods, iface.Method(n).Name())
	}
	return methods
}

func SelectionBase(expr ast.Expr) *ast.Ident {
	expr = ast.Unparen(expr)
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = ast.Unparen(star.X)
	}
	id, _ := expr.(*ast.Ident)
	return id
}

func stateFacts(root string, src FunctionSource) ([]Dispatch, []StateAssignment) {
	var dispatches []Dispatch
	var writes []StateAssignment
	info := src.Pkg.TypesInfo
	ast.PreorderStack(src.Decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.SwitchStmt:
			if d, ok := switchDispatchFact(root, src, info, n); ok {
				dispatches = append(dispatches, d)
			}
		case *ast.AssignStmt:
			writes = append(writes, assignStateTransitions(root, src, info, stack, n)...)
		}
		return true
	})
	return dispatches, writes
}

package model

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
)

func ClassifySpecialCallKind(callee *types.Func, pkgPath, current string) string {
	if concreteIO(callee) {
		return "concrete_io"
	}
	if pkgPath == "reflect" && (callee.Name() == "Call" || callee.Name() == "CallSlice" || callee.Name() == "MakeFunc") {
		return "reflective"
	}
	return current
}

func IsBuiltinCall(info *types.Info, fun ast.Expr) bool {
	id, ok := ast.Unparen(fun).(*ast.Ident)
	if !ok {
		return false
	}
	_, builtin := info.Uses[id].(*types.Builtin)
	return builtin
}

func EnclosingCallGuard(root string, src FunctionSource, stack []ast.Node) (ast.Expr, *Anchor) {
	for i := len(stack) - 1; i >= 0; i-- {
		if condition, ok := stack[i].(*ast.IfStmt); ok && i+1 < len(stack) &&
			(stack[i+1] == condition.Body || stack[i+1] == condition.Else) {
			at := AnchorAt(root, src.Pkg.Fset, condition.Cond.Pos())
			return condition.Cond, &at
		}
	}
	return nil, nil
}

func CalledFunction(info *types.Info, fun ast.Expr) *types.Func {
	fun = ast.Unparen(fun)
	switch e := fun.(type) {
	case *ast.IndexExpr:
		if id := CallableIdent(e.X); id != nil && info.Instances[id].Type != nil {
			fun = ast.Unparen(e.X)
		}
	case *ast.IndexListExpr:
		if id := CallableIdent(e.X); id != nil && info.Instances[id].Type != nil {
			fun = ast.Unparen(e.X)
		}
	}
	id := CallableIdent(fun)
	if id == nil {
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	return fn
}

func CallableIdent(expr ast.Expr) *ast.Ident {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return e
	case *ast.SelectorExpr:
		return e.Sel
	}
	return nil
}

func TypeID(t types.Type) string {
	return types.TypeString(t, func(p *types.Package) string { return p.Path() })
}

func SemanticTypeID(root string, fset *token.FileSet, t types.Type) string {
	id := TypeID(t)
	named := ObjectType(t)
	if named == nil {
		return id
	}
	decl := named.Obj()
	if decl.Pkg() == nil || decl.Parent() == decl.Pkg().Scope() {
		return id
	}
	at := AnchorAt(root, fset, decl.Pos())
	return id + "@" + at.File + ":" + strconv.Itoa(at.Line) + ":" + strconv.Itoa(at.Column)
}

func concreteIO(fn *types.Func) bool {
	if fn.Signature().Recv() != nil {
		return slices.Contains([]string{
			"(*os.File).Write", "(*os.File).Read", "(*net/http.Client).Do",
			"(*database/sql.DB).Exec", "(*database/sql.DB).ExecContext",
			"(*database/sql.DB).Query", "(*database/sql.DB).QueryContext",
			"(*os/exec.Cmd).Run", "(*os/exec.Cmd).Start",
		}, fn.FullName())
	}
	switch fn.Pkg().Path() {
	case "os":
		return slices.Contains([]string{"ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Rename", "Remove", "RemoveAll", "Mkdir", "MkdirAll"}, fn.Name())
	case "net":
		return slices.Contains([]string{"Dial", "DialTimeout", "Listen"}, fn.Name())
	case "net/http":
		return slices.Contains([]string{"Get", "Post", "PostForm", "ListenAndServe"}, fn.Name())
	}
	return false
}

func StableVariable(src FunctionSource, variable *types.Var) bool {
	info := src.Pkg.TypesInfo
	stable := true
	check := func(expr ast.Expr) {
		if id, ok := ast.Unparen(expr).(*ast.Ident); ok && info.Uses[id] == variable {
			stable = false
		}
	}
	ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
		switch e := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range e.Lhs {
				check(lhs)
			}
		case *ast.RangeStmt:
			if e.Key != nil {
				check(e.Key)
			}
			if e.Value != nil {
				check(e.Value)
			}
		case *ast.UnaryExpr:
			if e.Op == token.AND {
				check(e.X)
			}
		}
		return stable
	})
	return stable
}

func Bindings(calls []CallSource, functions map[string]FunctionSource) []Binding {
	dispatches := make(map[string][]CallSource)
	for _, call := range calls {
		if call.Kind == "interface" && call.Param >= 0 {
			dispatches[call.From] = append(dispatches[call.From], call)
		}
	}
	var out []Binding
	for _, assembly := range calls {
		if assembly.Kind != "direct" || assembly.Fn.Signature().Variadic() ||
			len(assembly.Expr.Args) != assembly.Fn.Signature().Params().Len() {
			continue
		}
		out = appendAssemblyBindings(out, assembly, dispatches[assembly.To], functions)
	}
	return out
}

func appendAssemblyBindings(out []Binding, assembly CallSource, dispatches []CallSource, functions map[string]FunctionSource) []Binding {
	for _, dispatch := range dispatches {
		if b, ok := resolveDispatchBinding(assembly, dispatch, functions); ok {
			out = append(out, b)
		}
	}
	return out
}

func resolveDispatchBinding(assembly, dispatch CallSource, functions map[string]FunctionSource) (Binding, bool) {
	parameter := assembly.Fn.Signature().Params().At(dispatch.Param)
	if named, ok := types.Unalias(parameter.Type()).(*types.Named); ok && named.Obj().Pkg() != dispatch.Source.Pkg.Types {
		return Binding{}, false
	}
	iface, ok := parameter.Type().Underlying().(*types.Interface)
	if !ok {
		return Binding{}, false
	}
	concrete := assembly.Source.Pkg.TypesInfo.TypeOf(assembly.Expr.Args[dispatch.Param])
	if concrete == nil || types.IsInterface(concrete) || !types.Implements(concrete, iface) {
		return Binding{}, false
	}
	obj, index, _ := types.LookupFieldOrMethod(concrete, false, dispatch.Fn.Pkg(), dispatch.Fn.Name())
	method, ok := obj.(*types.Func)
	if !ok || len(index) != 1 {
		return Binding{}, false
	}
	implementation, ok := functions[method.Origin().FullName()]
	if !ok || strings.HasPrefix(dispatch.Interface, "*") {
		return Binding{}, false
	}
	return Binding{dispatch.Call, assembly.Call, implementation.Fn.FullName(), implementation.At}, true
}

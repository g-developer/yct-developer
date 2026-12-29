package sql

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"
)

type typesInfoAlias = types.Info

type FoldedSQLVar struct {
	val       string
	startLine int
	endLine   int
	valid     bool
	emitted   bool
}

type FileSQLBindings struct {
	ByObj  map[types.Object]FoldedSQLVar
	ByName map[string]FoldedSQLVar
}

func identTypesObject(info *types.Info, id *ast.Ident) types.Object {
	if info == nil || id == nil {
		return nil
	}
	if obj := info.Defs[id]; obj != nil {
		return obj
	}
	return info.Uses[id]
}

func isStringTypesType(t types.Type) bool {
	if t == nil {
		return false
	}
	basic, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

func isStringTypesObject(obj types.Object) bool {
	return obj != nil && isStringTypesType(obj.Type())
}

func isContextTypesType(t types.Type) bool {
	if t == nil {
		return false
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "context" && obj.Name() == "Context"
}

func sqlCallHasContextArg(call *ast.CallExpr, info *types.Info) bool {
	if call == nil || len(call.Args) == 0 {
		return false
	}
	if info != nil {
		if isContextTypesType(info.TypeOf(call.Args[0])) {
			return true
		}
		if funType := info.TypeOf(call.Fun); funType != nil {
			if sig, ok := types.Unalias(funType).(*types.Signature); ok && sig != nil && sig.Params().Len() > 0 {
				if isContextTypesType(sig.Params().At(0).Type()) {
					return true
				}
			}
		}
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		return strings.HasSuffix(sel.Sel.Name, "Context")
	}
	return false
}

func SQLCallQueryArg(call *ast.CallExpr, info *types.Info) (ast.Expr, bool) {
	if call == nil || len(call.Args) == 0 {
		return nil, false
	}
	if sqlCallHasContextArg(call, info) {
		if len(call.Args) < 2 {
			return nil, false
		}
		return call.Args[1], true
	}
	return call.Args[0], true
}

func isPipelineSQLMethodName(name string) bool {
	switch name {
	case "Exec", "ExecContext", "Query", "QueryContext", "QueryRow", "QueryRowContext":
		return true
	}
	return false
}

func isPipelineSQLCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && isPipelineSQLMethodName(sel.Sel.Name)
}

func CollectGoFileSQLBindings(pf *ast.File, info *types.Info, fset *token.FileSet) FileSQLBindings {
	bindings := FileSQLBindings{
		ByObj:  make(map[types.Object]FoldedSQLVar),
		ByName: make(map[string]FoldedSQLVar),
	}
	if pf == nil {
		return bindings
	}
	for _, decl := range pf.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name == nil || name.Name == "_" || i >= len(vs.Values) {
					continue
				}
				raw, okEval := EvalGoSQLStringExpr(vs.Values[i], info, bindings, nil)
				if !okEval {
					continue
				}
				entry := FoldedSQLVar{
					val:       raw,
					startLine: fset.PositionFor(vs.Pos(), false).Line,
					endLine:   fset.PositionFor(vs.End(), false).Line,
					valid:     true,
				}
				if obj := identTypesObject(info, name); obj != nil {
					bindings.ByObj[obj] = entry
				} else if info == nil {
					bindings.ByName[name.Name] = entry
				}
			}
		}
	}
	return bindings
}

func EvalGoSQLStringExpr(expr ast.Expr, info *types.Info, pkg FileSQLBindings, locals map[types.Object]FoldedSQLVar) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		raw, err := strconv.Unquote(x.Value)
		return raw, err == nil
	case *ast.Ident:
		if info != nil {
			obj := identTypesObject(info, x)
			if obj == nil {
				return "", false
			}
			if locals != nil {
				if st, ok := locals[obj]; ok {
					return st.val, st.valid
				}
			}
			if st, ok := pkg.ByObj[obj]; ok {
				return st.val, st.valid
			}
			return "", false
		}
		if x.Obj == nil || x.Obj.Kind == ast.Con {
			st, ok := pkg.ByName[x.Name]
			return st.val, ok && st.valid
		}
		return "", false
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		left, okL := EvalGoSQLStringExpr(x.X, info, pkg, locals)
		right, okR := EvalGoSQLStringExpr(x.Y, info, pkg, locals)
		if okL && okR {
			return left + right, true
		}
	}
	return "", false
}

func cloneFoldedSQLVars(src map[types.Object]FoldedSQLVar) map[types.Object]FoldedSQLVar {
	dst := make(map[types.Object]FoldedSQLVar, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func collectMutatedObjects(node ast.Node, info *types.Info) map[types.Object]bool {
	mutated := make(map[types.Object]bool)
	if node == nil || info == nil {
		return mutated
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				id, ok := ast.Unparen(lhs).(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if x.Tok == token.DEFINE {
					if obj := info.Uses[id]; obj != nil {
						mutated[obj] = true
					}
					continue
				}
				if obj := identTypesObject(info, id); obj != nil {
					mutated[obj] = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := ast.Unparen(x.X).(*ast.Ident); ok && id.Name != "_" {
				if obj := identTypesObject(info, id); obj != nil {
					mutated[obj] = true
				}
			}
		}
		return true
	})
	return mutated
}

func blockContainsGoto(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if br, ok := n.(*ast.BranchStmt); ok && br.Tok == token.GOTO {
			found = true
			return false
		}
		return true
	})
	return found
}

package runtime

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

// 第二个返回值表示变量通过无初始值的 var 声明取得零值。
func poolInitializer(src model.FunctionSource, obj *types.Var, before token.Pos) (ast.Expr, bool) {
	info := src.Pkg.TypesInfo
	for _, stmt := range src.Decl.Body.List {
		if stmt.End() > before {
			break
		}
		if expr, zero, found := stmtPoolInitializer(info, stmt, obj); found {
			return expr, zero
		}
	}
	return nil, false
}

func stmtPoolInitializer(info *types.Info, stmt ast.Stmt, obj *types.Var) (ast.Expr, bool, bool) {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		if s.Tok == token.DEFINE && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
			if id, ok := s.Lhs[0].(*ast.Ident); ok && info.Defs[id] == obj {
				return ast.Unparen(s.Rhs[0]), false, true
			}
		}
	case *ast.DeclStmt:
		return declPoolInitializer(info, s, obj)
	}
	return nil, false, false
}

func declPoolInitializer(info *types.Info, s *ast.DeclStmt, obj *types.Var) (ast.Expr, bool, bool) {
	group, ok := s.Decl.(*ast.GenDecl)
	if !ok || group.Tok != token.VAR {
		return nil, false, false
	}
	for _, spec := range group.Specs {
		vs, okSpec := spec.(*ast.ValueSpec)
		if !okSpec {
			continue
		}
		if expr, zero, found := valueSpecPoolInitializer(info, vs, obj); found {
			return expr, zero, true
		}
	}
	return nil, false, false
}

func valueSpecPoolInitializer(info *types.Info, v *ast.ValueSpec, obj *types.Var) (ast.Expr, bool, bool) {
	for _, name := range v.Names {
		if info.Defs[name] != obj {
			continue
		}
		if len(v.Values) == 0 {
			return nil, true, true
		}
		if len(v.Names) == 1 && len(v.Values) == 1 {
			return ast.Unparen(v.Values[0]), false, true
		}
	}
	return nil, false, false
}

type poolLiteralValue struct {
	expr    ast.Expr
	integer int64
}

func poolLiteralValues(src model.FunctionSource, want types.Type) (map[*types.Var]poolLiteralValue, bool) {
	structure, literal, ok := poolReturnCompositeLit(src, want)
	if !ok {
		return nil, false
	}
	info := src.Pkg.TypesInfo
	values := make(map[*types.Var]poolLiteralValue, len(literal.Elts))
	for i, expr := range literal.Elts {
		field, valExpr := poolLiteralField(info, structure, i, expr)
		n, ok := poolLiteralInt64(info, valExpr)
		if field == nil || !ok {
			return nil, false
		}
		values[field] = poolLiteralValue{valExpr, n}
	}
	return values, true
}

func poolReturnCompositeLit(src model.FunctionSource, want types.Type) (*types.Struct, *ast.CompositeLit, bool) {
	named := model.NamedType(want)
	if named == nil || len(src.Decl.Body.List) != 1 || src.Fn.Signature().Results().Len() != 1 ||
		!types.Identical(src.Fn.Signature().Results().At(0).Type(), want) {
		return nil, nil, false
	}
	structure, ok := named.Underlying().(*types.Struct)
	ret, returns := src.Decl.Body.List[0].(*ast.ReturnStmt)
	if !ok || !returns || len(ret.Results) != 1 {
		return nil, nil, false
	}
	literal, ok := ast.Unparen(ret.Results[0]).(*ast.CompositeLit)
	if !ok || !types.Identical(src.Pkg.TypesInfo.TypeOf(literal), want) {
		return nil, nil, false
	}
	return structure, literal, true
}

func poolLiteralField(info *types.Info, structure *types.Struct, index int, expr ast.Expr) (*types.Var, ast.Expr) {
	if kv, ok := expr.(*ast.KeyValueExpr); ok {
		id, _ := kv.Key.(*ast.Ident)
		field, _ := info.Uses[id].(*types.Var)
		return field, kv.Value
	}
	if index < structure.NumFields() {
		return structure.Field(index), expr
	}
	return nil, expr
}

func poolLiteralInt64(info *types.Info, expr ast.Expr) (int64, bool) {
	value := info.Types[expr].Value
	if value == nil || value.Kind() != constant.Int {
		return 0, false
	}
	return constant.Int64Val(value)
}

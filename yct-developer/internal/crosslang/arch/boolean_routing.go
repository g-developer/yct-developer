package arch

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"sort"
	"strings"
)

type optionGroup struct {
	symbol   string
	line     int
	declared map[string]bool
	used     map[string]bool
	combined bool
}

func booleanGroup(symbol string, line int, fields *ast.FieldList) *optionGroup {
	if fields == nil {
		return nil
	}
	opts := &optionGroup{symbol: symbol, line: line, declared: map[string]bool{}, used: map[string]bool{}}
	for _, field := range fields.List {
		if protocol.GoExprIdent(field.Type) != "bool" {
			continue
		}
		for _, name := range field.Names {
			opts.declared[name.Name] = true
		}
	}
	if len(opts.declared) < 3 {
		return nil
	}
	return opts
}

func collectStructBooleanGroups(file *ast.File, fset *token.FileSet) (map[string]*optionGroup, []*optionGroup) {
	types := map[string]*optionGroup{}
	var groups []*optionGroup
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			if group := booleanGroup(ts.Name.Name, fset.Position(ts.Pos()).Line, st.Fields); group != nil {
				types[ts.Name.Name] = group
				groups = append(groups, group)
			}
		}
	}
	return types, groups
}

func inspectFuncBooleanUsage(fn *ast.FuncDecl, params *optionGroup, types map[string]*optionGroup) {
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch branch := n.(type) {
		case *ast.IfStmt:
			markBooleanCondition(branch.Cond, params, types)
		case *ast.AssignStmt:
			if len(branch.Lhs) == 1 && len(branch.Rhs) == 1 {
				markBooleanCondition(branch, params, types)
			}
		case *ast.CaseClause:
			for _, expr := range branch.List {
				markBooleanCondition(expr, params, types)
			}
		}
		return true
	})
}

func buildBooleanRoutingSignal(group *optionGroup, add architectureFinding) protocol.HighLevelSignal {
	names := make([]string, 0, len(group.used))
	for name := range group.used {
		names = append(names, name)
	}
	sort.Strings(names)
	detail := group.symbol + " branches on interacting boolean options (" + strings.Join(names, ", ") + ")"
	return add(protocol.SigArchBooleanOptions, group.symbol, group.line, group.line,
		detail,
		"Make valid execution modes explicit and centralize their selection.")
}

// 同名字段只有绑定到同一个声明才可合并，普通数据搬运和独立开关不构成组合路由。
func booleanRouting(file *ast.File, fset *token.FileSet, add architectureFinding) []protocol.HighLevelSignal {
	types, groups := collectStructBooleanGroups(file, fset)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		params := booleanGroup(protocol.GoFuncQualifiedName(fn), fset.Position(fn.Pos()).Line, fn.Type.Params)
		if params != nil {
			groups = append(groups, params)
		}
		if params != nil || len(types) > 0 {
			inspectFuncBooleanUsage(fn, params, types)
		}
	}
	var out []protocol.HighLevelSignal
	for _, group := range groups {
		if len(group.used) >= 3 && group.combined {
			out = append(out, buildBooleanRoutingSignal(group, add))
		}
	}
	return out
}

func resolveBooleanOption(n ast.Node, params *optionGroup, groups map[string]*optionGroup) (*optionGroup, string, bool) {
	switch v := n.(type) {
	case *ast.SelectorExpr:
		id, ok := v.X.(*ast.Ident)
		if !ok || id.Obj == nil {
			return nil, "", false
		}
		if field, ok := id.Obj.Decl.(*ast.Field); ok {
			return groups[protocol.GoExprIdent(field.Type)], v.Sel.Name, false
		}
		return nil, v.Sel.Name, false
	case *ast.Ident:
		if v.Obj == nil {
			return nil, "", false
		}
		if _, ok := v.Obj.Decl.(*ast.Field); ok {
			return params, v.Name, false
		}
		return nil, v.Name, false
	case *ast.CallExpr:
		return nil, "", false
	default:
		return nil, "", true
	}
}

func markBooleanCondition(expr ast.Node, params *optionGroup, groups map[string]*optionGroup) {
	seen := map[*optionGroup]string{}
	_, assignment := expr.(*ast.AssignStmt)
	ast.Inspect(expr, func(n ast.Node) bool {
		group, name, recurse := resolveBooleanOption(n, params, groups)
		if recurse {
			return true
		}
		if group != nil && group.declared[name] {
			if !assignment {
				group.used[name] = true
			}
			if prior := seen[group]; prior != "" && prior != name {
				group.combined = true
			}
			seen[group] = name
		}
		return false
	})
}

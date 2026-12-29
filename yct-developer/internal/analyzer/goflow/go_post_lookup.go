package goflow

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// IsNoRowsOnly reports whether cond checks solely for sql/pgx ErrNoRows.
func IsNoRowsOnly(cond ast.Expr) bool {
	isNoRows := func(e ast.Expr) bool {
		return strings.HasSuffix(astcore.ExprName(ast.Unparen(e)), ".ErrNoRows")
	}
	switch x := ast.Unparen(cond).(type) {
	case *ast.CallExpr:
		return astcore.ExprName(x.Fun) == "errors.Is" && len(x.Args) == 2 && isNoRows(x.Args[1])
	case *ast.BinaryExpr:
		return x.Op == token.EQL && (isNoRows(x.X) || isNoRows(x.Y))
	}
	return false
}

func flattenResultFields(results *ast.FieldList) ([]*ast.Field, []*ast.Ident) {
	var fields []*ast.Field
	var names []*ast.Ident
	for _, field := range results.List {
		if len(field.Names) == 0 {
			fields, names = append(fields, field), append(names, nil)
			continue
		}
		for _, name := range field.Names {
			fields, names = append(fields, field), append(names, name)
		}
	}
	return fields, names
}

// ReturnsNotFound reports whether branch returns a (..., false, nil) not-found tuple.
func ReturnsNotFound(fn *ast.FuncDecl, branch *ast.BlockStmt) bool {
	if fn.Type.Results == nil || branch == nil || len(branch.List) == 0 {
		return false
	}
	fields, names := flattenResultFields(fn.Type.Results)
	n := len(fields)
	if !hasNotFoundResultTuple(fields, names, n) {
		return false
	}
	ret, ok := branch.List[len(branch.List)-1].(*ast.ReturnStmt)
	return ok && len(ret.Results) == n && astcore.ExprName(ret.Results[n-2]) == "false" && astcore.IsNilIdent(ret.Results[n-1])
}

func hasNotFoundResultTuple(fields []*ast.Field, names []*ast.Ident, n int) bool {
	if n < 3 || astcore.ExprName(fields[n-2].Type) != "bool" || astcore.ExprName(fields[n-1].Type) != "error" {
		return false
	}
	name := names[n-2]
	return name == nil || name.Name == "found" || name.Name == "ok" || name.Name == "exists"
}

// Recognize positional INSERT/VALUES bindings for the direct write/read-back pattern only.
const conflictRelationPart = `(?:[a-z_][a-z0-9_]*|"[a-z_][a-z0-9_]*")`

var conflictInsertValues = regexp.MustCompile(`(?is)^\s*insert\s+into\s+(` + conflictRelationPart + `(?:\.` + conflictRelationPart + `)*)\s*\(([^()]*)\)\s*values\s*\(([^()]*)\)\s*on\s+conflict(?:\s*\(([^()]*)\))?\s+do\s+nothing\s*;?\s*$`)

var conflictPlaceholder = regexp.MustCompile(`^\$([1-9][0-9]*)(?:::[a-zA-Z_][a-zA-Z0-9_.]*(?:\[\])?)?$`)
var conflictSQLConstant = regexp.MustCompile(`(?is)^(?:null|true|false|[-+]?[0-9]+(?:\.[0-9]+)?|'(?:[^']|'')*')(?:::[a-z_][a-z0-9_.]*)?$`)
var conflictColumn = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func conflictColumnName(raw string) string {
	name := strings.TrimSpace(raw)
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		return name[1 : len(name)-1]
	}
	return strings.ToLower(name)
}

type conflictInsertBindCtx struct {
	conflictKey string
	args        []ast.Expr
	seen        map[string]bool
	key         ast.Expr
	payload     map[string]ast.Expr
}

func conflictInsertBindings(sql string, args []ast.Expr) (ast.Expr, map[string]ast.Expr) {
	parts := conflictInsertValues.FindStringSubmatch(astcore.UnquoteGoStringLit(sql))
	if parts == nil || strings.Contains(parts[4], ",") {
		return nil, nil
	}
	columns, values := strings.Split(parts[2], ","), strings.Split(parts[3], ",")
	if len(columns) != len(values) {
		return nil, nil
	}
	conflictKey := "idempotency_key"
	if parts[4] != "" {
		conflictKey = conflictColumnName(parts[4])
	}
	ctx := &conflictInsertBindCtx{
		conflictKey: conflictKey,
		args:        args,
		seen:        make(map[string]bool, len(values)),
		payload:     make(map[string]ast.Expr),
	}
	for i, raw := range values {
		if !bindConflictInsertCol(conflictColumnName(columns[i]), strings.TrimSpace(raw), ctx) {
			return nil, nil
		}
	}
	return ctx.key, ctx.payload
}

func bindConflictInsertCol(col, placeholder string, ctx *conflictInsertBindCtx) bool {
	if !conflictColumn.MatchString(col) || ctx.seen[col] {
		return false
	}
	ctx.seen[col] = true
	arg, isConst, ok := resolveInsertPlaceholderArg(placeholder, ctx.args)
	if !ok {
		return false
	}
	if isConst {
		return true
	}
	if col == ctx.conflictKey {
		ctx.key = arg
	} else if !conflictGoConstant(arg) {
		ctx.payload[col] = arg
	}
	return true
}

func resolveInsertPlaceholderArg(placeholder string, args []ast.Expr) (arg ast.Expr, isConst, ok bool) {
	binding := conflictPlaceholder.FindStringSubmatch(placeholder)
	if binding == nil {
		return nil, true, conflictSQLConstant.MatchString(placeholder)
	}
	pos, err := strconv.Atoi(binding[1])
	if err != nil || pos <= 0 || pos > len(args) {
		return nil, false, false
	}
	return args[pos-1], false, true
}

func sameGuardValue(a, b ast.Expr) bool {
	switch x := ast.Unparen(a).(type) {
	case *ast.Ident:
		y, ok := ast.Unparen(b).(*ast.Ident)
		return ok && x.Name == y.Name && x.Obj == y.Obj
	case *ast.SelectorExpr:
		y, ok := ast.Unparen(b).(*ast.SelectorExpr)
		return ok && x.Sel.Name == y.Sel.Name && sameGuardValue(x.X, y.X)
	case *ast.BasicLit:
		y, ok := ast.Unparen(b).(*ast.BasicLit)
		return ok && x.Kind == y.Kind && x.Value == y.Value
	}
	return false
}

func guardAssignment(stmt ast.Stmt) (*ast.AssignStmt, *ast.CallExpr) {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 2 {
		return nil, nil
	}
	call, _ := ast.Unparen(as.Rhs[0]).(*ast.CallExpr)
	return as, call
}

func guardReturnsError(stmt ast.Stmt, checked ast.Expr, inline bool) bool {
	branch, ok := stmt.(*ast.IfStmt)
	if !ok || (branch.Init != nil) != inline || branch.Else != nil || len(branch.Body.List) != 1 {
		return false
	}
	cond, ok := ast.Unparen(branch.Cond).(*ast.BinaryExpr)
	if !ok || cond.Op != token.NEQ || !sameGuardValue(cond.X, checked) || !astcore.IsNilIdent(cond.Y) {
		return false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return false
	}
	return exprMatchesCheckedErr(ret.Results[len(ret.Results)-1], checked)
}

func exprMatchesCheckedErr(last, checked ast.Expr) bool {
	if sameGuardValue(last, checked) {
		return true
	}
	call, ok := last.(*ast.CallExpr)
	if !ok || astcore.ExprName(call.Fun) != "fmt.Errorf" || len(call.Args) < 2 {
		return false
	}
	format, _ := call.Args[0].(*ast.BasicLit)
	if format == nil || !strings.Contains(format.Value, "%w") {
		return false
	}
	for _, arg := range call.Args[1:] {
		if sameGuardValue(arg, checked) {
			return true
		}
	}
	return false
}

func guardReturnsConflict(stmt ast.Stmt) (*ast.IfStmt, bool) {
	branch, ok := stmt.(*ast.IfStmt)
	if !ok || branch.Init != nil || branch.Else != nil || len(branch.Body.List) != 1 {
		return nil, false
	}
	ret, ok := branch.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return nil, false
	}
	name := astcore.ExprName(ret.Results[len(ret.Results)-1])
	return branch, name == "ErrIdempotencyConflict" || strings.HasSuffix(name, ".ErrIdempotencyConflict")
}

package astcore

import (
	"go/ast"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

var sqlWhitespaceRe = regexp.MustCompile(`\s+`)

// IsURLQueryLike reports whether a call resembles url.URL.Query rather than SQL Query.
func IsURLQueryLike(callee string, argCount int) bool {
	low := strings.ToLower(callee)
	if strings.Contains(low, ".url.query") || strings.HasPrefix(low, "url.") || callee == "u.Query" || strings.HasSuffix(low, "url.query") {
		return true
	}
	return strings.HasSuffix(callee, ".Query") && argCount == 0
}

// IsSQLQueryCall reports whether callee looks like a database Query/QueryContext call.
func IsSQLQueryCall(callee string) bool {
	if strings.Contains(strings.ToLower(callee), ".url.query") {
		return false
	}
	return strings.HasSuffix(callee, ".Query") || strings.HasSuffix(callee, ".QueryContext")
}

// IsSQLQueryCallWithArgs classifies Query/QueryContext calls taking arguments.
func IsSQLQueryCallWithArgs(callee string, argCount int) bool {
	if IsURLQueryLike(callee, argCount) {
		return false
	}
	return strings.HasSuffix(callee, ".Query") || strings.HasSuffix(callee, ".QueryContext")
}

// IsSQLCall reports whether callee matches standard database/sql query or exec methods.
func IsSQLCall(callee string) bool {
	return IsSQLQueryCall(callee) ||
		strings.HasSuffix(callee, ".QueryRow") ||
		strings.HasSuffix(callee, ".QueryRowContext") ||
		strings.HasSuffix(callee, ".Exec") ||
		strings.HasSuffix(callee, ".ExecContext")
}

// IsSQLCallWithArgs classifies an AST call shape. The caller defines any receiver constraints.
func IsSQLCallWithArgs(callee string, argCount int) bool {
	if IsURLQueryLike(callee, argCount) {
		return false
	}
	return IsSQLQueryCallWithArgs(callee, argCount) ||
		strings.HasSuffix(callee, ".QueryRow") ||
		strings.HasSuffix(callee, ".QueryRowContext") ||
		strings.HasSuffix(callee, ".Exec") ||
		strings.HasSuffix(callee, ".ExecContext")
}

var blockingIOExactCallees = map[string]bool{
	"os.ReadFile":  true,
	"os.WriteFile": true,
	"os.Open":      true,
	"os.Create":    true,
	"time.Sleep":   true,
}

// IsBlockingIOCall reports whether callee is a heuristic blocking I/O call.
func IsBlockingIOCall(callee string) bool {
	if blockingIOExactCallees[callee] || IsSQLCall(callee) || strings.HasPrefix(callee, "exec.Command") {
		return true
	}
	return strings.HasSuffix(callee, ".RoundTrip") || strings.HasSuffix(callee, ".Do")
}

// UnquoteGoStringLitStrict unquotes a Go string literal, returning any error.
func UnquoteGoStringLitStrict(raw string) (string, error) {
	return strconv.Unquote(raw)
}

// UnquoteGoStringLit unquotes a Go string literal, falling back to trimming quotes.
func UnquoteGoStringLit(raw string) string {
	if u, err := strconv.Unquote(raw); err == nil {
		return u
	}
	return strings.Trim(raw, "`\"")
}

// NormalizeSQLText lowercases and collapses whitespace in raw SQL text.
func NormalizeSQLText(raw string) string {
	if raw == "" {
		return ""
	}
	return strings.TrimSpace(sqlWhitespaceRe.ReplaceAllString(strings.ToLower(raw), " "))
}

// EvalStaticSQLStringExpr evaluates a static SQL string expression using known local bindings.
func EvalStaticSQLStringExpr(e ast.Expr, known map[string]string) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			return NormalizeSQLText(UnquoteGoStringLit(v.Value)), true
		}
	case *ast.Ident:
		if known != nil {
			s, ok := known[v.Name]
			return s, ok
		}
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			lx, lok := EvalStaticSQLStringExpr(v.X, known)
			ly, rok := EvalStaticSQLStringExpr(v.Y, known)
			if lok || rok {
				return strings.TrimSpace(lx + " " + ly), true
			}
		}
	case *ast.ParenExpr:
		return EvalStaticSQLStringExpr(v.X, known)
	}
	return "", false
}

// CollectFileSQLStringVars collects package-level static SQL string constants and variables from f.
func CollectFileSQLStringVars(f *ast.File) map[string]string {
	m := make(map[string]string)
	if f == nil {
		return m
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && (gd.Tok == token.CONST || gd.Tok == token.VAR) {
			CollectGenDeclSQLStringVars(gd, m)
		}
	}
	return m
}

// CollectGenDeclSQLStringVars extracts static SQL string bindings from gd into m.
func CollectGenDeclSQLStringVars(gd *ast.GenDecl, m map[string]string) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, rhs := range vs.Values {
			if i < len(vs.Names) && vs.Names[i] != nil && vs.Names[i].Name != "_" {
				if s, ok := EvalStaticSQLStringExpr(rhs, m); ok && s != "" {
					m[vs.Names[i].Name] = s
				}
			}
		}
	}
}

// CollectSQLExprText extracts concatenated normalized SQL fragments from arg.
func CollectSQLExprText(arg ast.Expr, sqlVars map[string]string) string {
	var sqlText strings.Builder
	ast.Inspect(arg, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				sqlText.WriteByte(' ')
				sqlText.WriteString(NormalizeSQLText(UnquoteGoStringLit(v.Value)))
			}
		case *ast.Ident:
			if val, ok := sqlVars[v.Name]; ok {
				sqlText.WriteByte(' ')
				sqlText.WriteString(val)
			}
		}
		return true
	})
	return sqlText.String()
}

// ExtractCallSQLText extracts the SQL text argument from a database call expression.
func ExtractCallSQLText(call *ast.CallExpr, sqlVars map[string]string) string {
	if call == nil || len(call.Args) == 0 {
		return ""
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && strings.HasSuffix(sel.Sel.Name, "Context") && len(call.Args) >= 2 {
		return CollectSQLExprText(call.Args[1], sqlVars)
	}
	if s := CollectSQLExprText(call.Args[0], sqlVars); s != "" {
		return s
	}
	if len(call.Args) >= 2 {
		return CollectSQLExprText(call.Args[1], sqlVars)
	}
	return ""
}

// CollectFnSQLStringVars collects static SQL string variables visible inside body.
func CollectFnSQLStringVars(body *ast.BlockStmt, pkgSQLStrings ...map[string]string) map[string]string {
	m := make(map[string]string)
	for _, base := range pkgSQLStrings {
		for k, v := range base {
			m[k] = v
		}
	}
	if body == nil {
		return m
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			recordAssignSQLStringVars(x, m)
		case *ast.GenDecl:
			if x.Tok == token.CONST || x.Tok == token.VAR {
				CollectGenDeclSQLStringVars(x, m)
			}
		}
		return true
	})
	return m
}

func recordAssignSQLStringVars(x *ast.AssignStmt, m map[string]string) {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			continue
		}
		id, ok := x.Lhs[i].(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		s, ok := EvalStaticSQLStringExpr(rhs, m)
		if !ok || s == "" {
			continue
		}
		if x.Tok == token.ADD_ASSIGN && m[id.Name] != "" {
			m[id.Name] = strings.TrimSpace(m[id.Name] + " " + s)
		} else {
			m[id.Name] = s
		}
	}
}

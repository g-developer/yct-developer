package analyzer

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

type assignmentSemanticsInput struct {
	assign        *ast.AssignStmt
	fnName        string
	importsZip    bool
	opensZipEntry *bool
	hasLock       *bool
	addTag        func(string)
	addFinding    func(string, token.Pos, string, string, string)
}

func checkAssignmentSemantics(in assignmentSemanticsInput) {
	as := in.assign
	if len(as.Lhs) == 0 || len(as.Rhs) == 0 {
		return
	}
	if id, ok := as.Lhs[0].(*ast.Ident); ok && id.Name == "_" && len(as.Lhs) == 1 {
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			checkDiscardedConstructorExpr(call, in.fnName, in.addTag, in.addFinding)
		}
	}
	if len(as.Rhs) == 1 {
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			checkSingleRHSAssignCall(as, call, in)
		}
	}
}

func checkSingleRHSAssignCall(as *ast.AssignStmt, call *ast.CallExpr, in assignmentSemanticsInput) {
	callee := exprName(call.Fun)
	if in.importsZip && strings.HasSuffix(callee, ".Open") && callee != "os.Open" {
		*in.opensZipEntry = true
	}
	if strings.HasSuffix(callee, ".Lock") || strings.HasSuffix(callee, ".RLock") {
		*in.hasLock = true
	}
	checkIgnoredParseErrorAssign(as, callee, in)
}

func checkIgnoredParseErrorAssign(as *ast.AssignStmt, callee string, in assignmentSemanticsInput) {
	if len(as.Lhs) < 2 {
		return
	}
	lastID, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
	if !ok || lastID.Name != "_" {
		return
	}
	low := strings.ToLower(callee)
	if strings.Contains(low, "decimal.parse") || strings.HasPrefix(low, "strconv.parse") || strings.Contains(low, "marshal") {
		in.addTag("error_handling")
		in.addFinding(policy.RuleIgnoredErrorRisk, as.Pos(), in.fnName,
			"ignores error return of "+callee+" in "+in.fnName, "high")
	}
}

type forbiddenSQLSchemaInput struct {
	normPath   string
	call       *ast.CallExpr
	fnName     string
	sqlVars    map[string]string
	rt         policy.RuntimeConfig
	addTag     func(string)
	addFinding func(string, token.Pos, string, string, string)
}

func checkForbiddenSQLSchemas(in forbiddenSQLSchemaInput) {
	if !isSQLCall(exprName(in.call.Fun)) {
		return
	}
	rawSQL := extractCallSQLText(in.call, in.sqlVars)
	if rawSQL == "" {
		return
	}
	for _, rule := range in.rt.LayerRules {
		if !layerSegmentMatch(in.normPath, rule.LayerPathMatch) {
			continue
		}
		checkRuleForbiddenSQLSchemas(in, rule, rawSQL)
	}
}

func checkRuleForbiddenSQLSchemas(in forbiddenSQLSchemaInput, rule policy.LayerRule, rawSQL string) {
	for _, schema := range rule.ForbiddenSQLSchemas {
		sLow := strings.ToLower(strings.TrimSpace(schema))
		if sLow != "" && strings.Contains(rawSQL, sLow) {
			in.addTag("architecture")
			msg := "layer " + strconv.Quote(rule.LayerPathMatch) + " SQL references forbidden schema " + strconv.Quote(schema) + " in " + in.fnName
			in.addFinding(policy.RuleDependencyLayerRisk, in.call.Pos(), in.fnName, msg, "high")
		}
	}
}

func unquoteGoStringLit(raw string) string {
	if u, err := strconv.Unquote(raw); err == nil {
		return u
	}
	return strings.Trim(raw, "`\"")
}

func normalizeSQLText(raw string) string {
	if raw == "" {
		return ""
	}
	return strings.TrimSpace(sqlWhitespaceRe.ReplaceAllString(strings.ToLower(raw), " "))
}

func evalStaticSQLStringExpr(e ast.Expr, known map[string]string) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			return normalizeSQLText(unquoteGoStringLit(v.Value)), true
		}
	case *ast.Ident:
		if known != nil {
			s, ok := known[v.Name]
			return s, ok
		}
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			lx, lok := evalStaticSQLStringExpr(v.X, known)
			ly, rok := evalStaticSQLStringExpr(v.Y, known)
			if lok || rok {
				return strings.TrimSpace(lx + " " + ly), true
			}
		}
	case *ast.ParenExpr:
		return evalStaticSQLStringExpr(v.X, known)
	}
	return "", false
}

func collectFileSQLStringVars(f *ast.File) map[string]string {
	m := make(map[string]string)
	if f == nil {
		return m
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && (gd.Tok == token.CONST || gd.Tok == token.VAR) {
			collectGenDeclSQLStringVars(gd, m)
		}
	}
	return m
}

func collectGenDeclSQLStringVars(gd *ast.GenDecl, m map[string]string) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, rhs := range vs.Values {
			if i < len(vs.Names) && vs.Names[i] != nil && vs.Names[i].Name != "_" {
				if s, ok := evalStaticSQLStringExpr(rhs, m); ok && s != "" {
					m[vs.Names[i].Name] = s
				}
			}
		}
	}
}

func checkUnboundedSelectCall(call *ast.CallExpr, fnName string, sqlVars map[string]string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	callee := exprName(call.Fun)
	if strings.HasSuffix(callee, ".QueryRow") || strings.HasSuffix(callee, ".QueryRowContext") {
		return
	}
	rawSQL := normalizeSQLText(extractCallSQLText(call, sqlVars))
	if rawSQL == "" || !sqlWordSelectRe.MatchString(rawSQL) || !sqlWordFromRe.MatchString(rawSQL) || sqlBoundedSelectRe.MatchString(rawSQL) {
		return
	}
	addTag("sql")
	addFinding(policy.RuleUnboundedSelect, call.Pos(), fnName,
		"SELECT query in "+fnName+" omits WHERE or LIMIT clause; bound result set to prevent unbounded scan", "medium")
}

func collectSQLExprText(arg ast.Expr, sqlVars map[string]string) string {
	var sqlText strings.Builder
	ast.Inspect(arg, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				sqlText.WriteByte(' ')
				sqlText.WriteString(normalizeSQLText(unquoteGoStringLit(v.Value)))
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

func extractCallSQLText(call *ast.CallExpr, sqlVars map[string]string) string {
	if call == nil || len(call.Args) == 0 {
		return ""
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && strings.HasSuffix(sel.Sel.Name, "Context") && len(call.Args) >= 2 {
		return collectSQLExprText(call.Args[1], sqlVars)
	}
	if s := collectSQLExprText(call.Args[0], sqlVars); s != "" {
		return s
	}
	if len(call.Args) >= 2 {
		return collectSQLExprText(call.Args[1], sqlVars)
	}
	return ""
}

func collectFnSQLStringVars(body *ast.BlockStmt, pkgSQLStrings ...map[string]string) map[string]string {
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
				collectGenDeclSQLStringVars(x, m)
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
		s, ok := evalStaticSQLStringExpr(rhs, m)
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

func isHTTPHandlerDecl(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		tn := exprName(p.Type)
		if tn == "http.ResponseWriter" || tn == "*http.Request" {
			return true
		}
	}
	return false
}

func isSyncOnceCallee(callee string) bool {
	low := strings.ToLower(callee)
	if !strings.HasSuffix(low, ".do") {
		return false
	}
	rx := strings.TrimSuffix(low, ".do")
	return rx == "once" || strings.HasSuffix(rx, "once")
}

package gotypes

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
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
	callee := astcore.ExprName(call.Fun)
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
	if !astcore.IsSQLCall(astcore.ExprName(in.call.Fun)) {
		return
	}
	rawSQL := astcore.ExtractCallSQLText(in.call, in.sqlVars)
	if rawSQL == "" {
		return
	}
	for _, rule := range in.rt.LayerRules {
		if !astcore.LayerSegmentMatch(in.normPath, rule.LayerPathMatch) {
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

func checkUnboundedSelectCall(call *ast.CallExpr, fnName string, sqlVars map[string]string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".QueryRow") || strings.HasSuffix(callee, ".QueryRowContext") {
		return
	}
	rawSQL := astcore.NormalizeSQLText(astcore.ExtractCallSQLText(call, sqlVars))
	if rawSQL == "" || !sqlWordSelectRe.MatchString(rawSQL) || !sqlWordFromRe.MatchString(rawSQL) || sqlBoundedSelectRe.MatchString(rawSQL) {
		return
	}
	addTag("sql")
	addFinding(policy.RuleUnboundedSelect, call.Pos(), fnName,
		"SELECT query in "+fnName+" omits WHERE or LIMIT clause; bound result set to prevent unbounded scan", "medium")
}

func isHTTPHandlerDecl(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		tn := astcore.ExprName(p.Type)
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

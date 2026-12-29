package gotypes

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func checkDirectFallbackSecretAssign(as *ast.AssignStmt, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	if len(as.Lhs) == 0 || len(as.Rhs) == 0 {
		return
	}
	lhsName := astcore.ExprName(as.Lhs[0])
	bl, ok := as.Rhs[0].(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return
	}
	if !isFallbackSecretLiteral(lhsName, fnName, strings.Trim(bl.Value, `"`)) {
		return
	}
	addTag("security")
	addFinding(policy.RuleHardcodedFallbackSecret, as.Pos(), fnName,
		fmt.Sprintf("substitutes hardcoded fallback secret literal for %s in %s; fail closed when secret is empty", lhsName, fnName),
		"high")
}

func isFallbackSecretLiteral(lhsName, fnName, val string) bool {
	if len(val) < 12 || strings.Contains(val, " ") {
		return false
	}
	valLow := strings.ToLower(val)
	if astcore.ContainsAnySub(valLow, "non-secret", "not-secret", "not-a-secret") {
		return false
	}
	if isSecuritySecretVarName(lhsName) {
		return true
	}
	fallbackHint := astcore.ContainsAnySub(strings.ToLower(lhsName), "fallback", "default") || astcore.ContainsAnySub(strings.ToLower(fnName), "fallback", "default")
	secretValOrFn := isSecuritySecretVarName(fnName) || astcore.ContainsAnySub(valLow, "secret", "hmac")
	return fallbackHint && secretValOrFn
}

func checkHardcodedFallbackSecret(ifStmt *ast.IfStmt, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	condText := strings.ToLower(astcore.ExprTextApprox(ifStmt.Cond))
	if ifStmt.Body == nil || (!strings.Contains(condText, "secret") && !strings.Contains(condText, "hmac") && !isSecuritySecretVarName(condText)) {
		return
	}
	for _, st := range ifStmt.Body.List {
		checkFallbackSecretStmt(st, fnName, addTag, addFinding)
	}
}

func checkFallbackSecretStmt(st ast.Stmt, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	as, ok := st.(*ast.AssignStmt)
	if !ok || len(as.Lhs) == 0 || len(as.Rhs) == 0 {
		return
	}
	lhsName := astcore.ExprName(as.Lhs[0])
	if !isSecuritySecretVarName(lhsName) {
		return
	}
	if bl, ok := as.Rhs[0].(*ast.BasicLit); ok && bl.Kind == token.STRING && len(strings.Trim(bl.Value, `"`)) >= 8 {
		addTag("security")
		addFinding(policy.RuleHardcodedFallbackSecret, as.Pos(), fnName,
			"substitutes hardcoded fallback secret literal for "+lhsName+" in "+fnName+"; fail closed when secret is empty",
			"high")
	}
}

func checkEmptyRowsSilentZero(fn *ast.FuncDecl, ifStmt *ast.IfStmt, normPath, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	if !astcore.IsMoneyDomainName(normPath) && !strings.Contains(strings.ToLower(fnName), "whatif") {
		return
	}
	condText := strings.ToLower(astcore.ExprTextApprox(ifStmt.Cond))
	if !strings.Contains(condText, "errnorows") {
		return
	}
	if goflow.IsNoRowsOnly(ifStmt.Cond) && goflow.ReturnsNotFound(fn, ifStmt.Body) {
		return
	}
	if ifStmt.Body != nil && !astcore.BlockContainsReturnError(ifStmt.Body) && !blockMentionsExplicitUnknown(ifStmt.Body) {
		addTag("sql")
		addFinding(policy.RuleEmptyRowsSilentFallback, ifStmt.Pos(), fnName,
			fmt.Sprintf("handles sql/pgx ErrNoRows in %s without returning error or explicit UNKNOWN state; ensure missing snapshot does not silently default to zero", fnName),
			"medium")
	}
}

func blockMentionsExplicitUnknown(b *ast.BlockStmt) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if astcore.ContainsAnySub(strings.ToLower(x.Name), "unknown", "unverified") {
				found = true
				return false
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && strings.Contains(strings.ToLower(x.Value), "unknown") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func condChecksHostLoopback(cond ast.Expr) bool {
	hostUsed, loopbackCheck := false, false
	ast.Inspect(cond, func(n ast.Node) bool {
		if se, ok := n.(*ast.SelectorExpr); ok && se.Sel.Name == "Host" {
			hostUsed = true
		}
		if id, ok := n.(*ast.Ident); ok && strings.Contains(strings.ToLower(id.Name), "loopback") {
			loopbackCheck = true
		}
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING && astcore.ContainsAnySub(strings.ToLower(bl.Value), "127.0.0.1", "localhost") {
			loopbackCheck = true
		}
		return true
	})
	return hostUsed && loopbackCheck
}

func checkHostHeaderTrust(ifStmt *ast.IfStmt, fnBody *ast.BlockStmt, loopbackHelpers map[string]bool, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	if condChecksHostLoopback(ifStmt.Cond) && !bodyValidatesRemoteAddrLoopback(fnBody, loopbackHelpers) {
		addTag("security")
		addFinding(policy.RuleHostHeaderTrustFallback, ifStmt.Pos(), fnName,
			fmt.Sprintf("trusts spoofable HTTP Host header for loopback/local authorization in %s without RemoteAddr check", fnName),
			"high")
	}
}

func bodyValidatesRemoteAddrLoopback(body *ast.BlockStmt, loopbackHelpers map[string]bool) bool {
	if body == nil {
		return false
	}
	var hasRemote, hasLoopback, hasHelper bool
	ast.Inspect(body, func(n ast.Node) bool {
		if checkRemoteOrLoopbackNode(n, loopbackHelpers, &hasRemote, &hasLoopback, &hasHelper) {
			return false
		}
		return true
	})
	return hasHelper || (hasRemote && hasLoopback)
}

func checkRemoteOrLoopbackNode(n ast.Node, loopbackHelpers map[string]bool, hasRemote, hasLoopback, hasHelper *bool) bool {
	switch x := n.(type) {
	case *ast.CallExpr:
		if astcore.CalleeMatchesHelperMap(astcore.ExprName(x.Fun), loopbackHelpers) {
			*hasHelper = true
			return true
		}
	case *ast.SelectorExpr:
		if x.Sel.Name == "RemoteAddr" {
			*hasRemote = true
		} else if x.Sel.Name == "IsLoopback" {
			*hasLoopback = true
		}
	case *ast.Ident:
		if astcore.ContainsAnySub(strings.ToLower(x.Name), "remoteip", "peerip") {
			*hasRemote = true
		}
	}
	return false
}

type digestScan struct {
	exprs          []ast.Expr
	pos            token.Pos
	inDigestExpr   map[ast.Node]bool
	digestVarNames map[string]bool
}

func (ds *digestScan) record(pos token.Pos, e ast.Expr) {
	if e == nil {
		return
	}
	if !ds.pos.IsValid() {
		ds.pos = pos
	}
	ds.exprs = append(ds.exprs, e)
	ast.Inspect(e, func(sub ast.Node) bool {
		if sub != nil {
			ds.inDigestExpr[sub] = true
		}
		return true
	})
}

func collectDigestExprs(body *ast.BlockStmt) *digestScan {
	ds := &digestScan{inDigestExpr: make(map[ast.Node]bool), digestVarNames: make(map[string]bool)}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok {
				low := strings.ToLower(id.Name)
				if low == "payloaddigest" || low == "idempotencydigest" || low == "requestdigest" {
					ds.record(x.Pos(), x.Value)
				}
			}
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 && astcore.ContainsAnySub(strings.ToLower(astcore.ExprName(x.Lhs[0])), "payloaddigest", "idempotencydigest") {
				ds.record(x.Pos(), x.Rhs[0])
				if id, ok := x.Lhs[0].(*ast.Ident); ok {
					ds.digestVarNames[id.Name] = true
				}
			}
		}
		return true
	})
	return ds
}

func expandDigestVarWrites(body *ast.BlockStmt, ds *digestScan) {
	expandedVars := make(map[string]bool, len(ds.exprs)+len(ds.digestVarNames))
	for _, de := range ds.exprs {
		if id, ok := de.(*ast.Ident); ok {
			expandedVars[id.Name] = true
		}
	}
	for k := range ds.digestVarNames {
		expandedVars[k] = true
	}
	ast.Inspect(body, func(n ast.Node) bool {
		recordDigestWriteNode(n, expandedVars, ds)
		return true
	})
}

func recordDigestWriteNode(n ast.Node, expandedVars map[string]bool, ds *digestScan) {
	if as, ok := n.(*ast.AssignStmt); ok {
		recordDigestVarAssignNode(as, expandedVars, ds)
		return
	}
	if call, ok := n.(*ast.CallExpr); ok {
		recordDigestHashWriteCall(call, expandedVars, ds)
	}
}

func recordDigestVarAssignNode(as *ast.AssignStmt, expandedVars map[string]bool, ds *digestScan) {
	if len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return
	}
	if id, ok := as.Lhs[0].(*ast.Ident); ok && expandedVars[id.Name] {
		ds.record(as.Pos(), as.Rhs[0])
	}
}

func recordDigestHashWriteCall(call *ast.CallExpr, expandedVars map[string]bool, ds *digestScan) {
	if len(call.Args) == 0 || !strings.Contains(strings.ToLower(astcore.ExprName(call.Fun)), ".write") {
		return
	}
	recID, ok := extractBaseIdent(call.Fun)
	if ok && (astcore.ContainsAnySub(strings.ToLower(recID), "digest", "hash") || expandedVars[recID]) {
		ds.record(call.Pos(), call)
	}
}

var idempBizFieldNames = map[string]bool{
	"amount": true, "amountminor": true, "qty": true, "quantity": true,
	"price": true, "priceminor": true, "currency": true, "side": true,
}

func collectBizPayloadFields(body *ast.BlockStmt, inDigestExpr map[ast.Node]bool) []string {
	bizFields := make([]string, 0, 4)
	seenBiz := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		se, ok := n.(*ast.SelectorExpr)
		if !ok || inDigestExpr[se] {
			return true
		}
		if idempBizFieldNames[strings.ToLower(se.Sel.Name)] && !seenBiz[se.Sel.Name] {
			seenBiz[se.Sel.Name] = true
			bizFields = append(bizFields, se.Sel.Name)
		}
		return true
	})
	return bizFields
}

func checkIdempotencyDigestCompleteness(fn *ast.FuncDecl, pkgFuncs map[string]*ast.FuncDecl, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	if fn == nil || fn.Body == nil {
		return
	}
	ds := collectDigestExprs(fn.Body)
	if len(ds.exprs) == 0 {
		return
	}
	expandDigestVarWrites(fn.Body, ds)
	var digestTextBuf strings.Builder
	for _, de := range ds.exprs {
		digestTextBuf.WriteByte(' ')
		digestTextBuf.WriteString(strings.ToLower(astcore.ExprTextApprox(de)))
		expandDigestHelperCalls(de, pkgFuncs, &digestTextBuf, 0, make(map[string]bool))
	}
	digestText := digestTextBuf.String()
	// Whole-request JSON serialization or helper function covers all payload fields.
	if astcore.ContainsAnySub(digestText, "json.marshal(", "hashpayload(", "computedigest(") {
		return
	}
	bizFields := collectBizPayloadFields(fn.Body, ds.inDigestExpr)
	if len(bizFields) == 0 || digestTextMentionsAny(digestText, bizFields) {
		return
	}
	addTag("error_handling")
	addFinding(policy.RuleIdempotencyFallthrough, ds.pos, fnName,
		fmt.Sprintf("idempotency PayloadDigest in %s omits financial/business payload fields (%s); tampered retries could reuse digest", fnName, strings.Join(bizFields, ", ")),
		"high")
}

func digestTextMentionsAny(digestText string, bizFields []string) bool {
	for _, bf := range bizFields {
		if strings.Contains(digestText, strings.ToLower(bf)) {
			return true
		}
	}
	return false
}

func expandDigestHelperCalls(root ast.Expr, pkgFuncs map[string]*ast.FuncDecl, buf *strings.Builder, depth int, visited map[string]bool) {
	if root == nil || len(pkgFuncs) == 0 || depth > 2 {
		return
	}
	ast.Inspect(root, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee := astcore.ExprName(call.Fun)
		if callee == "" || visited[callee] {
			return true
		}
		fn := astcore.LookupPkgHelperFunc(callee, pkgFuncs)
		if fn == nil || fn.Body == nil {
			return true
		}
		visited[callee] = true
		inspectDigestHelperBody(fn.Body, pkgFuncs, buf, depth, visited)
		return true
	})
}

func inspectDigestHelperBody(body *ast.BlockStmt, pkgFuncs map[string]*ast.FuncDecl, buf *strings.Builder, depth int, visited map[string]bool) {
	ast.Inspect(body, func(sub ast.Node) bool {
		switch s := sub.(type) {
		case *ast.SelectorExpr:
			buf.WriteByte(' ')
			buf.WriteString(strings.ToLower(s.Sel.Name))
		case *ast.BasicLit:
			if s.Kind == token.STRING {
				buf.WriteByte(' ')
				buf.WriteString(strings.ToLower(s.Value))
			}
		case *ast.CallExpr:
			if cn := strings.ToLower(astcore.ExprName(s.Fun)); cn != "" {
				buf.WriteByte(' ')
				buf.WriteString(cn)
				buf.WriteByte('(')
			}
			if depth < 2 {
				expandDigestHelperCalls(s, pkgFuncs, buf, depth+1, visited)
			}
		}
		return true
	})
}

func extractBaseIdent(e ast.Expr) (string, bool) {
	if se, ok := e.(*ast.SelectorExpr); ok {
		if id, ok := se.X.(*ast.Ident); ok {
			return id.Name, true
		}
	}
	return "", false
}

func checkDiscardedConstructorExpr(call *ast.CallExpr, fnName string, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	callee := astcore.ExprName(call.Fun)
	short := callee
	if idx := strings.LastIndex(callee, "."); idx >= 0 {
		short = callee[idx+1:]
	}
	if !strings.HasPrefix(short, "New") || len(short) <= 3 || short[3] < 'A' || short[3] > 'Z' || isPureValueConstructor(callee, short) {
		return
	}
	addTag("architecture")
	addFinding(policy.RuleDiscardedConstructor, call.Pos(), fnName,
		fmt.Sprintf("constructs and immediately discards %s in %s; dead wiring or missing lifecycle start", callee, fnName),
		"high")
}

var pureValueConstructorShorts = map[string]bool{
	"NewReader": true, "NewWriter": true, "NewBuffer": true, "NewBufferString": true,
	"NewScanner": true, "NewReplacer": true, "NewTimer": true, "NewTicker": true,
	"NewError": true, "NewDecoder": true, "NewEncoder": true,
}

func isPureValueConstructor(callee, short string) bool {
	if callee == "errors.New" || callee == "http.NewRequest" || callee == "http.NewRequestWithContext" {
		return true
	}
	for _, pref := range []string{"bytes.New", "strings.New", "bufio.New", "uuid.New", "decimal.New", "big.New", "rand.New", "context.New"} {
		if strings.HasPrefix(callee, pref) {
			return true
		}
	}
	return pureValueConstructorShorts[short]
}

package gotypes

import (
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"strings"
	"sync"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/sql"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

type funcSemanticsInput struct {
	normPath      string
	fset          *token.FileSet
	file          *ast.File
	fn            *ast.FuncDecl
	fnName        string
	importsZip    bool
	pkgSQLStrings map[string]string
	pkgHelpers    PkgHelperFacts
	txResolver    *gotx.TxPackageResolver
	rt            policy.RuntimeConfig
	addTag        func(string)
	addFinding    func(string, token.Pos, string, string, string)
}

type fnExecKind uint8

const (
	fnExecNormal fnExecKind = iota
	fnExecHTTPHandler
	fnExecInit
)

type fnSemanticFlags uint8

const (
	semHasLock fnSemanticFlags = 1 << iota
	semReturnsUnlockClosure
	semOpensZipEntry
	semHasLimitReader
)

type fnGuardState struct {
	dbExistsCheckPos    token.Pos
	externalHTTPPos     token.Pos
	isTypeSwitchGuard   map[ast.Node]bool
	prevUnmarshalCall   string
	prevUnmarshalErrVar string
	fnSQLStrings        map[string]string
}

type funcSemanticsState struct {
	in     funcSemanticsInput
	fnKind fnExecKind
	flags  fnSemanticFlags
	guards fnGuardState
}

func classifyFnExecKind(fn *ast.FuncDecl, fnName string) fnExecKind {
	if isHTTPHandlerDecl(fn) {
		return fnExecHTTPHandler
	}
	if fn.Recv == nil && fnName == "init" {
		return fnExecInit
	}
	return fnExecNormal
}

func collectTypeSwitchGuards(body *ast.BlockStmt) map[ast.Node]bool {
	guards := make(map[ast.Node]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.TypeSwitchStmt); ok {
			guards[s.Assign] = true
			return true
		}
		if s, ok := n.(*ast.AssignStmt); ok && len(s.Lhs) == 2 && len(s.Rhs) == 1 {
			if ta, ok := s.Rhs[0].(*ast.TypeAssertExpr); ok {
				guards[ta] = true
			}
		}
		return true
	})
	return guards
}

var getSemanticNodeHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Node, *funcSemanticsState) {
	return map[reflect.Type]func(ast.Node, *funcSemanticsState){
		reflect.TypeOf((*ast.IfStmt)(nil)): func(n ast.Node, st *funcSemanticsState) {
			st.handleIfStmt(n.(*ast.IfStmt))
		},
		reflect.TypeOf((*ast.ExprStmt)(nil)): func(n ast.Node, st *funcSemanticsState) {
			if call, ok := n.(*ast.ExprStmt).X.(*ast.CallExpr); ok {
				checkDiscardedConstructorExpr(call, st.in.fnName, st.in.addTag, st.in.addFinding)
			}
		},
		reflect.TypeOf((*ast.AssignStmt)(nil)): func(n ast.Node, st *funcSemanticsState) {
			st.handleAssignStmt(n.(*ast.AssignStmt))
		},
		reflect.TypeOf((*ast.CallExpr)(nil)): func(n ast.Node, st *funcSemanticsState) {
			st.handleCallExpr(n.(*ast.CallExpr))
		},
		reflect.TypeOf((*ast.SelectorExpr)(nil)): func(n ast.Node, st *funcSemanticsState) {
			x := n.(*ast.SelectorExpr)
			if x.Sel.Name == "UncompressedSize64" && st.flags&semOpensZipEntry != 0 && st.flags&semHasLimitReader == 0 {
				st.in.addTag("security")
				st.in.addFinding(policy.RuleZipBombSizeHeader, x.Pos(), st.in.fnName,
					"trusts attacker-controlled zip header UncompressedSize64 in "+st.in.fnName+" without io.LimitReader cap",
					"high")
			}
		},
		reflect.TypeOf((*ast.TypeAssertExpr)(nil)): func(n ast.Node, st *funcSemanticsState) {
			x := n.(*ast.TypeAssertExpr)
			if x.Type != nil && !st.guards.isTypeSwitchGuard[n] && !st.guards.isTypeSwitchGuard[x] {
				st.in.addTag("error_handling")
				st.in.addFinding(policy.RuleUncheckedTypeAssertion, x.Pos(), st.in.fnName,
					"unchecked single-value type assertion .(T) in "+st.in.fnName+"; use `v, ok := x.(T)` to avoid runtime panic",
					"medium")
			}
		},
	}
})

func checkFunctionSemantics(in funcSemanticsInput) {
	var flags fnSemanticFlags
	if astcore.BodyMentionsLimitReader(in.fn.Body) {
		flags |= semHasLimitReader
	}
	st := &funcSemanticsState{
		in:     in,
		fnKind: classifyFnExecKind(in.fn, in.fnName),
		flags:  flags,
		guards: fnGuardState{
			isTypeSwitchGuard: collectTypeSwitchGuards(in.fn.Body),
			fnSQLStrings:      astcore.CollectFnSQLStringVars(in.fn.Body, in.pkgSQLStrings),
		},
	}
	handlers := getSemanticNodeHandlers()
	ast.Inspect(in.fn.Body, func(n ast.Node) bool {
		if h := handlers[reflect.TypeOf(n)]; h != nil {
			h(n, st)
		}
		return true
	})
	st.reportPostWalkFindings()
	for _, txIss := range gotx.AnalyzeGoFuncTxRollback(in.fset, in.file, in.fn, in.fnName, in.txResolver) {
		if txIss.Kind == "unsafe_rollback_ctx" {
			in.addTag("sql_tx")
			in.addFinding(txIss.RuleID, txIss.Pos, in.fnName, txIss.Message, "high")
		}
	}
	checkIdempotencyDigestCompleteness(in.fn, in.pkgHelpers.Funcs, in.fnName, in.addTag, in.addFinding)
	sql.CheckGoFuncSQLHighOrder(in.fset, in.fn, in.fnName, st.guards.fnSQLStrings, in.addTag, in.addFinding)
}

func (st *funcSemanticsState) handleIfStmt(x *ast.IfStmt) {
	checkIdempotencyUnmarshalFallthrough(idempUnmarshalInput{
		ifStmt: x, prevCallee: st.guards.prevUnmarshalCall, prevErrVar: st.guards.prevUnmarshalErrVar,
		normPath: st.in.normPath, fnName: st.in.fnName, rt: st.in.rt,
		addTag: st.in.addTag, addFinding: st.in.addFinding,
	})
	st.guards.prevUnmarshalCall, st.guards.prevUnmarshalErrVar = "", ""
	checkHardcodedFallbackSecret(x, st.in.fnName, st.in.addTag, st.in.addFinding)
	checkEmptyRowsSilentZero(st.in.fn, x, st.in.normPath, st.in.fnName, st.in.addTag, st.in.addFinding)
	checkHostHeaderTrust(x, st.in.fn.Body, st.in.pkgHelpers.LoopbackChecks, st.in.fnName, st.in.addTag, st.in.addFinding)
}

func (st *funcSemanticsState) handleAssignStmt(x *ast.AssignStmt) {
	ua := extractUnmarshalAssign(x)
	st.guards.prevUnmarshalCall, st.guards.prevUnmarshalErrVar = ua.callee, ua.errVar
	var opensZipEntry, hasLock bool
	checkAssignmentSemantics(assignmentSemanticsInput{
		assign: x, fnName: st.in.fnName, importsZip: st.in.importsZip,
		opensZipEntry: &opensZipEntry, hasLock: &hasLock,
		addTag: st.in.addTag, addFinding: st.in.addFinding,
	})
	if opensZipEntry {
		st.flags |= semOpensZipEntry
	}
	if hasLock {
		st.flags |= semHasLock
	}
	checkDirectFallbackSecretAssign(x, st.in.fnName, st.in.addTag, st.in.addFinding)
}

func (st *funcSemanticsState) handleCallExpr(x *ast.CallExpr) {
	callee := astcore.ExprName(x.Fun)
	lowCallee := strings.ToLower(callee)
	st.trackCallLockAndZipState(x, callee, lowCallee)
	st.checkCallContextAndIO(x, callee)
	if astcore.IsSQLCall(callee) {
		checkUnboundedSelectCall(x, st.in.fnName, st.guards.fnSQLStrings, st.in.addTag, st.in.addFinding)
	}
	checkForbiddenSQLSchemas(forbiddenSQLSchemaInput{
		normPath: st.in.normPath, call: x, fnName: st.in.fnName, sqlVars: st.guards.fnSQLStrings,
		rt: st.in.rt, addTag: st.in.addTag, addFinding: st.in.addFinding,
	})
}

func (st *funcSemanticsState) trackCallLockAndZipState(x *ast.CallExpr, callee, lowCallee string) {
	if strings.HasSuffix(callee, ".Lock") || strings.HasSuffix(callee, ".RLock") {
		st.flags |= semHasLock
	}
	if strings.Contains(lowCallee, "oncefunc") && callArgsContainUnlock(x.Args) {
		st.flags |= semReturnsUnlockClosure
	}
	if st.in.importsZip && strings.HasSuffix(callee, ".Open") && callee != "os.Open" {
		st.flags |= semOpensZipEntry
	}
	st.trackDBCheckAndExternalCall(x, callee, lowCallee)
}

func (st *funcSemanticsState) trackDBCheckAndExternalCall(x *ast.CallExpr, callee, lowCallee string) {
	if (strings.HasSuffix(callee, ".QueryRow") || strings.HasSuffix(callee, ".QueryRowContext")) && goflow.ContainsSQLSubstr(x, "EXISTS(") {
		st.guards.dbExistsCheckPos = x.Pos()
	}
	if !st.guards.dbExistsCheckPos.IsValid() {
		return
	}
	if (strings.HasSuffix(callee, ".Do") && !isSyncOnceCallee(callee)) || strings.HasSuffix(lowCallee, ".complete") {
		st.guards.externalHTTPPos = x.Pos()
	}
}

func callArgsContainUnlock(args []ast.Expr) bool {
	for _, arg := range args {
		an := astcore.ExprName(arg)
		if strings.HasSuffix(an, ".Unlock") || strings.HasSuffix(an, ".RUnlock") {
			return true
		}
	}
	return false
}

func (st *funcSemanticsState) checkCallContextAndIO(x *ast.CallExpr, callee string) {
	st.checkBlockingCallContext(x, callee)
	if st.fnKind == fnExecHTTPHandler && astcore.IsSQLCall(callee) && len(x.Args) > 0 && astcore.ExprName(x.Args[0]) == "context.Background" {
		st.in.addTag("context")
		st.in.addFinding(policy.RuleHandlerCtxDetached, x.Pos(), st.in.fnName,
			fmt.Sprintf("HTTP handler %s passes context.Background() to %s instead of request Context()", st.in.fnName, callee),
			"high")
	}
}

func (st *funcSemanticsState) checkBlockingCallContext(x *ast.CallExpr, callee string) {
	if !goflow.BlockingIOCall(x, nil, st.in.pkgHelpers.IoImports) {
		return
	}
	if st.flags&(semHasLock|semReturnsUnlockClosure) == (semHasLock | semReturnsUnlockClosure) {
		st.in.addTag("mutex")
		st.in.addFinding(policy.RuleIOInsideLock, x.Pos(), st.in.fnName,
			fmt.Sprintf("function %s acquires lock, executes blocking I/O %s, and hands off unlock closure", st.in.fnName, callee),
			"high")
	}
	if st.fnKind == fnExecInit {
		st.in.addTag("singleton")
		st.in.addFinding(policy.RuleInitHeavyIO, x.Pos(), st.in.fnName,
			fmt.Sprintf("package init() executes blocking I/O %s during cold start; defer to lazy or explicit initialization", callee),
			"medium")
	}
}

func (st *funcSemanticsState) reportPostWalkFindings() {
	fnName := st.in.fnName
	if st.flags&semOpensZipEntry != 0 && st.flags&semHasLimitReader == 0 {
		st.in.addTag("security")
		st.in.addFinding(policy.RuleZipBombSizeHeader, st.in.fn.Pos(), fnName,
			"reads archive/zip entry in "+fnName+" without io.LimitReader cap; risks zip-bomb OOM", "high")
	}
	if st.guards.dbExistsCheckPos.IsValid() && st.guards.externalHTTPPos.IsValid() && st.guards.externalHTTPPos > st.guards.dbExistsCheckPos {
		st.in.addTag("concurrency")
		st.in.addFinding(policy.RuleNonAtomicCheckThenExternal, st.guards.externalHTTPPos, fnName,
			"non-atomic EXISTS DB check before external call in "+fnName+" without claim/lease lock; concurrent workers may duplicate external side effects",
			"medium")
	}
	if st.flags&(semHasLock|semReturnsUnlockClosure) == (semHasLock | semReturnsUnlockClosure) {
		st.in.addTag("mutex")
		st.in.addFinding(policy.RuleIOInsideLock, st.in.fn.Pos(), fnName,
			fnName+" acquires lock and escapes unlock via closure (sync.OnceFunc); callers may hold lock across network/HTTP I/O",
			"medium")
	}
}

type unmarshalAssignResult struct {
	callee string
	errVar string
}

func extractUnmarshalAssign(as *ast.AssignStmt) unmarshalAssignResult {
	if as == nil || len(as.Rhs) != 1 || len(as.Lhs) == 0 {
		return unmarshalAssignResult{}
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok {
		return unmarshalAssignResult{}
	}
	c := astcore.ExprName(call.Fun)
	if c == "json.Unmarshal" || c == "yaml.Unmarshal" || c == "proto.Unmarshal" || strings.HasSuffix(c, ".Decode") {
		if id, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident); ok && id.Name != "_" {
			return unmarshalAssignResult{callee: c, errVar: id.Name}
		}
	}
	return unmarshalAssignResult{}
}

type idempUnmarshalInput struct {
	ifStmt     *ast.IfStmt
	prevCallee string
	prevErrVar string
	normPath   string
	fnName     string
	rt         policy.RuntimeConfig
	addTag     func(string)
	addFinding func(string, token.Pos, string, string, string)
}

func resolveUnmarshalCallee(in idempUnmarshalInput) string {
	if in.ifStmt.Init != nil {
		if as, ok := in.ifStmt.Init.(*ast.AssignStmt); ok {
			return extractUnmarshalAssign(as).callee
		}
		return ""
	}
	if in.prevCallee != "" && in.prevErrVar != "" {
		if bin, ok := in.ifStmt.Cond.(*ast.BinaryExpr); ok && astcore.ExprName(bin.X) == in.prevErrVar {
			return in.prevCallee
		}
	}
	return ""
}

func checkIdempotencyUnmarshalFallthrough(in idempUnmarshalInput) {
	if in.ifStmt.Else != nil {
		return
	}
	callee := resolveUnmarshalCallee(in)
	if callee == "" {
		return
	}
	bin, ok := in.ifStmt.Cond.(*ast.BinaryExpr)
	if !ok || !astcore.IsNilIdent(bin.Y) || !astcore.BlockContainsReturn(in.ifStmt.Body) {
		return
	}
	if !isGuardOrIdempotencyFn(in.normPath, in.fnName, in.ifStmt.Body, in.rt) {
		return
	}
	// Pattern A: if uErr := json.Unmarshal(...); uErr == nil { ... return ... } (err != nil falls through!)
	if bin.Op == token.EQL {
		in.addTag("error_handling")
		in.addFinding(policy.RuleIdempotencyFallthrough, in.ifStmt.Pos(), in.fnName,
			fmt.Sprintf("silent fallthrough on %s error in %s (`if err == nil { return }` with no error return on err != nil); may re-execute idempotent command", callee, in.fnName),
			"high")
		return
	}
	// Pattern B: if uErr := json.Unmarshal(...); uErr != nil { ... return nil }
	if bin.Op == token.NEQ && !astcore.BlockContainsReturnError(in.ifStmt.Body) {
		in.addTag("error_handling")
		in.addFinding(policy.RuleIdempotencyFallthrough, in.ifStmt.Pos(), in.fnName,
			fmt.Sprintf("swallows %s error in %s (`if err != nil` returns without error); may silently bypass idempotency check", callee, in.fnName),
			"high")
	}
}

func isGuardOrIdempotencyFn(normPath, fnName string, body *ast.BlockStmt, rt policy.RuntimeConfig) bool {
	if blockSetsWarningOrReturnsFalse(body) {
		return false
	}
	combined := strings.ToLower(normPath + " " + fnName)
	if astcore.ContainsAnySub(combined, "guard", "idempoten", "receipt", "webhook", "outbox", "confirm", "cancel", "dispatch", "verify", "auth", "workflow", "transaction") {
		return true
	}
	for _, kw := range rt.EffectiveDomainVocab() {
		if lowKW := strings.ToLower(strings.TrimSpace(kw)); lowKW != "" && strings.Contains(combined, lowKW) {
			return true
		}
	}
	return false
}

func blockSetsWarningOrReturnsFalse(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) > 0 && astcore.ContainsAnySub(strings.ToLower(astcore.ExprName(x.Lhs[0])), "warning", "unavailablenote", "error") {
				found = true
				return false
			}
		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if id, ok := r.(*ast.Ident); ok && id.Name == "false" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

var secretSingleTokens = map[string]bool{
	"secret": true, "hmac": true, "jwt": true, "signing": true,
	"privatekey": true, "passphrase": true, "apikey": true,
}

var secretKeyPrefixes = map[string]bool{
	"signing": true, "hmac": true, "api": true, "token": true, "auth": true,
}

func isSecuritySecretVarName(name string) bool {
	toks := astcore.SplitIdentTokens(name)
	for _, t := range toks {
		if secretSingleTokens[t] {
			return true
		}
	}
	for i := 0; i+1 < len(toks); i++ {
		if secretKeyPrefixes[toks[i]] && toks[i+1] == "key" {
			return true
		}
	}
	return false
}

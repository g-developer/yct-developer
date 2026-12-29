package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func isTypedDownstreamCallExpr(call *ast.CallExpr, typedReceivers map[*ast.Object]bool) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Do" && sel.Sel.Name != "Invoke" && sel.Sel.Name != "Call") {
		return false
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	return ok && typedReceivers[id.Obj]
}

func markGuardedBreakerOuterCall(outer *ast.CallExpr, typedReceivers map[*ast.Object]bool, guardedCalls map[*ast.CallExpr]bool) {
	sel, ok := ast.Unparen(outer.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Execute" && sel.Sel.Name != "Run" && sel.Sel.Name != "Call") {
		return
	}
	receiver := strings.ToLower(protocol.GoExprIdent(sel.X))
	if !strings.Contains(receiver, "breaker") && !strings.Contains(receiver, "circuit") && receiver != "cb" {
		return
	}
	ast.Inspect(outer, func(inner ast.Node) bool {
		if call, ok := inner.(*ast.CallExpr); ok && call != outer && isTypedDownstreamCallExpr(call, typedReceivers) {
			guardedCalls[call] = true
		}
		return true
	})
}

func collectBreakerGuardedCalls(body *ast.BlockStmt, typedReceivers map[*ast.Object]bool) map[*ast.CallExpr]bool {
	guardedCalls := make(map[*ast.CallExpr]bool)
	ast.Inspect(body, func(node ast.Node) bool {
		if outer, ok := node.(*ast.CallExpr); ok {
			markGuardedBreakerOuterCall(outer, typedReceivers, guardedCalls)
		}
		return true
	})
	return guardedCalls
}

type breakerStateScan struct {
	closed, opened, half bool
	callLine             int
	callName             string
}

func (s *breakerStateScan) observeIdent(name string) {
	low := strings.ToLower(name)
	s.closed = s.closed || strings.Contains(low, "closed")
	s.opened = s.opened || low == "open" || strings.Contains(low, "stateopen") || strings.HasSuffix(low, "breakeropen") || strings.HasSuffix(low, "openstate")
	s.half = s.half || strings.Contains(low, "halfopen") || strings.Contains(low, "half_open")
}

func scanBreakerStateUsage(body *ast.BlockStmt, typedReceivers map[*ast.Object]bool, guardedCalls map[*ast.CallExpr]bool, fset *token.FileSet, src string) breakerStateScan {
	var st breakerStateScan
	ast.Inspect(body, func(node ast.Node) bool {
		if n, ok := node.(*ast.Ident); ok {
			st.observeIdent(n.Name)
		} else if call, ok := node.(*ast.CallExpr); ok && st.callLine == 0 && !guardedCalls[call] && isTypedDownstreamCallExpr(call, typedReceivers) {
			st.callLine = fset.Position(call.Pos()).Line
			st.callName = protocol.GoNodeText(fset, src, ast.Unparen(call.Fun))
		}
		return true
	})
	return st
}

func InspectGoCircuitBreakerState(env astutil.GoInspectEnv) {
	if env.Fn == nil || env.Fn.Body == nil || strings.Contains(strings.ToLower(env.Fn.Name.Name), "async") {
		return
	}
	typedReceivers := collectTypedNetReceivers(env.Fn)
	guardedCalls := collectBreakerGuardedCalls(env.Fn.Body, typedReceivers)
	st := scanBreakerStateUsage(env.Fn.Body, typedReceivers, guardedCalls, env.Fset, env.Src)
	if st.callLine == 0 || (st.closed && st.opened && st.half) {
		return
	}
	env.Add(protocol.SigNetMissingCircuitOrBackpressure, protocol.DomainNetworkLB, env.Sym, st.callLine, st.callLine, "audit_required", "high",
		fmt.Sprintf("synchronous downstream call %s lacks complete Closed/Open/Half-Open breaker state evidence", st.callName),
		"Verify a synchronous circuit breaker exposes complete Closed, Open, and Half-Open transitions around the downstream call.")
	env.Decorate(func(sig *protocol.HighLevelSignal) {
		sig.Capability = "go-downstream-breaker-state"
		sig.GoCircuitBreaker = &protocol.GoCircuitBreakerDeclaration{
			CallAnchor: archfacts.Anchor{File: sig.File, Line: st.callLine, Column: 1}, DownstreamCall: st.callName,
			ClosedObserved: st.closed, OpenObserved: st.opened, HalfOpenObserved: st.half, Synchronous: true,
		}
	})
}

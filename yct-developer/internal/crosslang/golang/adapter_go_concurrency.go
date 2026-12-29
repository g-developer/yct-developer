package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/perf"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func findDownstreamNetCallLine(fset *token.FileSet, src string, node ast.Node, imports map[string]string, skipNestedLoops bool) (int, string, bool) {
	foundLine := 0
	foundCall := ""
	typed := false
	root := node
	ast.Inspect(node, func(n ast.Node) bool {
		if foundLine > 0 {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ForStmt, *ast.RangeStmt:
			if skipNestedLoops && n != root {
				return false
			}
		case *ast.CallExpr:
			if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && protocol.IsGoDownstreamHTTPRPCSelector(sel, imports) {
				foundLine = fset.Position(x.Pos()).Line
				foundCall = protocol.GoNodeText(fset, src, sel)
				typed = protocol.IsGoTypedDownstreamHTTPRPCSelector(sel, imports)
				return false
			}
		}
		return true
	})
	return foundLine, foundCall, typed
}

func inspectGoDefaultHTTPOutbound(env astutil.GoInspectEnv, sel *ast.SelectorExpr, ln, col int) {
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || (id.Name != "http" && env.Imports[id.Name] != "net/http") {
		return
	}
	if sel.Sel.Name == "Get" || sel.Sel.Name == "Post" || sel.Sel.Name == "Head" || sel.Sel.Name == "PostForm" {
		env.Add(protocol.SigNetMissingTimeout, protocol.DomainNetworkLB, env.Sym, ln, ln, "audit_required", "high",
			fmt.Sprintf("http.%s uses http.DefaultClient which has no timeout", sel.Sel.Name),
			"Use a shared http.Client with explicit Timeout and http.NewRequestWithContext.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-outbound-deadline"
			sig.GoOutboundDeclaration = &protocol.GoOutboundDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "http." + sel.Sel.Name, ContextSource: "http.DefaultClient",
			}
		})
	} else if sel.Sel.Name == "NewRequest" {
		env.Add(protocol.SigNetMissingTimeout, protocol.DomainNetworkLB, env.Sym, ln, ln, "audit_required", "high",
			"http.NewRequest omits upstream context/deadline propagation (use http.NewRequestWithContext)",
			"Construct outbound requests with http.NewRequestWithContext(ctx, ...) so caller cancellation and deadlines propagate.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-outbound-deadline"
			sig.GoOutboundDeclaration = &protocol.GoOutboundDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "http.NewRequest", ContextSource: "request_without_context",
			}
		})
	}
}

func inspectGoOutboundNetCall(env astutil.GoInspectEnv, node *ast.CallExpr, hasCtxParam bool) {
	sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	ln, col := env.Fset.Position(node.Pos()).Line, env.Fset.Position(node.Pos()).Column
	inspectGoDefaultHTTPOutbound(env, sel, ln, col)
	if hasCtxParam && protocol.IsGoContextAcceptingIOCall(sel, env.Imports) && len(node.Args) > 0 {
		if firstArg := ast.Unparen(node.Args[0]); protocol.IsGoDetachedBlankContext(firstArg, env.Imports) {
			env.Add(protocol.SigNetMissingTimeout, protocol.DomainNetworkLB, env.Sym, ln, ln, "audit_required", "high",
				fmt.Sprintf("%s passes context.Background/TODO instead of propagating caller ctx/deadline", protocol.GoNodeText(env.Fset, env.Src, sel)),
				"Propagate the incoming ctx (or derive a bounded child context with context.WithTimeout) into downstream I/O calls.")
			env.Decorate(func(sig *protocol.HighLevelSignal) {
				sig.Capability = "go-detached-caller-context"
				sig.GoOutboundDeclaration = &protocol.GoOutboundDeclaration{
					CallAnchor:             archfacts.Anchor{File: sig.File, Line: ln, Column: col},
					CallKind:               protocol.GoNodeText(env.Fset, env.Src, sel),
					ContextSource:          protocol.GoNodeText(env.Fset, env.Src, firstArg),
					CallerContextParameter: true,
				}
			})
		}
	}
}

func decorateRetryBackoffSignal(env astutil.GoInspectEnv, node *ast.ForStmt, smallCap, cancellable bool, defectReason string) {
	ln, col := env.Fset.Position(node.Pos()).Line, env.Fset.Position(node.Pos()).Column
	env.Decorate(func(sig *protocol.HighLevelSignal) {
		callLine, callName := firstGoBlockingCall(env.Fset, env.Src, node.Body, env.Imports, true)
		if callName == "" || callLine == 0 {
			return
		}
		sig.Capability = "go-retry-backoff"
		sig.GoRetryBackoff = &protocol.GoRetryBackoffDeclaration{
			RetryLoopAnchor:    archfacts.Anchor{File: sig.File, Line: ln, Column: col},
			BlockingCallAnchor: archfacts.Anchor{File: sig.File, Line: callLine, Column: 0},
			SmallCountedCap:    smallCap,
			CancellableWait:    cancellable,
			JitterDefectReason: defectReason,
		}
	})
}

func isGoRetryForHeader(node *ast.ForStmt, loopText, symLow string) bool {
	return node.Cond == nil ||
		strings.Contains(loopText, "retry") || strings.Contains(loopText, "attempt") ||
		strings.Contains(symLow, "retry") || strings.Contains(symLow, "attempt")
}

func inspectGoForNetworkLoop(env astutil.GoInspectEnv, node *ast.ForStmt, isEntryOrConsumer bool, reportedBreaker *bool) {
	loopText := strings.ToLower(protocol.GoNodeText(env.Fset, env.Src, node))
	isRetryLoop := isGoRetryForHeader(node, loopText, strings.ToLower(env.Sym))
	if isRetryLoop && hasGoBlockingCall(node.Body, env.Imports, true) {
		ln := env.Fset.Position(node.Pos()).Line
		smallCap := astutil.GoSmallCountedLoop(node)
		cancellable := astutil.GoHasCancellableWait(node, node.Body, env.Imports)
		if !smallCap || !cancellable {
			env.Add(protocol.SigNetRetryStormOrNoBackoff, protocol.DomainNetworkLB, env.Sym, ln, ln, "audit_required", "high",
				"retry loop invokes remote I/O without a clear small cap and cancellable wait",
				"Cap retry attempts and use a cancellable, jittered backoff between attempts.")
			decorateRetryBackoffSignal(env, node, smallCap, cancellable, "")
		} else if defect, reason := astutil.GoRetryWaitHasJitterDefect(node.Body, loopText, env.Imports); defect {
			env.Add(protocol.SigNetRetryStormOrNoBackoff, protocol.DomainNetworkLB, env.Sym, ln, ln, "audit_required", "high",
				reason, "Apply capped exponential backoff with randomized jitter and a cancellable ctx.Done() wait.")
			decorateRetryBackoffSignal(env, node, true, true, reason)
		}
		return
	}
	if !isRetryLoop && !goLoopHasResilienceGuard(node.Body) {
		emitLoopBulkheadSignal(env, "for", node.Pos(), node.Body, isEntryOrConsumer, reportedBreaker)
	}
}

func emitLoopBulkheadSignal(
	env astutil.GoInspectEnv,
	loopKind string,
	loopPos token.Pos,
	body *ast.BlockStmt,
	isEntryOrConsumer bool,
	reportedBreaker *bool,
) {
	callLine, callName, typed := findDownstreamNetCallLine(env.Fset, env.Src, body, env.Imports, true)
	if callLine == 0 {
		return
	}
	*reportedBreaker = true
	msg := fmt.Sprintf("loop directly fans out downstream call %s without circuit breaker, rate limiter, or semaphore backpressure", callName)
	action := "Guard downstream loop fan-out with a circuit breaker (e.g. gobreaker) and bounded concurrency/rate limit (semaphore / rate.Limiter / errgroup.SetLimit)."
	if loopKind == "range" {
		msg = fmt.Sprintf("range loop directly calls downstream dependency %s without circuit breaker, rate limiter, or backpressure guard", callName)
		action = "Wrap downstream calls with a circuit breaker and concurrency/rate limit to prevent cascading failures."
	}
	env.Add(protocol.SigNetMissingCircuitOrBackpressure, protocol.DomainNetworkLB, env.Sym, callLine, callLine, "audit_required", "high", msg, action)
	if !isEntryOrConsumer && typed {
		lpLine, lpCol := env.Fset.Position(loopPos).Line, env.Fset.Position(loopPos).Column
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-downstream-bulkhead"
			sig.GoDownstreamBulkhead = &protocol.GoDownstreamBulkheadDeclaration{
				LoopKind: loopKind, LoopAnchor: archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
				DownstreamCallAnchor: archfacts.Anchor{File: sig.File, Line: callLine, Column: 0},
				DownstreamCall:       callName,
			}
		})
	}
}

func InspectGoNetworkSignals(env astutil.GoInspectEnv) {
	perf.InspectGoConnPoolSignals(env)
	InspectGoHTTPBodyDrain(env)
	InspectGoRetryAmplification(env)
	InspectGoCircuitBreakerState(env)

	hasCtxParam := protocol.GoFuncHasContextParam(env.Fn)
	isEntryOrConsumer := protocol.IsGoEntryOrConsumerFunc(env.Fn)
	hasGuard := goBlockHasResilienceGuard(env.Fn.Body)
	reportedBreakerInFn := false

	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			inspectGoOutboundNetCall(env, node, hasCtxParam)
		case *ast.ForStmt:
			inspectGoForNetworkLoop(env, node, isEntryOrConsumer, &reportedBreakerInFn)
		case *ast.RangeStmt:
			if !goLoopHasResilienceGuard(node.Body) {
				emitLoopBulkheadSignal(env, "range", node.Pos(), node.Body, isEntryOrConsumer, &reportedBreakerInFn)
			}
		}
		return true
	})

	if isEntryOrConsumer && !hasGuard && !reportedBreakerInFn {
		if callLine, callName, _ := findDownstreamNetCallLine(env.Fset, env.Src, env.Fn.Body, env.Imports, false); callLine > 0 {
			env.Add(protocol.SigNetMissingCircuitOrBackpressure, protocol.DomainNetworkLB, env.Sym, callLine, callLine, "audit_required", "high",
				fmt.Sprintf("handler/consumer %s directly invokes downstream %s without circuit breaker, rate limiter, or bulkhead backpressure", env.Sym, callName),
				"Wrap external downstream calls in a circuit breaker and enforce concurrency/rate backpressure at the ingress boundary.")
		}
	}
}

func collectHTTPResponses(fset *token.FileSet, body *ast.BlockStmt, imports map[string]string) map[*ast.Object]*astutil.GoHTTPResponseFact {
	responses := make(map[*ast.Object]*astutil.GoHTTPResponseFact)
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) == 0 || len(assign.Rhs) != 1 {
			return true
		}
		call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || !protocol.IsGoDownstreamHTTPRPCSelector(sel, imports) {
			return true
		}
		if resp, ok := ast.Unparen(assign.Lhs[0]).(*ast.Ident); ok && resp.Obj != nil {
			responses[resp.Obj] = &astutil.GoHTTPResponseFact{Obj: resp.Obj, Response: assign, BodyLine: fset.Position(call.Pos()).Line}
		}
		return true
	})
	return responses
}

func isBoundedHTTPDrainCall(call *ast.CallExpr, imports map[string]string) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if sel.Sel.Name == "CopyN" || sel.Sel.Name == "LimitReader" {
		return true
	}
	if sel.Sel.Name == "Copy" && len(call.Args) >= 2 {
		return goExprContainsBoundedHTTPReader(call.Args[1], imports)
	}
	return sel.Sel.Name == "ReadAll" && len(call.Args) == 1 && goExprContainsBoundedHTTPReader(call.Args[0], imports)
}

func InspectGoHTTPBodyDrain(env astutil.GoInspectEnv) {
	if env.Fn == nil || env.Fn.Body == nil {
		return
	}
	responses := collectHTTPResponses(env.Fset, env.Fn.Body, env.Imports)
	if len(responses) == 0 {
		return
	}
	returned := applyHTTPBodyOwnership(env.Fset, env.Pf, env.Fn, env.HTTPHelpers, env.Imports, responses)
	for _, fact := range responses {
		if returned[fact.Obj] || (fact.CloseLine > 0 && fact.Bounded) {
			continue
		}
		line := fact.BodyLine
		if fact.CloseLine > 0 {
			line = fact.CloseLine
		}
		env.Add(protocol.SigNetLBHealthcheckOrDrainRisk, protocol.DomainNetworkLB, env.Sym, line, line, "audit_required", "high",
			"HTTP response body is consumed without a bounded drain-and-close ownership path",
			"Bound the response-body drain and close the same response body on every synchronous path.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-http-body-drain-contract"
			sig.GoHTTPBodyDrain = &protocol.GoHTTPBodyDrainDeclaration{
				ResponseAnchor: archfacts.Anchor{File: sig.File, Line: fact.BodyLine, Column: 1},
				BodyAnchor:     archfacts.Anchor{File: sig.File, Line: fact.BodyLine, Column: 1},
				DrainAnchor:    archfacts.Anchor{File: sig.File, Line: fact.DrainLine, Column: 1},
				CloseAnchor:    archfacts.Anchor{File: sig.File, Line: fact.CloseLine, Column: 1},
				DrainBounded:   fact.Bounded, CloseObserved: fact.CloseLine > 0, Operation: "body_drain_contract_broken",
			}
		})
	}
}

func goExprContainsBoundedHTTPReader(expr ast.Expr, imports map[string]string) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "LimitReader" && astutil.GoImportedSelector(sel, imports, "io")
}

func findNestedRetryLoop(outer *ast.ForStmt) (*ast.ForStmt, int64, bool) {
	var inner *ast.ForStmt
	var innerBudget int64
	var innerKnown bool
	ast.Inspect(outer.Body, func(node ast.Node) bool {
		candidate, ok := node.(*ast.ForStmt)
		if !ok || candidate == outer {
			return true
		}
		if inner != nil {
			return false
		}
		if b, known := goRetryBudget(candidate); known {
			inner, innerBudget, innerKnown = candidate, b, true
			return false
		}
		return true
	})
	return inner, innerBudget, innerKnown
}

func checkOuterRetryAmplification(env astutil.GoInspectEnv, outer *ast.ForStmt) bool {
	outerBudget, outerKnown := goRetryBudget(outer)
	if !outerKnown {
		return false
	}
	inner, innerBudget, innerKnown := findNestedRetryLoop(outer)
	if inner == nil || !innerKnown {
		return false
	}
	outerLine, outerCall := firstGoBlockingCall(env.Fset, env.Src, outer.Body, env.Imports, true)
	innerLine, innerCall := firstGoBlockingCall(env.Fset, env.Src, inner.Body, env.Imports, true)
	if outerLine == 0 || innerLine == 0 || outerCall == "" || outerCall != innerCall {
		return false
	}
	line := env.Fset.Position(inner.Pos()).Line
	env.Add(protocol.SigNetRetryStormOrNoBackoff, protocol.DomainNetworkLB, env.Sym, line, line, "audit_required", "high",
		fmt.Sprintf("nested retry layers multiply the same downstream call budget (%d x %d)", outerBudget, innerBudget),
		"Keep one retry owner for the downstream call and enforce a single total attempt budget.")
	outerLinePos := env.Fset.Position(outer.Pos()).Line
	env.Decorate(func(sig *protocol.HighLevelSignal) {
		sig.Capability = "go-retry-multilayer-amplification"
		sig.GoRetryAmplification = &protocol.GoRetryAmplificationDeclaration{
			OuterLoopAnchor:      archfacts.Anchor{File: sig.File, Line: outerLinePos, Column: 1},
			InnerLoopAnchor:      archfacts.Anchor{File: sig.File, Line: line, Column: 1},
			DownstreamCallAnchor: archfacts.Anchor{File: sig.File, Line: innerLine, Column: 1},
			DownstreamCall:       innerCall, OuterBudget: outerBudget, InnerBudget: innerBudget,
		}
	})
	return true
}

func InspectGoRetryAmplification(env astutil.GoInspectEnv) {
	var loops []*ast.ForStmt
	ast.Inspect(env.Fn.Body, func(node ast.Node) bool {
		if loop, ok := node.(*ast.ForStmt); ok {
			low := strings.ToLower(protocol.GoNodeText(env.Fset, env.Src, loop))
			if loop.Cond == nil || strings.Contains(low, "retry") || strings.Contains(low, "attempt") {
				loops = append(loops, loop)
			}
		}
		return true
	})
	for _, outer := range loops {
		if checkOuterRetryAmplification(env, outer) {
			return
		}
	}
}

func goRetryBudget(loop *ast.ForStmt) (int64, bool) {
	if loop == nil {
		return 0, false
	}
	init, ok := loop.Init.(*ast.AssignStmt)
	if !ok || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return 0, false
	}
	cond, ok := loop.Cond.(*ast.BinaryExpr)
	if !ok || cond.Op != token.LSS {
		return 0, false
	}
	id, ok := cond.X.(*ast.Ident)
	if !ok {
		return 0, false
	}
	if lhs, ok := init.Lhs[0].(*ast.Ident); ok && lhs.Obj == id.Obj {
		return parseGoIntLitValue(cond.Y)
	}
	return 0, false
}

func parseGoIntLitValue(expr ast.Expr) (int64, bool) { return astutil.ParseGoIntLit(expr) }

func collectTypedNetReceivers(fn *ast.FuncDecl) map[*ast.Object]bool {
	typedReceivers := make(map[*ast.Object]bool)
	if fn.Type.Params == nil {
		return typedReceivers
	}
	for _, field := range fn.Type.Params.List {
		typ := strings.ToLower(protocol.GoExprIdent(field.Type))
		if !strings.Contains(typ, "http.client") && !strings.Contains(typ, "grpc.client") && !strings.Contains(typ, "clientconn") {
			continue
		}
		for _, name := range field.Names {
			typedReceivers[name.Obj] = true
		}
	}
	return typedReceivers
}

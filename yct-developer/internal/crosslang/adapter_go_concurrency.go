package crosslang

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func goFuncHasContextParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		if goExprIdent(p.Type) == "context.Context" {
			return true
		}
	}
	return false
}

func hasEntryFrameworkParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		tn := strings.ToLower(goExprIdent(p.Type))
		if strings.Contains(tn, "http.responsewriter") || strings.Contains(tn, "gin.context") ||
			strings.Contains(tn, "echo.context") || strings.Contains(tn, "fiber.ctx") {
			return true
		}
	}
	return false
}

func isGoEntryOrConsumerFunc(fn *ast.FuncDecl) bool {
	if fn == nil {
		return false
	}
	name := fn.Name.Name
	lowName := strings.ToLower(name)
	if name == "ServeHTTP" || strings.HasPrefix(lowName, "handle") || strings.HasPrefix(lowName, "consume") ||
		strings.HasPrefix(lowName, "onmessage") || strings.HasPrefix(lowName, "processmessage") {
		return true
	}
	return hasEntryFrameworkParam(fn)
}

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
			if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && isGoDownstreamHTTPRPCSelector(sel, imports) {
				foundLine = fset.Position(x.Pos()).Line
				foundCall = goNodeText(fset, src, sel)
				typed = isGoTypedDownstreamHTTPRPCSelector(sel, imports)
				return false
			}
		}
		return true
	})
	return foundLine, foundCall, typed
}

func inspectGoDefaultHTTPOutbound(env goInspectEnv, sel *ast.SelectorExpr, ln, col int) {
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || (id.Name != "http" && env.imports[id.Name] != "net/http") {
		return
	}
	if sel.Sel.Name == "Get" || sel.Sel.Name == "Post" || sel.Sel.Name == "Head" || sel.Sel.Name == "PostForm" {
		env.add(SigNetMissingTimeout, DomainNetworkLB, env.sym, ln, ln, "audit_required", "high",
			fmt.Sprintf("http.%s uses http.DefaultClient which has no timeout", sel.Sel.Name),
			"Use a shared http.Client with explicit Timeout and http.NewRequestWithContext.")
		env.decorate(func(sig *HighLevelSignal) {
			sig.Capability = "go-outbound-deadline"
			sig.GoOutboundDeclaration = &GoOutboundDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "http." + sel.Sel.Name, ContextSource: "http.DefaultClient",
			}
		})
	} else if sel.Sel.Name == "NewRequest" {
		env.add(SigNetMissingTimeout, DomainNetworkLB, env.sym, ln, ln, "audit_required", "high",
			"http.NewRequest omits upstream context/deadline propagation (use http.NewRequestWithContext)",
			"Construct outbound requests with http.NewRequestWithContext(ctx, ...) so caller cancellation and deadlines propagate.")
		env.decorate(func(sig *HighLevelSignal) {
			sig.Capability = "go-outbound-deadline"
			sig.GoOutboundDeclaration = &GoOutboundDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "http.NewRequest", ContextSource: "request_without_context",
			}
		})
	}
}

func inspectGoOutboundNetCall(env goInspectEnv, node *ast.CallExpr, hasCtxParam bool) {
	sel, ok := ast.Unparen(node.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	ln, col := env.fset.Position(node.Pos()).Line, env.fset.Position(node.Pos()).Column
	inspectGoDefaultHTTPOutbound(env, sel, ln, col)
	if hasCtxParam && isGoContextAcceptingIOCall(sel, env.imports) && len(node.Args) > 0 {
		if firstArg := ast.Unparen(node.Args[0]); isGoDetachedBlankContext(firstArg, env.imports) {
			env.add(SigNetMissingTimeout, DomainNetworkLB, env.sym, ln, ln, "audit_required", "high",
				fmt.Sprintf("%s passes context.Background/TODO instead of propagating caller ctx/deadline", goNodeText(env.fset, env.src, sel)),
				"Propagate the incoming ctx (or derive a bounded child context with context.WithTimeout) into downstream I/O calls.")
			env.decorate(func(sig *HighLevelSignal) {
				sig.Capability = "go-detached-caller-context"
				sig.GoOutboundDeclaration = &GoOutboundDeclaration{
					CallAnchor:             archfacts.Anchor{File: sig.File, Line: ln, Column: col},
					CallKind:               goNodeText(env.fset, env.src, sel),
					ContextSource:          goNodeText(env.fset, env.src, firstArg),
					CallerContextParameter: true,
				}
			})
		}
	}
}

func decorateRetryBackoffSignal(env goInspectEnv, node *ast.ForStmt, smallCap, cancellable bool, defectReason string) {
	ln, col := env.fset.Position(node.Pos()).Line, env.fset.Position(node.Pos()).Column
	env.decorate(func(sig *HighLevelSignal) {
		callLine, callName := firstGoBlockingCall(env.fset, env.src, node.Body, env.imports, true)
		if callName == "" || callLine == 0 {
			return
		}
		sig.Capability = "go-retry-backoff"
		sig.GoRetryBackoff = &GoRetryBackoffDeclaration{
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

func inspectGoForNetworkLoop(env goInspectEnv, node *ast.ForStmt, isEntryOrConsumer bool, reportedBreaker *bool) {
	loopText := strings.ToLower(goNodeText(env.fset, env.src, node))
	isRetryLoop := isGoRetryForHeader(node, loopText, strings.ToLower(env.sym))
	if isRetryLoop && hasGoBlockingCall(node.Body, env.imports, true) {
		ln := env.fset.Position(node.Pos()).Line
		smallCap := goSmallCountedLoop(node)
		cancellable := goHasCancellableWait(node, node.Body, env.imports)
		if !smallCap || !cancellable {
			env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, env.sym, ln, ln, "audit_required", "high",
				"retry loop invokes remote I/O without a clear small cap and cancellable wait",
				"Cap retry attempts and use a cancellable, jittered backoff between attempts.")
			decorateRetryBackoffSignal(env, node, smallCap, cancellable, "")
		} else if defect, reason := goRetryWaitHasJitterDefect(node.Body, loopText, env.imports); defect {
			env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, env.sym, ln, ln, "audit_required", "high",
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
	env goInspectEnv,
	loopKind string,
	loopPos token.Pos,
	body *ast.BlockStmt,
	isEntryOrConsumer bool,
	reportedBreaker *bool,
) {
	callLine, callName, typed := findDownstreamNetCallLine(env.fset, env.src, body, env.imports, true)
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
	env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, env.sym, callLine, callLine, "audit_required", "high", msg, action)
	if !isEntryOrConsumer && typed {
		lpLine, lpCol := env.fset.Position(loopPos).Line, env.fset.Position(loopPos).Column
		env.decorate(func(sig *HighLevelSignal) {
			sig.Capability = "go-downstream-bulkhead"
			sig.GoDownstreamBulkhead = &GoDownstreamBulkheadDeclaration{
				LoopKind: loopKind, LoopAnchor: archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
				DownstreamCallAnchor: archfacts.Anchor{File: sig.File, Line: callLine, Column: 0},
				DownstreamCall:       callName,
			}
		})
	}
}

func inspectGoNetworkSignals(env goInspectEnv) {
	inspectGoConnPoolSignals(env)
	inspectGoHTTPBodyDrain(env)
	inspectGoRetryAmplification(env)
	inspectGoCircuitBreakerState(env)

	hasCtxParam := goFuncHasContextParam(env.fn)
	isEntryOrConsumer := isGoEntryOrConsumerFunc(env.fn)
	hasGuard := goBlockHasResilienceGuard(env.fn.Body)
	reportedBreakerInFn := false

	ast.Inspect(env.fn.Body, func(n ast.Node) bool {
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
		if callLine, callName, _ := findDownstreamNetCallLine(env.fset, env.src, env.fn.Body, env.imports, false); callLine > 0 {
			env.add(SigNetMissingCircuitOrBackpressure, DomainNetworkLB, env.sym, callLine, callLine, "audit_required", "high",
				fmt.Sprintf("handler/consumer %s directly invokes downstream %s without circuit breaker, rate limiter, or bulkhead backpressure", env.sym, callName),
				"Wrap external downstream calls in a circuit breaker and enforce concurrency/rate backpressure at the ingress boundary.")
		}
	}
}

func collectHTTPResponses(fset *token.FileSet, body *ast.BlockStmt, imports map[string]string) map[*ast.Object]*goHTTPResponseFact {
	responses := make(map[*ast.Object]*goHTTPResponseFact)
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
		if !ok || !isGoDownstreamHTTPRPCSelector(sel, imports) {
			return true
		}
		if resp, ok := ast.Unparen(assign.Lhs[0]).(*ast.Ident); ok && resp.Obj != nil {
			responses[resp.Obj] = &goHTTPResponseFact{obj: resp.Obj, response: assign, bodyLine: fset.Position(call.Pos()).Line}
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

func inspectGoHTTPBodyDrain(env goInspectEnv) {
	if env.fn == nil || env.fn.Body == nil {
		return
	}
	responses := collectHTTPResponses(env.fset, env.fn.Body, env.imports)
	if len(responses) == 0 {
		return
	}
	returned := applyHTTPBodyOwnership(env.fset, env.pf, env.fn, env.httpHelpers, env.imports, responses)
	for _, fact := range responses {
		if returned[fact.obj] || (fact.closeLine > 0 && fact.bounded) {
			continue
		}
		line := fact.bodyLine
		if fact.closeLine > 0 {
			line = fact.closeLine
		}
		env.add(SigNetLBHealthcheckOrDrainRisk, DomainNetworkLB, env.sym, line, line, "audit_required", "high",
			"HTTP response body is consumed without a bounded drain-and-close ownership path",
			"Bound the response-body drain and close the same response body on every synchronous path.")
		env.decorate(func(sig *HighLevelSignal) {
			sig.Capability = "go-http-body-drain-contract"
			sig.GoHTTPBodyDrain = &GoHTTPBodyDrainDeclaration{
				ResponseAnchor: archfacts.Anchor{File: sig.File, Line: fact.bodyLine, Column: 1},
				BodyAnchor:     archfacts.Anchor{File: sig.File, Line: fact.bodyLine, Column: 1},
				DrainAnchor:    archfacts.Anchor{File: sig.File, Line: fact.drainLine, Column: 1},
				CloseAnchor:    archfacts.Anchor{File: sig.File, Line: fact.closeLine, Column: 1},
				DrainBounded:   fact.bounded, CloseObserved: fact.closeLine > 0, Operation: "body_drain_contract_broken",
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
	return ok && sel.Sel.Name == "LimitReader" && goImportedSelector(sel, imports, "io")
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

func checkOuterRetryAmplification(env goInspectEnv, outer *ast.ForStmt) bool {
	outerBudget, outerKnown := goRetryBudget(outer)
	if !outerKnown {
		return false
	}
	inner, innerBudget, innerKnown := findNestedRetryLoop(outer)
	if inner == nil || !innerKnown {
		return false
	}
	outerLine, outerCall := firstGoBlockingCall(env.fset, env.src, outer.Body, env.imports, true)
	innerLine, innerCall := firstGoBlockingCall(env.fset, env.src, inner.Body, env.imports, true)
	if outerLine == 0 || innerLine == 0 || outerCall == "" || outerCall != innerCall {
		return false
	}
	line := env.fset.Position(inner.Pos()).Line
	env.add(SigNetRetryStormOrNoBackoff, DomainNetworkLB, env.sym, line, line, "audit_required", "high",
		fmt.Sprintf("nested retry layers multiply the same downstream call budget (%d x %d)", outerBudget, innerBudget),
		"Keep one retry owner for the downstream call and enforce a single total attempt budget.")
	outerLinePos := env.fset.Position(outer.Pos()).Line
	env.decorate(func(sig *HighLevelSignal) {
		sig.Capability = "go-retry-multilayer-amplification"
		sig.GoRetryAmplification = &GoRetryAmplificationDeclaration{
			OuterLoopAnchor:      archfacts.Anchor{File: sig.File, Line: outerLinePos, Column: 1},
			InnerLoopAnchor:      archfacts.Anchor{File: sig.File, Line: line, Column: 1},
			DownstreamCallAnchor: archfacts.Anchor{File: sig.File, Line: innerLine, Column: 1},
			DownstreamCall:       innerCall, OuterBudget: outerBudget, InnerBudget: innerBudget,
		}
	})
	return true
}

func inspectGoRetryAmplification(env goInspectEnv) {
	var loops []*ast.ForStmt
	ast.Inspect(env.fn.Body, func(node ast.Node) bool {
		if loop, ok := node.(*ast.ForStmt); ok {
			low := strings.ToLower(goNodeText(env.fset, env.src, loop))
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

func parseGoIntLitValue(expr ast.Expr) (int64, bool) { return parseGoIntLit(expr) }

func collectTypedNetReceivers(fn *ast.FuncDecl) map[*ast.Object]bool {
	typedReceivers := make(map[*ast.Object]bool)
	if fn.Type.Params == nil {
		return typedReceivers
	}
	for _, field := range fn.Type.Params.List {
		typ := strings.ToLower(goExprIdent(field.Type))
		if !strings.Contains(typ, "http.client") && !strings.Contains(typ, "grpc.client") && !strings.Contains(typ, "clientconn") {
			continue
		}
		for _, name := range field.Names {
			typedReceivers[name.Obj] = true
		}
	}
	return typedReceivers
}

package arch

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"
)

func isIgnoredRouteIdentName(name string) bool {
	switch name {
	case "tok", "token", "text", "recv", "lt":
		return true
	}
	return false
}

func isIgnoredRouteSelectorName(sel, base, rawType string) bool {
	switch sel {
	case "name", "pos", "end", "string", "error", "len", "cap":
		return rawType == "" || strings.HasPrefix(rawType, "ast.") || len(base) <= 2
	case "tok", "token", "text", "op", "obj":
		return true
	case "kind":
		return base == "lit" || strings.HasPrefix(rawType, "ast.")
	case "tag":
		return strings.Contains(base, "yaml")
	}
	return false
}

func qualifyArchitectureRouteKey(expr ast.Expr, varTypes map[string]string) string {
	switch node := ast.Unparen(expr).(type) {
	case *ast.Ident:
		name := strings.ToLower(strings.ReplaceAll(node.Name, "_", ""))
		if isIgnoredRouteIdentName(name) {
			return ""
		}
		return name
	case *ast.SelectorExpr:
		baseRaw := protocol.GoExprIdent(node.X)
		base := qualifyArchitectureRouteKey(node.X, varTypes)
		rawType := varTypes[baseRaw]
		if rawType != "" {
			base = strings.ToLower(strings.ReplaceAll(rawType, "_", ""))
		}
		sel := strings.ToLower(strings.ReplaceAll(node.Sel.Name, "_", ""))
		if isIgnoredRouteSelectorName(sel, base, rawType) {
			return ""
		}
		if base != "" {
			return base + "." + sel
		}
		return sel
	default:
		return ""
	}
}

type routeSiteGroup struct {
	symbol string
	lines  []int
}

func collectFuncRoutingSites(fn *ast.FuncDecl, fset *token.FileSet, groups map[string]*routeSiteGroup) {
	varTypes := collectGoFuncVarTypes(fn)
	// 整条 if/else if 只算一个分派点。
	tails := map[*ast.IfStmt]bool{}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		var key string
		switch branch := node.(type) {
		case *ast.SwitchStmt:
			key = switchRouteKey(branch, varTypes)
		case *ast.IfStmt:
			if next, ok := branch.Else.(*ast.IfStmt); ok {
				tails[next] = true
			}
			if !tails[branch] {
				key = comparisonRouteKey(branch.Cond, varTypes)
			}
		}
		if key == "" || hasArchitectureRegistryEvidence(fn, key, varTypes) {
			return true
		}
		if groups[key] == nil {
			groups[key] = &routeSiteGroup{symbol: protocol.GoFuncQualifiedName(fn)}
		}
		groups[key].lines = append(groups[key].lines, fset.Position(node.Pos()).Line)
		return true
	})
}

func formatRepeatedRoutingSignal(key string, g *routeSiteGroup, add architectureFinding) protocol.HighLevelSignal {
	sig := add(protocol.SigArchFactoryRegistryGap, g.symbol, g.lines[0], g.lines[len(g.lines)-1],
		fmt.Sprintf("%d dispatch sites route on %q without a keyed registry (lines %v)", len(g.lines), key, g.lines),
		"Centralize variant selection behind a single policy or keyed registry.")
	sig.Lines = append([]int(nil), g.lines...)
	return sig
}

func repeatedRouting(file *ast.File, fset *token.FileSet, add architectureFinding) []protocol.HighLevelSignal {
	groups := map[string]*routeSiteGroup{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			collectFuncRoutingSites(fn, fset, groups)
		}
	}
	var out []protocol.HighLevelSignal
	for key, g := range groups {
		if len(g.lines) >= 3 {
			out = append(out, formatRepeatedRoutingSignal(key, g, add))
		}
	}
	return out
}

func isBoolReturnCaseClause(cc *ast.CaseClause) bool {
	if len(cc.Body) != 1 {
		return false
	}
	ret, ok := cc.Body[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	value := protocol.GoExprIdent(ret.Results[0])
	return value == "true" || value == "false"
}

func caseClauseRouteKey(sw *ast.SwitchStmt, cc *ast.CaseClause, varTypes map[string]string) (key string, stop bool) {
	for _, expr := range cc.List {
		if se, okSE := ast.Unparen(expr).(*ast.SelectorExpr); okSE && protocol.GoExprIdent(se.X) == "token" {
			return "", true
		}
		if sw.Tag == nil {
			if k := comparisonRouteKey(expr, varTypes); k != "" {
				return k, true
			}
			continue
		}
		if routeValue(expr) {
			return qualifyArchitectureRouteKey(sw.Tag, varTypes), true
		}
	}
	return "", false
}

func switchRouteKey(sw *ast.SwitchStmt, varTypes map[string]string) string {
	for _, stmt := range sw.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok || isBoolReturnCaseClause(cc) {
			continue
		}
		if key, stop := caseClauseRouteKey(sw, cc, varTypes); stop {
			return key
		}
	}
	return ""
}

func comparisonRouteKey(expr ast.Expr, varTypes map[string]string) string {
	cond, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return ""
	}
	if cond.Op == token.LAND || cond.Op == token.LOR {
		if key := comparisonRouteKey(cond.X, varTypes); key != "" {
			return key
		}
		return comparisonRouteKey(cond.Y, varTypes)
	}
	if cond.Op == token.EQL && routeValue(cond.Y) {
		return qualifyArchitectureRouteKey(cond.X, varTypes)
	}
	return ""
}

func routeValue(expr ast.Expr) bool {
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING && protocol.GoLiteralValue(x) != "" || x.Kind == token.INT && x.Value != "0"
	case *ast.Ident:
		return x.Name != "nil" && x.Name != "true" && x.Name != "false" && (x.Obj == nil || x.Obj.Kind == ast.Con)
	case *ast.SelectorExpr:
		return x.Sel.IsExported()
	}
	return false
}

func hasArchitectureRegistryEvidence(fn *ast.FuncDecl, key string, varTypes map[string]string) bool {
	found := false
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if found {
			return false
		}
		switch x := node.(type) {
		case *ast.IndexExpr:
			if qualifyArchitectureRouteKey(x.Index, varTypes) == key || normalizeArchitectureIdent(x.Index) == key {
				switch normalizeArchitectureIdent(x.X) {
				case "registry", "handlers", "providers", "sources", "factories", "dispatch", "strategies":
					found = true
				}
			}
		case *ast.CallExpr:
			switch normalizeArchitectureIdent(x.Fun) {
			case "lookup", "resolve", "factory", "register":
				for _, arg := range x.Args {
					if qualifyArchitectureRouteKey(arg, varTypes) == key || normalizeArchitectureIdent(arg) == key {
						found = true
					}
				}
			}
		}
		return !found
	})
	return found
}

type archTransitionEvent struct {
	fn              *ast.FuncDecl
	retry           bool
	replay          bool
	hasIntermediate bool
}

func collectTransitionEvents(file *ast.File, stateExpr func(ast.Expr) bool) ([]archTransitionEvent, []archTransitionEvent) {
	var retries, replays []archTransitionEvent
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := strings.ToLower(fn.Name.Name)
		retry := strings.Contains(fnName, "retry") || architectureNodeHasKeyword(fn.Body, "retry")
		replay := strings.Contains(fnName, "replay") || architectureNodeHasKeyword(fn.Body, "replay", "redrive", "resubmit")
		if (!retry && !replay) || !architectureFunctionHasStateTransition(fn, stateExpr) {
			continue
		}
		ev := archTransitionEvent{fn: fn, retry: retry, replay: replay, hasIntermediate: architectureNodeHasKeyword(fn.Body, "inflight")}
		if retry {
			retries = append(retries, ev)
		}
		if replay {
			replays = append(replays, ev)
		}
	}
	return retries, replays
}

func splitIntermediatePresence(events []archTransitionEvent) (with, without *archTransitionEvent) {
	for i := range events {
		if events[i].hasIntermediate && with == nil {
			with = &events[i]
		}
		if !events[i].hasIntermediate && without == nil {
			without = &events[i]
		}
	}
	return with, without
}

func inspectIntraTransitionBranch(node ast.Node, stateExpr func(ast.Expr) bool, withState, withoutState *ast.Node) {
	if !architectureNodeHasKeyword(node, "retry", "replay", "redrive", "resubmit") || !architectureNodeHasStateTransition(node, stateExpr) {
		return
	}
	if architectureNodeHasKeyword(node, "inflight") {
		*withState = node
	} else if *withoutState == nil {
		*withoutState = node
	}
}

func findIntraFuncTransitionAsymmetry(
	fn *ast.FuncDecl,
	fset *token.FileSet,
	stateExpr func(ast.Expr) bool,
	seen map[int]bool,
	add architectureFinding,
) []protocol.HighLevelSignal {
	if !architectureNodeHasKeyword(fn.Body, "retry") || !architectureNodeHasKeyword(fn.Body, "replay") || !architectureNodeHasKeyword(fn.Body, "inflight") {
		return nil
	}
	var withState, withoutState ast.Node
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if _, ok := node.(*ast.IfStmt); ok {
			inspectIntraTransitionBranch(node, stateExpr, &withState, &withoutState)
		} else if _, ok := node.(*ast.CaseClause); ok {
			inspectIntraTransitionBranch(node, stateExpr, &withState, &withoutState)
		}
		return true
	})
	if withState == nil || withoutState == nil {
		return nil
	}
	line := fset.Position(withoutState.Pos()).Line
	if seen[line] {
		return nil
	}
	seen[line] = true
	return []protocol.HighLevelSignal{add(
		protocol.SigArchStateTransitionAsymmetry, fn.Name.Name, line, line,
		"retry and replay-like branches are asymmetric: one branch includes IN_FLIGHT while another omits it",
		"Make retry and replay-like branches use the same explicit intermediate-state transition table.",
	)}
}

func findArchitectureTransitionAsymmetry(
	file *ast.File,
	fset *token.FileSet,
	_ string,
	stateExpr func(ast.Expr) bool,
	add func(string, string, int, int, string, string) protocol.HighLevelSignal,
) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	retries, replays := collectTransitionEvents(file, stateExpr)
	if len(retries) > 0 && len(replays) > 0 {
		retryWith, retryWithout := splitIntermediatePresence(retries)
		replayWith, replayWithout := splitIntermediatePresence(replays)
		if (retryWith != nil || replayWith != nil) && (retryWithout != nil || replayWithout != nil) {
			missing := retryWithout
			if missing == nil {
				missing = replayWithout
			}
			line := fset.Position(missing.fn.Pos()).Line
			out = append(out, add(
				protocol.SigArchStateTransitionAsymmetry, missing.fn.Name.Name, line, line,
				"retry and replay-like transition functions are asymmetric: one path includes the named IN_FLIGHT intermediate state while another omits it",
				"Make retry, replay, redrive, and resubmit transitions pass through the same IN_FLIGHT state before terminal handling.",
			))
		}
	}
	seen := make(map[int]bool)
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			out = append(out, findIntraFuncTransitionAsymmetry(fn, fset, stateExpr, seen, add)...)
		}
	}
	return out
}

func architectureFunctionHasStateTransition(fn *ast.FuncDecl, stateExpr func(ast.Expr) bool) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	return architectureNodeHasStateTransition(fn.Body, stateExpr)
}

func architectureNodeHasStateTransition(node ast.Node, stateExpr func(ast.Expr) bool) bool {
	found := false
	ast.Inspect(node, func(child ast.Node) bool {
		if found {
			return false
		}
		switch n := child.(type) {
		case *ast.SwitchStmt:
			found = n.Tag != nil && stateExpr(n.Tag)
		case *ast.BinaryExpr:
			found = (n.Op == token.EQL || n.Op == token.NEQ) && (stateExpr(n.X) || stateExpr(n.Y))
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if stateExpr(lhs) {
					found = true
					break
				}
			}
		}
		return !found
	})
	return found
}

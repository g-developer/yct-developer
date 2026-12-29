package astutil

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

func goReceiveExpr(expr ast.Expr) ast.Expr {
	if recv, ok := ast.Unparen(expr).(*ast.UnaryExpr); ok && recv.Op == token.ARROW {
		return ast.Unparen(recv.X)
	}
	return nil
}

func goReceiveCase(clause *ast.CommClause) ast.Expr {
	switch stmt := clause.Comm.(type) {
	case *ast.ExprStmt:
		return goReceiveExpr(stmt.X)
	case *ast.AssignStmt:
		if len(stmt.Rhs) == 1 {
			return goReceiveExpr(stmt.Rhs[0])
		}
	}
	return nil
}

func goStopReceive(expr ast.Expr) bool {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 0 {
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Done"
	}
	var name string
	switch x := expr.(type) {
	case *ast.Ident:
		name = x.Name
	case *ast.SelectorExpr:
		name = x.Sel.Name
	}
	name = strings.ToLower(strings.ReplaceAll(name, "_", ""))
	name = strings.TrimSuffix(strings.TrimSuffix(name, "channel"), "ch")
	switch name {
	case "done", "stop", "quit", "shutdown", "cancel", "stopc", "donec", "quitc":
		return true
	}
	return false
}

func goCaseExitsLoop(body []ast.Stmt, loop ast.Stmt) bool {
	for _, stmt := range body {
		switch x := stmt.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.BranchStmt:
			if x.Tok == token.BREAK && x.Label != nil && x.Label.Obj != nil {
				label, _ := x.Label.Obj.Decl.(*ast.LabeledStmt)
				return label != nil && label.Stmt == loop
			}
			return false
		}
	}
	return false
}

// goLoopSelects inspects only selects executed at the current loop level.
func goLoopSelects(body *ast.BlockStmt, visit func(*ast.SelectStmt) bool) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		if found {
			return false
		}
		switch x := node.(type) {
		case *ast.FuncLit, *ast.ForStmt, *ast.RangeStmt:
			return false
		case *ast.SelectStmt:
			found = visit(x)
			return false
		}
		return true
	})
	return found
}

func GoLoopHasStop(loop *ast.ForStmt) bool {
	return goLoopSelects(loop.Body, func(sel *ast.SelectStmt) bool {
		for _, stmt := range sel.Body.List {
			clause, ok := stmt.(*ast.CommClause)
			if !ok {
				continue
			}
			if goStopReceive(goReceiveCase(clause)) && goCaseExitsLoop(clause.Body, loop) {
				return true
			}
		}
		return false
	})
}

func isTimeAfterExpr(call *ast.CallExpr, imports map[string]string) bool {
	fn, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := fn.X.(*ast.Ident)
	return ok && pkg.Obj == nil && imports[pkg.Name] == "time" && fn.Sel.Name == "After"
}

func isTimeNewTimerChanExpr(sel *ast.SelectorExpr, imports map[string]string) bool {
	timer, ok := sel.X.(*ast.Ident)
	if !ok || timer.Obj == nil || sel.Sel.Name != "C" {
		return false
	}
	init, ok := timer.Obj.Decl.(*ast.AssignStmt)
	if !ok || len(init.Rhs) != 1 {
		return false
	}
	call, ok := init.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := fn.X.(*ast.Ident)
	return ok && pkg.Obj == nil && imports[pkg.Name] == "time" && fn.Sel.Name == "NewTimer"
}

func isTimerWaitExpr(expr ast.Expr, imports map[string]string) bool {
	switch x := expr.(type) {
	case *ast.CallExpr:
		return isTimeAfterExpr(x, imports)
	case *ast.SelectorExpr:
		return isTimeNewTimerChanExpr(x, imports)
	default:
		return false
	}
}

func GoHasCancellableWait(loop ast.Stmt, body *ast.BlockStmt, imports map[string]string) bool {
	return goLoopSelects(body, func(sel *ast.SelectStmt) bool {
		var stop, wait bool
		for _, stmt := range sel.Body.List {
			clause, ok := stmt.(*ast.CommClause)
			if !ok || clause.Comm == nil {
				return false
			}
			expr := goReceiveCase(clause)
			if goStopReceive(expr) && goCaseExitsLoop(clause.Body, loop) {
				stop = true
			}
			if isTimerWaitExpr(expr, imports) {
				wait = true
			}
		}
		return stop && wait
	})
}

func goSmallRetryLimit(expr ast.Expr) bool {
	if id, ok := expr.(*ast.Ident); ok && id.Obj != nil && id.Obj.Kind == ast.Con {
		if spec, ok := id.Obj.Decl.(*ast.ValueSpec); ok && len(spec.Values) == 1 && len(spec.Names) == 1 {
			expr = spec.Values[0]
		}
	}
	literal, ok := expr.(*ast.BasicLit)
	if !ok || literal.Kind != token.INT {
		return false
	}
	n, err := strconv.ParseInt(literal.Value, 0, 64)
	return err == nil && n > 0 && n <= 10
}

func matchLoopInitCondPost(loop *ast.ForStmt) (init *ast.AssignStmt, cond *ast.BinaryExpr, post *ast.IncDecStmt, ok bool) {
	init, a := loop.Init.(*ast.AssignStmt)
	cond, b := loop.Cond.(*ast.BinaryExpr)
	post, c := loop.Post.(*ast.IncDecStmt)
	if !a || !b || !c || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return nil, nil, nil, false
	}
	if cond.Op != token.LSS || post.Tok != token.INC || !goSmallRetryLimit(cond.Y) {
		return nil, nil, nil, false
	}
	return init, cond, post, true
}

func smallCountedLoopIndex(loop *ast.ForStmt) *ast.Object {
	init, cond, post, ok := matchLoopInitCondPost(loop)
	if !ok {
		return nil
	}
	index, okIdx := init.Lhs[0].(*ast.Ident)
	check, okChk := cond.X.(*ast.Ident)
	increment, okInc := post.X.(*ast.Ident)
	zero, okZero := init.Rhs[0].(*ast.BasicLit)
	if !okIdx || !okChk || !okInc || !okZero || index.Obj == nil {
		return nil
	}
	if index.Obj != check.Obj || index.Obj != increment.Obj || zero.Kind != token.INT || zero.Value != "0" {
		return nil
	}
	return index.Obj
}

func loopIndexMutated(node ast.Node, indexObj *ast.Object) bool {
	matchesIndex := func(expr ast.Expr) bool {
		id, ok := ast.Unparen(expr).(*ast.Ident)
		return ok && id.Obj == indexObj
	}
	switch x := node.(type) {
	case *ast.AssignStmt:
		for _, target := range x.Lhs {
			if matchesIndex(target) {
				return true
			}
		}
	case *ast.IncDecStmt:
		return matchesIndex(x.X)
	case *ast.UnaryExpr:
		return x.Op == token.AND && matchesIndex(x.X)
	}
	return false
}

func GoSmallCountedLoop(loop *ast.ForStmt) bool {
	indexObj := smallCountedLoopIndex(loop)
	if indexObj == nil {
		return false
	}
	stable := true
	ast.Inspect(loop.Body, func(node ast.Node) bool {
		if loopIndexMutated(node, indexObj) {
			stable = false
		}
		return stable
	})
	return stable
}

func hasTimeConstWaitCall(body *ast.BlockStmt, imports map[string]string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := ast.Unparen(sel.X).(*ast.Ident)
		if !ok || imports[pkg.Name] != "time" {
			return true
		}
		if sel.Sel.Name == "After" || sel.Sel.Name == "NewTimer" || sel.Sel.Name == "Sleep" {
			if d, okD := ParseGoDurationExpr(call.Args[0]); okD && d > 0 {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

var (
	retryJitterHints     = []string{"jitter", "rand.", "random", "fuzz"}
	retryDetBackoffHints = []string{"*= 2", "*=2", "* 2", "1 <<", "1<<", "math.pow(2"}
)

// goRetryWaitHasJitterDefect checks whether a cancellable wait inside a retry loop uses
// either a fixed constant duration literal (no backoff, no jitter) or deterministic exponential
// backoff (`delay *= 2`, `1 << attempt`, etc.) without any jitter/randomization.
// Opaque precomputed variables like `time.After(delay)` without explicit deterministic scaling
// return false so safe callers passing jittered durations incur zero false positives.
func GoRetryWaitHasJitterDefect(body *ast.BlockStmt, bodyLow string, imports map[string]string) (bool, string) {
	if body == nil || protocol.HasAnySubstring(bodyLow, retryJitterHints) {
		return false, ""
	}
	if hasTimeConstWaitCall(body, imports) {
		return true, "retry loop uses a fixed constant wait duration without exponential backoff or jitter (synchronized retry storm risk)"
	}
	if protocol.HasAnySubstring(bodyLow, retryDetBackoffHints) {
		return true, "retry loop applies deterministic exponential backoff without jitter (thundering herd risk)"
	}
	return false, ""
}

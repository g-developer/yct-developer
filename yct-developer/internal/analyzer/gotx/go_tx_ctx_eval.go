package gotx

import (
	"go/ast"
	"go/token"
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func evalTxCtxExpr(tr *txCtxTracker, e ast.Expr) ctxSafetyState {
	if e == nil {
		return ctxSafetyState{status: ctxStatusNilParent, originParam: -1}
	}
	e = ast.Unparen(e)
	switch x := e.(type) {
	case *ast.Ident:
		return evalTxCtxIdent(tr, x)
	case *ast.CallExpr:
		return evalTxCtxCall(tr, x)
	}
	return ctxSafetyState{originParam: -1}
}

func evalTxCtxIdent(tr *txCtxTracker, id *ast.Ident) ctxSafetyState {
	if id.Name == "nil" || tr.nilVars[id.Name] {
		return ctxSafetyState{status: ctxStatusNilParent, originParam: -1}
	}
	if st, ok := tr.vars[id.Name]; ok {
		return st
	}
	return ctxSafetyState{originParam: -1}
}

func evalTxCtxCall(tr *txCtxTracker, call *ast.CallExpr) ctxSafetyState {
	callee := astcore.ExprName(call.Fun)
	switch callee {
	case "context.Background":
		return ctxSafetyState{status: ctxStatusSafe, originParam: -1}
	case "context.WithoutCancel":
		return evalTxWithoutCancel(tr, call)
	case "context.WithTimeout", "context.WithTimeoutCause":
		return evalTxWithTimeout(tr, call)
	case "context.WithDeadline", "context.WithDeadlineCause":
		return evalTxWithDeadline(tr, call)
	case "context.WithCancel", "context.WithCancelCause", "context.WithValue":
		if len(call.Args) == 0 {
			return ctxSafetyState{originParam: -1}
		}
		return evalTxCtxExpr(tr, call.Args[0])
	}
	return ctxSafetyState{originParam: -1}
}

func evalTxWithoutCancel(tr *txCtxTracker, call *ast.CallExpr) ctxSafetyState {
	if len(call.Args) == 0 {
		return ctxSafetyState{status: ctxStatusNilParent, originParam: -1}
	}
	parent := ast.Unparen(call.Args[0])
	if id, ok := parent.(*ast.Ident); ok {
		if id.Name == "nil" || tr.nilVars[id.Name] {
			return ctxSafetyState{status: ctxStatusNilParent, originParam: -1}
		}
		if pIdx, isParam := tr.paramIdx[id.Name]; isParam && !tr.nonNilParams[pIdx] {
			return ctxSafetyState{status: ctxStatusSafe, originParam: pIdx}
		}
	}
	return ctxSafetyState{status: ctxStatusSafe, originParam: -1}
}

func evalTxWithTimeout(tr *txCtxTracker, call *ast.CallExpr) ctxSafetyState {
	if len(call.Args) < 2 {
		return ctxSafetyState{originParam: -1}
	}
	if isZeroOrNegativeDuration(call.Args[1]) {
		return ctxSafetyState{status: ctxStatusZeroTimeout, originParam: -1}
	}
	return evalTxCtxExpr(tr, call.Args[0])
}

func evalTxWithDeadline(tr *txCtxTracker, call *ast.CallExpr) ctxSafetyState {
	if len(call.Args) < 2 {
		return ctxSafetyState{originParam: -1}
	}
	if isExpiredDeadlineExpr(call.Args[1]) {
		return ctxSafetyState{status: ctxStatusZeroTimeout, originParam: -1}
	}
	return evalTxCtxExpr(tr, call.Args[0])
}

func isCtxFactoryCallee(callee string) bool {
	switch callee {
	case "context.Background", "context.TODO", "context.WithoutCancel",
		"context.WithTimeout", "context.WithTimeoutCause",
		"context.WithDeadline", "context.WithDeadlineCause",
		"context.WithCancel", "context.WithCancelCause",
		"context.WithValue":
		return true
	}
	return false
}

func canonicalCancelKey(e ast.Expr) string {
	e = ast.Unparen(e)
	switch x := e.(type) {
	case *ast.Ident:
		if x.Name == "" || x.Name == "_" {
			return ""
		}
		return x.Name
	case *ast.SelectorExpr:
		base := canonicalCancelKey(x.X)
		if base == "" || x.Sel == nil {
			return ""
		}
		return base + "." + x.Sel.Name
	}
	return ""
}

func isLiteralNilName(name string) bool {
	return name == "nil"
}

func isZeroOrNegativeDuration(e ast.Expr) bool {
	e = ast.Unparen(e)
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT || x.Kind == token.FLOAT {
			v, err := strconv.ParseFloat(x.Value, 64)
			return err == nil && v <= 0
		}
	case *ast.UnaryExpr:
		return x.Op == token.SUB
	case *ast.BinaryExpr:
		if x.Op == token.MUL {
			return isZeroOrNegativeDuration(x.X) || isZeroOrNegativeDuration(x.Y)
		}
	case *ast.CallExpr:
		if astcore.ExprName(x.Fun) == "time.Duration" && len(x.Args) == 1 {
			return isZeroOrNegativeDuration(x.Args[0])
		}
	}
	return false
}

func isExpiredDeadlineExpr(e ast.Expr) bool {
	e = ast.Unparen(e)
	if call, ok := e.(*ast.CallExpr); ok && astcore.ExprName(call.Fun) == "time.Now" {
		return true
	}
	if cl, ok := e.(*ast.CompositeLit); ok && astcore.ExprName(cl.Type) == "time.Time" && len(cl.Elts) == 0 {
		return true
	}
	return false
}

func nilCheckVarName(cond ast.Expr) (string, bool) {
	bin, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return "", false
	}
	if astcore.IsNilIdent(bin.Y) {
		if id, ok := ast.Unparen(bin.X).(*ast.Ident); ok {
			return id.Name, true
		}
	}
	if astcore.IsNilIdent(bin.X) {
		if id, ok := ast.Unparen(bin.Y).(*ast.Ident); ok {
			return id.Name, true
		}
	}
	return "", false
}

func blockAssignsVar(b *ast.BlockStmt, name string) bool {
	if b == nil {
		return false
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name == name {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func blockAlwaysTerminates(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	return stmtListAlwaysTerminates(b.List)
}

func stmtListAlwaysTerminates(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	return stmtAlwaysTerminates(stmts[len(stmts)-1])
}

func stmtAlwaysTerminates(st ast.Stmt) bool {
	switch x := st.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return blockAlwaysTerminates(x)
	case *ast.ExprStmt:
		if call, ok := ast.Unparen(x.X).(*ast.CallExpr); ok {
			cn := astcore.ExprName(call.Fun)
			return cn == "panic" || cn == "os.Exit" || cn == "log.Fatal" || cn == "log.Fatalf" || cn == "log.Panic"
		}
	case *ast.IfStmt:
		return x.Else != nil && blockAlwaysTerminates(x.Body) && stmtAlwaysTerminates(x.Else)
	}
	return false
}

func flattenFuncParamNames(ft *ast.FuncType) []string {
	if ft == nil || ft.Params == nil {
		return nil
	}
	var out []string
	for _, f := range ft.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "")
			continue
		}
		for _, nm := range f.Names {
			if nm == nil {
				out = append(out, "")
			} else {
				out = append(out, nm.Name)
			}
		}
	}
	return out
}

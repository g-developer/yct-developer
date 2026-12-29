package analyzer

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
)

func isCleanupVarName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "_" {
		return false
	}
	return astcore.ContainsAnySub(low, "rel", "release", "cleanup", "clean", "close", "shutdown", "stop", "teardown", "cancel")
}

func funcReturnsTxType(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil {
		return false
	}
	for _, r := range ft.Results.List {
		n := strings.ToLower(astcore.ExprName(r.Type))
		if strings.HasSuffix(n, ".tx") || n == "tx" {
			return true
		}
	}
	return false
}

func bodyMentionsConcurrencyGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			low := strings.ToLower(x.Name)
			if low == "wg" || low == "errgroup" || low == "sem" {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "WaitGroup" || x.Sel.Name == "SetLimit" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func callsWaitGroupAdd(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			callee := astcore.ExprName(call.Fun)
			if strings.HasSuffix(callee, ".Add") && strings.Contains(strings.ToLower(callee), "wg") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

var highRiskIgnoredCallees = []string{
	".Commit", ".Exec", ".ExecContext", ".Begin", ".BeginTx",
	"os.WriteFile", "json.Unmarshal", "yaml.Unmarshal",
	".Shutdown", "ListenAndServe", "io.Copy", ".Sync",
}

func isIgnoredHighRiskAssign(lhs []ast.Expr, callee string) bool {
	if len(lhs) == 0 {
		return false
	}
	lastID, ok := lhs[len(lhs)-1].(*ast.Ident)
	if !ok || lastID.Name != "_" {
		return false
	}
	low := strings.ToLower(callee)
	// Skip builder/buffer writes which never return real errors in practice.
	if strings.HasPrefix(low, "fmt.") || astcore.ContainsAnySub(low, "buf.", "sb.", "builder.") {
		return false
	}
	for _, suf := range highRiskIgnoredCallees {
		if strings.HasSuffix(callee, suf) || callee == suf {
			return true
		}
	}
	return false
}

func isHTTPDoOrGet(callee string, lhsLen int) bool {
	if lhsLen < 2 {
		return false
	}
	return callee == "http.Get" || callee == "http.Post" || callee == "http.PostForm" || strings.HasSuffix(callee, ".Do")
}

func constructorReturnedInterface(ft *ast.FuncType, pkgIfaces map[string]bool) string {
	if ft == nil || ft.Results == nil {
		return ""
	}
	for _, r := range ft.Results.List {
		tName := astcore.ExprName(r.Type)
		if tName != "error" && tName != "any" && tName != "" && pkgIfaces[tName] {
			return tName
		}
	}
	return ""
}

func bodyUsesSyncOnce(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "OnceValue" || sel.Sel.Name == "OnceValues" || sel.Sel.Name == "OnceFunc" {
			found = true
			return false
		}
		if sel.Sel.Name == "Do" {
			rx := strings.ToLower(astcore.ExprName(sel.X))
			if rx == "once" || strings.HasSuffix(rx, "once") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func nilCheckTargetIdent(cond ast.Expr, pkgVars map[string]bool) string {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return ""
	}
	var cand string
	if id, ok := bin.X.(*ast.Ident); ok && astcore.IsNilIdent(bin.Y) {
		cand = id.Name
	} else if id, ok := bin.Y.(*ast.Ident); ok && astcore.IsNilIdent(bin.X) {
		cand = id.Name
	}
	if cand == "" || !pkgVars[cand] {
		return ""
	}
	return cand
}

func nilCheckAssignsPkgVar(cond ast.Expr, body *ast.BlockStmt, pkgVars map[string]bool) string {
	if body == nil {
		return ""
	}
	cand := nilCheckTargetIdent(cond, pkgVars)
	if cand == "" {
		return ""
	}
	assigned := false
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, l := range as.Lhs {
			if id, ok := l.(*ast.Ident); ok && id.Name == cand {
				assigned = true
				return false
			}
		}
		return true
	})
	if assigned {
		return cand
	}
	return ""
}

func countSubstantialSwitchCases(body *ast.BlockStmt) int {
	if body == nil {
		return 0
	}
	cnt := 0
	for _, st := range body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok || len(cc.List) == 0 {
			continue // skip default clause
		}
		if len(cc.Body) >= 2 || (len(cc.Body) == 1 && design.DispatchStatement(cc.Body[0])) {
			cnt++
		}
	}
	return cnt
}

func isUnimplementedPanicCall(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	bl, ok := call.Args[0].(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return false
	}
	low := strings.ToLower(bl.Value)
	return astcore.ContainsAnySub(low, "not implemented", "unimplemented", "todo")
}

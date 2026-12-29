package design

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

type lockBlockState struct {
	lockVar         string
	lockPos         token.Pos
	hasDeferUnlock  bool
	earlyReturnSeen bool
}

// CheckLockBlockSafety checks a statement block for un-deferred mutex locks or early-return deadlock paths.
func CheckLockBlockSafety(
	block *ast.BlockStmt,
	fnName string,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
	res *astcore.FileAnalysis,
) {
	if block == nil || res.IsTest {
		return
	}
	var st lockBlockState
	for _, stmt := range block.List {
		stepLockBlockStmt(stmt, fnName, &st, addTag, addFinding, res)
	}
	// Check if Unlock intentionally escapes via sync.OnceFunc / returned closer closure in this block.
	unlockEscapesClosure := blockHasUnlockClosureEscape(block)
	// If lock was acquired and neither unlocked in block nor deferred with Unlock() (nor intentionally handed to Unlock closure), flag deadlock risk.
	if st.lockVar != "" && !st.hasDeferUnlock && !unlockEscapesClosure {
		addFinding(policy.RuleLockWithoutDeferUnlock, st.lockPos, fnName,
			"lock "+st.lockVar+" in "+fnName+" is acquired without matching Unlock() or defer Unlock()",
			"high")
	}
}

func stepLockBlockStmt(
	stmt ast.Stmt,
	fnName string,
	st *lockBlockState,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
	res *astcore.FileAnalysis,
) {
	switch s := stmt.(type) {
	case *ast.ExprStmt:
		handleLockExprStmt(s, fnName, st, addTag, addFinding, res)
	case *ast.DeferStmt:
		handleLockDeferStmt(s, st)
	default:
		if st.lockVar != "" && !st.hasDeferUnlock && branchReturnsUnlockedCheck(s, st.lockVar) {
			st.earlyReturnSeen = true
		}
	}
}

func handleLockExprStmt(
	s *ast.ExprStmt,
	fnName string,
	st *lockBlockState,
	addTag func(string),
	addFinding func(string, token.Pos, string, string, string),
	res *astcore.FileAnalysis,
) {
	call, ok := s.X.(*ast.CallExpr)
	if !ok {
		return
	}
	callee := astcore.ExprName(call.Fun)
	if strings.HasSuffix(callee, ".Lock") || strings.HasSuffix(callee, ".RLock") {
		st.lockVar = strings.TrimSuffix(strings.TrimSuffix(callee, ".RLock"), ".Lock")
		st.lockPos = call.Pos()
		st.hasDeferUnlock = false
		st.earlyReturnSeen = false
		addTag("mutex")
		res.HasConcurrency = true
		return
	}
	if strings.HasSuffix(callee, ".Unlock") || strings.HasSuffix(callee, ".RUnlock") {
		if st.lockVar != "" && st.earlyReturnSeen && !st.hasDeferUnlock {
			addFinding(policy.RuleLockWithoutDeferUnlock, st.lockPos, fnName,
				"lock "+st.lockVar+" in "+fnName+" has intervening early return without defer Unlock(); deadlock risk on error path",
				"high")
		}
		st.lockVar = ""
	}
}

func handleLockDeferStmt(s *ast.DeferStmt, st *lockBlockState) {
	if st.lockVar == "" {
		return
	}
	if containsUnlockExpr(s.Call) {
		st.hasDeferUnlock = true
	}
}

func containsUnlockExpr(n ast.Node) bool {
	hit := false
	ast.Inspect(n, func(sub ast.Node) bool {
		if hit {
			return false
		}
		if c, ok := sub.(*ast.CallExpr); ok {
			cn := astcore.ExprName(c.Fun)
			if strings.HasSuffix(cn, ".Unlock") || strings.HasSuffix(cn, ".RUnlock") {
				hit = true
				return false
			}
		}
		if sel, ok := sub.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Unlock" || sel.Sel.Name == "RUnlock") {
			hit = true
			return false
		}
		return true
	})
	return hit
}

func blockHasUnlockClosureEscape(block *ast.BlockStmt) bool {
	found := false
	ast.Inspect(block, func(n ast.Node) bool {
		if found {
			return false
		}
		if nodeEscapesUnlockClosure(n) {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeEscapesUnlockClosure(n ast.Node) bool {
	if call, ok := n.(*ast.CallExpr); ok && strings.Contains(strings.ToLower(astcore.ExprName(call.Fun)), "oncefunc") {
		for _, a := range call.Args {
			if containsUnlockExpr(a) {
				return true
			}
		}
	}
	if ret, ok := n.(*ast.ReturnStmt); ok {
		for _, r := range ret.Results {
			if containsUnlockExpr(r) {
				return true
			}
		}
	}
	return false
}

func branchReturnsUnlockedCheck(stmt ast.Stmt, lockVar string) bool {
	if stmt == nil {
		return false
	}
	switch x := stmt.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return blockReturnsWithoutUnlock(x, lockVar)
	case *ast.IfStmt:
		return branchReturnsUnlockedCheck(x.Body, lockVar) || (x.Else != nil && branchReturnsUnlockedCheck(x.Else, lockVar))
	}
	return false
}

func blockReturnsWithoutUnlock(b *ast.BlockStmt, lockVar string) bool {
	unlockedHere := false
	for _, sub := range b.List {
		if stmtUnlocksVar(sub, lockVar) {
			unlockedHere = true
		}
		if branchReturnsUnlockedCheck(sub, lockVar) && !unlockedHere {
			return true
		}
	}
	return false
}

func stmtUnlocksVar(st ast.Stmt, lockVar string) bool {
	es, ok := st.(*ast.ExprStmt)
	if !ok {
		return false
	}
	c, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	cn := astcore.ExprName(c.Fun)
	if !strings.HasSuffix(cn, ".Unlock") && !strings.HasSuffix(cn, ".RUnlock") {
		return false
	}
	return lockVar == "" || strings.HasPrefix(cn, lockVar+".")
}

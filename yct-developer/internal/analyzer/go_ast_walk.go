package analyzer

import (
	"go/ast"
	"strconv"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func walkAuditNode(v *funcAuditVisitor, n ast.Node) {
	if n == nil {
		return
	}
	if st, ok := n.(ast.Stmt); ok {
		walkAuditStmtNode(v, st)
		return
	}
	if decl, ok := n.(ast.Decl); ok {
		if gd, ok := decl.(*ast.GenDecl); ok {
			walkAuditGenDecl(v, gd)
		}
		return
	}
	if ex, ok := n.(ast.Expr); ok {
		walkAuditExprNode(v, ex)
	}
}

func walkAuditStmtNode(v *funcAuditVisitor, st ast.Stmt) {
	switch node := st.(type) {
	case *ast.BlockStmt:
		walkAuditBlockStmt(v, node)
	case *ast.IfStmt:
		walkAuditIfStmt(v, node)
	case *ast.ForStmt:
		walkAuditForStmt(v, node)
	case *ast.RangeStmt:
		walkAuditRangeStmt(v, node)
	}
	walkAuditBranchAndMiscStmt(v, st)
}

func walkAuditBranchAndMiscStmt(v *funcAuditVisitor, st ast.Stmt) {
	switch node := st.(type) {
	case *ast.SwitchStmt:
		walkAuditSwitchStmt(v, node)
	case *ast.TypeSwitchStmt:
		walkAuditTypeSwitchStmt(v, node)
	case *ast.SelectStmt:
		walkAuditNode(v, node.Body)
	case *ast.CaseClause:
		walkAuditCaseClause(v, node)
	}
	walkAuditActionStmt(v, st)
}

func walkAuditActionStmt(v *funcAuditVisitor, st ast.Stmt) {
	switch node := st.(type) {
	case *ast.CommClause:
		walkAuditCommClause(v, node)
	case *ast.LabeledStmt:
		walkAuditNode(v, node.Stmt)
	case *ast.ExprStmt:
		walkAuditNode(v, node.X)
	case *ast.SendStmt:
		walkAuditNode(v, node.Chan)
		walkAuditNode(v, node.Value)
	}
	walkAuditEffectStmt(v, st)
}

func walkAuditEffectStmt(v *funcAuditVisitor, st ast.Stmt) {
	switch node := st.(type) {
	case *ast.IncDecStmt:
		walkAuditIncDecStmt(v, node)
	case *ast.ReturnStmt:
		walkAuditReturnStmt(v, node)
	case *ast.DeferStmt:
		walkAuditDeferStmt(v, node)
	case *ast.GoStmt:
		walkAuditGoStmt(v, node)
	}
	walkAuditDeclOrAssignStmt(v, st)
}

func walkAuditDeclOrAssignStmt(v *funcAuditVisitor, st ast.Stmt) {
	switch node := st.(type) {
	case *ast.DeclStmt:
		walkAuditNode(v, node.Decl)
	case *ast.AssignStmt:
		walkAuditAssignStmt(v, node)
	}
}

func walkAuditExprNode(v *funcAuditVisitor, ex ast.Expr) {
	switch node := ex.(type) {
	case *ast.FuncLit:
		walkAuditFuncLit(v, node)
	case *ast.CallExpr:
		inspectVisitorCallExpr(v, node)
	case *ast.CompositeLit:
		walkAuditCompositeLit(v, node)
	case *ast.ChanType:
		v.addTag("channel")
		v.res.HasConcurrency = true
	}
	walkAuditWrappedExpr(v, ex)
}

func walkAuditWrappedExpr(v *funcAuditVisitor, ex ast.Expr) {
	switch node := ex.(type) {
	case *ast.UnaryExpr:
		walkAuditNode(v, node.X)
	case *ast.BinaryExpr:
		walkAuditNode(v, node.X)
		walkAuditNode(v, node.Y)
	case *ast.ParenExpr:
		walkAuditNode(v, node.X)
	case *ast.KeyValueExpr:
		walkAuditNode(v, node.Value)
	}
	walkAuditPostfixExpr(v, ex)
}

func walkAuditPostfixExpr(v *funcAuditVisitor, ex ast.Expr) {
	switch node := ex.(type) {
	case *ast.TypeAssertExpr:
		v.addTag("interface_assert")
		walkAuditNode(v, node.X)
	case *ast.SelectorExpr:
		walkAuditNode(v, node.X)
	case *ast.StarExpr:
		walkAuditNode(v, node.X)
	case *ast.IndexExpr, *ast.IndexListExpr, *ast.SliceExpr:
		walkAuditIndexOrSliceExpr(v, node)
	}
}

func walkAuditIndexOrSliceExpr(v *funcAuditVisitor, ex ast.Expr) {
	switch node := ex.(type) {
	case *ast.IndexExpr:
		walkAuditNode(v, node.X)
		walkAuditNode(v, node.Index)
	case *ast.IndexListExpr:
		walkAuditNode(v, node.X)
		for _, idx := range node.Indices {
			walkAuditNode(v, idx)
		}
	case *ast.SliceExpr:
		walkAuditNode(v, node.X)
		walkAuditNode(v, node.Low)
		walkAuditNode(v, node.High)
		walkAuditNode(v, node.Max)
	}
}

func walkAuditBlockStmt(v *funcAuditVisitor, node *ast.BlockStmt) {
	inspectLockBlockIO(node, v.fnName, v.addTag, v.addFinding, v.res, v.pkgHelpers.IoImports)
	design.CheckLockBlockSafety(node, v.fnName, v.addTag, v.addFinding, v.res)
	for _, st := range node.List {
		walkAuditNode(v, st)
	}
}

func walkAuditIfStmt(v *funcAuditVisitor, node *ast.IfStmt) {
	if !v.res.IsTest {
		checkAuditIfStmtPatterns(v, node)
	}
	walkAuditNode(v, node.Init)
	walkAuditNode(v, node.Cond)
	walkAuditNode(v, node.Body)
	walkAuditNode(v, node.Else)
}

func checkAuditIfStmtPatterns(v *funcAuditVisitor, node *ast.IfStmt) {
	if !v.funcUsesOnce {
		if targetVar := nilCheckAssignsPkgVar(node.Cond, node.Body, v.pkgVarNames); targetVar != "" {
			v.addTag("singleton")
			v.addFinding(policy.RuleSingletonAntiPattern, node.Pos(), v.fnName,
				"hand-rolled nil-check lazy singleton on package var "+targetVar+" without sync.Once; use sync.Once/OnceValue or DI",
				"high")
		}
	}
	if v.seenElseIf == nil {
		v.seenElseIf = make(map[*ast.IfStmt]bool)
	}
	if !v.seenElseIf[node] {
		minEq := policy.DefaultStructuralThresholds().MaxBranchChainIfElseEq
		if chainLen, target := countElseIfEqualityChain(node, v.seenElseIf); chainLen >= minEq {
			v.addTag("strategy")
			v.addFinding(policy.RuleStrategyBranchSmell, node.Pos(), v.fnName,
				"if/else-if chain on "+target+" in "+v.fnName+" has "+strconv.Itoa(chainLen)+" equality branches (>="+strconv.Itoa(minEq)+"); consider map/table-driven Strategy dispatch (OCP)",
				"medium")
		}
	}
}

func walkAuditForStmt(v *funcAuditVisitor, node *ast.ForStmt) {
	walkAuditNode(v, node.Init)
	walkAuditNode(v, node.Cond)
	walkAuditNode(v, node.Post)
	v.loopDepth++
	v.dynamicLoopDepth++
	walkAuditNode(v, node.Body)
	v.dynamicLoopDepth--
	v.loopDepth--
}

func walkAuditRangeStmt(v *funcAuditVisitor, node *ast.RangeStmt) {
	walkAuditNode(v, node.X)
	isSmallConst := isSmallConstRangeExpr(node.X, v.smallConstSlices)
	v.loopDepth++
	if !isSmallConst {
		v.dynamicLoopDepth++
	}
	walkAuditNode(v, node.Body)
	if !isSmallConst {
		v.dynamicLoopDepth--
	}
	v.loopDepth--
}

func walkAuditSwitchStmt(v *funcAuditVisitor, node *ast.SwitchStmt) {
	if !v.res.IsTest {
		minSw := policy.DefaultStructuralThresholds().MaxBranchChainSwitch
		if n := countSubstantialSwitchCases(node.Body); n >= minSw {
			v.addTag("strategy")
			v.addFinding(policy.RuleStrategyBranchSmell, node.Pos(), v.fnName,
				"switch statement in "+v.fnName+" has "+strconv.Itoa(n)+" substantial branches (>="+strconv.Itoa(minSw)+"); consider map/table-driven Strategy dispatch (OCP)",
				"medium")
		}
	}
	walkAuditNode(v, node.Init)
	walkAuditNode(v, node.Tag)
	walkAuditNode(v, node.Body)
}

func walkAuditTypeSwitchStmt(v *funcAuditVisitor, node *ast.TypeSwitchStmt) {
	if !v.res.IsTest && !isCompilerASTTypeSwitch(node.Assign) {
		minSw := policy.DefaultStructuralThresholds().MaxBranchChainSwitch
		if n := countSubstantialSwitchCases(node.Body); n >= minSw {
			v.addTag("strategy")
			v.addFinding(policy.RuleStrategyBranchSmell, node.Pos(), v.fnName,
				"type switch in "+v.fnName+" dispatches "+strconv.Itoa(n)+" substantial cases (>="+strconv.Itoa(minSw)+"); consider polymorphic interface or Strategy registry",
				"medium")
		}
	}
	walkAuditNode(v, node.Init)
	walkAuditNode(v, node.Assign)
	walkAuditNode(v, node.Body)
}

func walkAuditCaseClause(v *funcAuditVisitor, node *ast.CaseClause) {
	for _, e := range node.List {
		walkAuditNode(v, e)
	}
	for _, st := range node.Body {
		walkAuditNode(v, st)
	}
}

func walkAuditCommClause(v *funcAuditVisitor, node *ast.CommClause) {
	walkAuditNode(v, node.Comm)
	for _, st := range node.Body {
		walkAuditNode(v, st)
	}
}

func walkAuditReturnStmt(v *funcAuditVisitor, node *ast.ReturnStmt) {
	for _, r := range node.Results {
		for _, nm := range astcore.CollectOwnershipTransferIdents(r, v.pkgHelpers.TransfersParam) {
			v.returnedNames[nm] = true
		}
		if _, isLit := r.(*ast.FuncLit); isLit {
			v.cleanupDepth++
			walkAuditNode(v, r)
			v.cleanupDepth--
		} else {
			walkAuditNode(v, r)
		}
	}
}

func walkAuditDeferStmt(v *funcAuditVisitor, node *ast.DeferStmt) {
	v.addTag("defer")
	if v.loopDepth > 0 {
		v.res.HasDeferInLoop = true
		if !v.res.IsTest {
			v.addFinding(policy.RuleDeferInLoopLeak, node.Pos(), v.fnName,
				"defer called inside loop in "+v.fnName+" delays cleanup until function exit; extract loop iteration helper",
				"high")
		}
	}
	recordVisitorResourceCall(v, astcore.ExprName(node.Call.Fun))
	ast.Inspect(node.Call, func(sub ast.Node) bool {
		if c, ok := sub.(*ast.CallExpr); ok {
			recordVisitorResourceCall(v, astcore.ExprName(c.Fun))
		}
		return true
	})
	v.deferDepth++
	walkAuditNode(v, node.Call)
	v.deferDepth--
}

func walkAuditGoStmt(v *funcAuditVisitor, node *ast.GoStmt) {
	v.addTag("goroutine")
	v.res.HasConcurrency = true
	v.res.HasGoroutine = true
	if !v.res.IsTest {
		hasStop := goroutineHasStopSignalWithParent(node, v.parentHasStopper)
		if v.loopDepth > 0 && !v.funcHasSyncTool && !hasStop {
			v.addFinding(policy.RuleGoroutineLifecycleLeak, node.Pos(), v.fnName,
				"goroutine spawned inside loop without visible WaitGroup/errgroup/ctx cancellation bound",
				"high")
		} else if !hasStop {
			v.addFinding(policy.RuleGoroutineLifecycleLeak, node.Pos(), v.fnName,
				"spawned goroutine has no apparent ctx/done cancellation signal or bounded stop condition",
				"medium")
		}
		if fl, ok := node.Call.Fun.(*ast.FuncLit); ok && callsWaitGroupAdd(fl.Body) {
			v.addFinding(policy.RuleGoroutineLifecycleLeak, node.Pos(), v.fnName,
				"sync.WaitGroup.Add called inside child goroutine races with Wait(); move Add before go statement",
				"high")
		}
	}
	walkAuditNode(v, node.Call)
}

func walkAuditFuncLit(v *funcAuditVisitor, node *ast.FuncLit) {
	// A nested closure defines a new function lifetime, resetting enclosing loopDepth.
	savedLoop, savedDyn := v.loopDepth, v.dynamicLoopDepth
	v.loopDepth, v.dynamicLoopDepth = 0, 0
	walkAuditNode(v, node.Body)
	v.loopDepth, v.dynamicLoopDepth = savedLoop, savedDyn
}

func walkAuditCompositeLit(v *funcAuditVisitor, node *ast.CompositeLit) {
	if astcore.ExprName(node.Type) == "http.Client" {
		v.res.HasHTTPClient = true
		if !v.res.IsTest && (!astcore.CompositeHasKey(node, "Timeout") || compositeHasZeroTimeout(node)) {
			v.addTag("http_client")
			v.addFinding(policy.RuleHTTPNoTimeout, node.Pos(), v.fnName,
				"http.Client constructed without positive Timeout; set non-zero Timeout to prevent hung connections",
				"high")
		}
	}
	design.CheckCompositeResilience(node, v.fnName, v.res.IsTest, v.addTag, v.addFinding)
	for _, elt := range node.Elts {
		walkAuditNode(v, elt)
	}
}

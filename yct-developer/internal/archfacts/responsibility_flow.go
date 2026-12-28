package archfacts

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/cfg"
)

// 只跟踪函数内可达性。常量分支与短路可以排除死代码，动态条件保留两条路径。
func visitResponsibilityBody(src functionSource, visit func(ast.Node) bool) {
	switchTags := collectSwitchTags(src.decl.Body)
	graph := cfg.New(src.decl.Body, func(call *ast.CallExpr) bool {
		return identObject(src, call.Fun) != types.Universe.Lookup("panic")
	})
	walk := buildResponsibilityWalker(src, visit)

	pending := []*cfg.Block{graph.Blocks[0]}
	seen := make(map[*cfg.Block]bool)
	for len(pending) > 0 {
		block := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[block] {
			continue
		}
		seen[block] = true
		for _, node := range block.Nodes {
			ast.Inspect(node, walk)
		}
		successors := selectResponsibilitySuccessors(src, block, switchTags)
		for i := len(successors) - 1; i >= 0; i-- {
			pending = append(pending, successors[i])
		}
	}
}

func collectSwitchTags(body *ast.BlockStmt) map[*ast.CaseClause]ast.Expr {
	switchTags := make(map[*ast.CaseClause]ast.Expr)
	ast.Inspect(body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.SwitchStmt:
			for _, st := range node.Body.List {
				if clause, ok := st.(*ast.CaseClause); ok {
					switchTags[clause] = node.Tag
				}
			}
		}
		return true
	})
	return switchTags
}

func buildResponsibilityWalker(src functionSource, visit func(ast.Node) bool) func(ast.Node) bool {
	var walk func(ast.Node) bool
	walk = func(node ast.Node) bool {
		if node == nil || !visit(node) {
			return false
		}
		if _, isLit := node.(*ast.FuncLit); isLit {
			return false
		}
		if bin, ok := node.(*ast.BinaryExpr); ok && (bin.Op == token.LAND || bin.Op == token.LOR) {
			ast.Inspect(bin.X, walk)
			value, known := responsibilityBool(src, bin.X)
			if !known || value == (bin.Op == token.LAND) {
				ast.Inspect(bin.Y, walk)
			}
			return false
		}
		return true
	}
	return walk
}

func selectResponsibilitySuccessors(src functionSource, block *cfg.Block, switchTags map[*ast.CaseClause]ast.Expr) []*cfg.Block {
	successors := block.Succs
	if block.Kind == cfg.KindRangeLoop {
		if loop, ok := block.Stmt.(*ast.RangeStmt); ok && isNonPositiveConstExpr(src, loop.X) {
			return []*cfg.Block{successors[1]}
		}
	}
	if len(successors) != 2 || len(block.Nodes) == 0 {
		return successors
	}
	condition, _ := block.Nodes[len(block.Nodes)-1].(ast.Expr)
	return resolveConditionalSuccessor(src, successors, condition, switchTags)
}

func isNonPositiveConstExpr(src functionSource, expr ast.Expr) bool {
	value := src.pkg.TypesInfo.Types[expr].Value
	return value != nil && value.Kind() == constant.Int && constant.Sign(value) <= 0
}

func resolveConditionalSuccessor(src functionSource, successors []*cfg.Block, condition ast.Expr, switchTags map[*ast.CaseClause]ast.Expr) []*cfg.Block {
	switch successors[0].Kind {
	case cfg.KindIfThen, cfg.KindForBody:
		if value, known := responsibilityBool(src, condition); known {
			return pickBoolSuccessor(successors, value)
		}
	case cfg.KindSwitchCaseBody:
		clause, ok := successors[0].Stmt.(*ast.CaseClause)
		if !ok {
			return successors
		}
		tag, expressionSwitch := switchTags[clause]
		if matches, known := constantSwitchMatch(src, tag, condition); expressionSwitch && known {
			return pickBoolSuccessor(successors, matches)
		}
	}
	return successors
}

func pickBoolSuccessor(successors []*cfg.Block, cond bool) []*cfg.Block {
	if cond {
		return []*cfg.Block{successors[0]}
	}
	return []*cfg.Block{successors[1]}
}

func responsibilityBool(src functionSource, expr ast.Expr) (bool, bool) {
	if value := src.pkg.TypesInfo.Types[expr].Value; value != nil && value.Kind() == constant.Bool {
		return constant.BoolVal(value), true
	}
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok {
		return false, false
	}
	if binary.Op == token.EQL || binary.Op == token.NEQ {
		return evalIdentityIntComparison(src, binary)
	}
	if binary.Op == token.LAND || binary.Op == token.LOR {
		return evalLogicalConstShortCircuit(src, binary)
	}
	return false, false
}

func evalIdentityIntComparison(src functionSource, binary *ast.BinaryExpr) (bool, bool) {
	variable, ok := identObject(src, binary.X).(*types.Var)
	if ok && variable == identObject(src, binary.Y) && integerBasic(variable.Type()) != nil {
		return binary.Op == token.EQL, true
	}
	return false, false
}

func evalLogicalConstShortCircuit(src functionSource, binary *ast.BinaryExpr) (bool, bool) {
	left, leftKnown := responsibilityBool(src, binary.X)
	right, rightKnown := responsibilityBool(src, binary.Y)
	decisive := binary.Op == token.LOR
	if (leftKnown && left == decisive) || (rightKnown && right == decisive) {
		return decisive, true
	}
	return false, false
}

func constantSwitchMatch(src functionSource, tag, condition ast.Expr) (bool, bool) {
	if tag == nil {
		return responsibilityBool(src, condition)
	}
	info := src.pkg.TypesInfo
	left, right := info.Types[tag], info.Types[condition]
	if left.Value == nil || right.Value == nil || !types.Identical(left.Type, right.Type) {
		return false, false
	}
	return constant.Compare(left.Value, token.EQL, right.Value), true
}

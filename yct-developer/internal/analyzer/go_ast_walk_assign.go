package analyzer

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

func walkAuditGenDecl(v *funcAuditVisitor, node *ast.GenDecl) {
	if node.Tok != token.CONST && node.Tok != token.VAR {
		return
	}
	for _, spec := range node.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			walkAuditValueSpec(v, vs)
		}
	}
}

func walkAuditValueSpec(v *funcAuditVisitor, vs *ast.ValueSpec) {
	for i, val := range vs.Values {
		if i < len(vs.Names) {
			recordAuditValueSpecVar(v, vs.Names[i].Name, val)
		}
		walkAuditNode(v, val)
	}
}

func recordAuditValueSpecVar(v *funcAuditVisitor, nm string, val ast.Expr) {
	if nm != "" && nm != "_" && !isErrorIdentName(nm) {
		for _, srcID := range astcore.CollectOwnershipTransferIdents(val, v.pkgHelpers.TransfersParam) {
			if srcID != nm {
				v.resourceAliases[nm] = append(v.resourceAliases[nm], srcID)
			}
		}
		if srcID := resourceArgIdentName(val); srcID != "" && srcID != nm {
			v.directBodyAliases[nm] = append(v.directBodyAliases[nm], srcID)
		}
	}
	if astcore.IsStaticStringExpr(val, v.constStrVars, v.staticMapVars) {
		v.constStrVars[nm] = true
	}
	if astcore.IsStaticStringMapExpr(val) {
		v.staticMapVars[nm] = true
	}
	if isSmallConstSliceLit(val) {
		v.smallConstSlices[nm] = true
	}
}

func walkAuditAssignStmt(v *funcAuditVisitor, node *ast.AssignStmt) {
	if !v.res.IsTest {
		for _, lhs := range node.Lhs {
			flagAuditGlobalFixedArrayWrite(v, lhs, node.Pos())
		}
	}
	for i, rhs := range node.Rhs {
		walkAuditAssignPair(v, node, i, rhs)
	}
}

func walkAuditAssignPair(v *funcAuditVisitor, node *ast.AssignStmt, i int, rhs ast.Expr) {
	lhsName, lhsOwner := assignLHSInfo(node.Lhs, i)
	recordAuditAssignOwnershipAliases(v, node, lhsName, lhsOwner, rhs)
	updateAuditAssignStringAndMapState(v, node.Tok, lhsName, rhs)
	if call, ok := rhs.(*ast.CallExpr); ok {
		inspectAuditAssignCallRHS(v, node, call, lhsName)
	}
	if _, isLit := rhs.(*ast.FuncLit); isLit && isCleanupVarName(lhsName) {
		v.cleanupDepth++
		walkAuditNode(v, rhs)
		v.cleanupDepth--
		return
	}
	walkAuditNode(v, rhs)
}

func recordAuditAssignOwnershipAliases(v *funcAuditVisitor, node *ast.AssignStmt, lhsName, lhsOwner string, rhs ast.Expr) {
	isMultiErrSlot := len(node.Lhs) >= 2 && len(node.Rhs) == 1 && isErrorIdentName(lhsName)
	if lhsOwner == "" || lhsOwner == "_" || isErrorIdentName(lhsOwner) || isMultiErrSlot {
		return
	}
	for _, srcID := range astcore.CollectOwnershipTransferIdents(rhs, v.pkgHelpers.TransfersParam) {
		if srcID != lhsOwner {
			v.resourceAliases[lhsOwner] = append(v.resourceAliases[lhsOwner], srcID)
		}
	}
	if srcID := resourceArgIdentName(rhs); srcID != "" && srcID != lhsOwner {
		v.directBodyAliases[lhsOwner] = append(v.directBodyAliases[lhsOwner], srcID)
	}
}

func assignLHSInfo(lhsList []ast.Expr, idx int) (lhsName, lhsOwner string) {
	if idx >= len(lhsList) {
		return "", ""
	}
	if id, ok := lhsList[idx].(*ast.Ident); ok {
		return id.Name, id.Name
	}
	return "", rootSelectorIdentName(lhsList[idx])
}

func updateAuditAssignStringAndMapState(v *funcAuditVisitor, tok token.Token, lhsName string, rhs ast.Expr) {
	if lhsName == "" || lhsName == "_" {
		return
	}
	if tok == token.ADD_ASSIGN {
		if !astcore.IsStaticStringExpr(rhs, v.constStrVars, v.staticMapVars) {
			delete(v.constStrVars, lhsName)
			v.taintedSQLVars[lhsName] = true
		}
	} else {
		classifyAuditAssignedStringRHS(v, lhsName, rhs)
	}
	if astcore.IsStaticStringMapExpr(rhs) {
		v.staticMapVars[lhsName] = true
	}
	if isSmallConstSliceLit(rhs) {
		v.smallConstSlices[lhsName] = true
	} else {
		delete(v.smallConstSlices, lhsName)
	}
}

func classifyAuditAssignedStringRHS(v *funcAuditVisitor, lhsName string, rhs ast.Expr) {
	if astcore.IsStaticStringExpr(rhs, v.constStrVars, v.staticMapVars) {
		if !v.taintedSQLVars[lhsName] {
			v.constStrVars[lhsName] = true
		}
		return
	}
	if isBuilderStringCall(rhs, v.taintedSQLVars) || hasDynamicStringConcatOrSprintf(rhs, v.constStrVars, v.staticMapVars) {
		delete(v.constStrVars, lhsName)
		v.taintedSQLVars[lhsName] = true
		return
	}
	delete(v.constStrVars, lhsName)
}

func inspectAuditAssignCallRHS(v *funcAuditVisitor, node *ast.AssignStmt, call *ast.CallExpr, lhsName string) {
	callee := astcore.ExprName(call.Fun)
	hasNamedLHS := lhsName != "" && lhsName != "_"
	if hasNamedLHS && strings.HasSuffix(callee, ".SendBatch") {
		v.batchResultVars[lhsName] = true
	}
	if !v.res.IsTest && v.deferDepth == 0 && isIgnoredHighRiskAssign(node.Lhs, callee) {
		v.addFinding(policy.RuleIgnoredErrorRisk, node.Pos(), v.fnName,
			"critical call "+callee+" error return assigned to '_' in "+v.fnName+"; handle or explicitly comment waiver",
			"high")
	}
	if hasNamedLHS && isHTTPDoOrGet(callee, len(node.Lhs)) {
		v.addTag("http_client")
		v.res.HasHTTPClient = true
		v.resources = append(v.resources, candidateResource{kind: "http_body", name: lhsName, pos: node.Pos()})
	}
	if hasNamedLHS && isTrackableSQLRowsAssign(v, len(node.Lhs), callee, len(call.Args)) {
		v.addTag("sql")
		v.res.HasSQLRead = true
		v.resources = append(v.resources, candidateResource{kind: "sql_rows", name: lhsName, pos: node.Pos()})
	}
}

func isTrackableSQLRowsAssign(v *funcAuditVisitor, lhsLen int, callee string, argLen int) bool {
	return lhsLen >= 2 && astcore.IsSQLQueryCallWithArgs(callee, argLen) && !isBatchResultsCall(callee, argLen, v.batchResultVars)
}

func walkAuditIncDecStmt(v *funcAuditVisitor, node *ast.IncDecStmt) {
	if !v.res.IsTest {
		flagAuditGlobalFixedArrayWrite(v, node.X, node.Pos())
	}
	walkAuditNode(v, node.X)
}

func flagAuditGlobalFixedArrayWrite(v *funcAuditVisitor, expr ast.Expr, pos token.Pos) {
	base := baseArrayIdentName(expr)
	if base != "" && v.fixedGlobalArrays[base].IsValid() && !v.writtenFixedArrays[base] {
		v.writtenFixedArrays[base] = true
		v.addTag("global_state")
		v.addFinding(policy.RuleMutableGlobalState, pos, base,
			"global fixed array "+base+" is mutated in "+v.fnName+"; risks shared state or data races",
			"medium")
	}
}

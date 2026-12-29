package arch

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

const (
	silentFailClosed = "arch.error.silent_fail_closed_drop"
	txDirectPublish  = "arch.contract.tx_write_direct_mq_publish_no_outbox"
)

func CollectArchitectureFacts(root string, calls []model.CallSource, functions map[string]model.FunctionSource, g *model.Go) {
	byExpr := model.DirectCallIndex(calls)
	for _, src := range model.OrderedFunctions(functions) {
		if !model.LinearEntry(src) {
			continue
		}
		collectSilentFailFacts(root, src, byExpr, g)
		collectDirectPublishFacts(root, src, byExpr, g)
	}
}

func collectSilentFailFacts(root string, src model.FunctionSource, calls map[*ast.CallExpr]model.CallSource, g *model.Go) {
	boundaryAt, ok := findSilentBoundaryCall(src, calls)
	if !ok {
		return
	}
	for _, stmt := range src.Decl.Body.List {
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || guard.Else != nil || len(guard.Body.List) != 1 {
			continue
		}
		ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
		if !ok || !silentErrorGuard(src, guard.Cond) || !returnsNilError(src, ret) {
			continue
		}
		g.Architecture = append(g.Architecture, model.ArchitectureFact{
			Rule: silentFailClosed, Scope: "go-boundary-error-return", Source: model.BoundaryFunction(src),
			Anchors: []model.Anchor{boundaryAt, model.ExprAnchor(root, src, guard.Cond), model.ExprAnchor(root, src, ret)},
		})
	}
}

func findSilentBoundaryCall(src model.FunctionSource, calls map[*ast.CallExpr]model.CallSource) (model.Anchor, bool) {
	var boundaryAt model.Anchor
	found := false
	ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		observed := calls[call]
		if observed.Package == "encoding/json" || observed.Package == "database/sql" ||
			observed.Package == "net/http" || observed.Kind == "concrete_io" {
			found = true
			boundaryAt = observed.At
		}
		return true
	})
	return boundaryAt, found
}

func silentErrorGuard(src model.FunctionSource, expr ast.Expr) bool {
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok || binary.Op != token.NEQ || model.IdentObject(src, binary.Y) != types.Universe.Lookup("nil") {
		return false
	}
	err, ok := model.IdentObject(src, binary.X).(*types.Var)
	return ok && types.Identical(err.Type(), types.Universe.Lookup("error").Type())
}

func returnsNilError(src model.FunctionSource, ret *ast.ReturnStmt) bool {
	if src.Fn.Signature().Results().Len() == 0 || len(ret.Results) != src.Fn.Signature().Results().Len() {
		return false
	}
	last := ret.Results[len(ret.Results)-1]
	return model.IdentObject(src, last) == types.Universe.Lookup("nil")
}

type directPublishScan struct {
	txBegin    *model.CallSource
	txWrite    *model.CallSource
	published  *model.CallSource
	outboxSeen bool
}

var txWriteMethodNames = map[string]bool{
	"Exec": true, "ExecContext": true, "Query": true,
	"QueryContext": true, "QueryRow": true, "QueryRowContext": true,
}

func collectDirectPublishFacts(root string, src model.FunctionSource, calls map[*ast.CallExpr]model.CallSource, g *model.Go) {
	var scan directPublishScan
	for _, stmt := range src.Decl.Body.List {
		scan.inspectRootExprs(stmtExprList(stmt), calls)
	}
	if scan.txBegin == nil || scan.txWrite == nil || scan.published == nil || scan.outboxSeen {
		return
	}
	g.Architecture = append(g.Architecture, model.ArchitectureFact{
		Rule: txDirectPublish, Scope: "go-tx-direct-mq-publish", Source: model.BoundaryFunction(src),
		Anchors: []model.Anchor{scan.txBegin.At, scan.txWrite.At, scan.published.At},
	})
}

func stmtExprList(stmt ast.Stmt) []ast.Expr {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		return s.Rhs
	case *ast.ExprStmt:
		return []ast.Expr{s.X}
	case *ast.ReturnStmt:
		return s.Results
	default:
		return nil
	}
}

func (s *directPublishScan) inspectRootExprs(exprs []ast.Expr, calls map[*ast.CallExpr]model.CallSource) {
	for _, rootExpr := range exprs {
		ast.Inspect(rootExpr, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			s.observeCall(calls[call])
			return true
		})
	}
}

func (s *directPublishScan) observeCall(observed model.CallSource) {
	if observed.Fn == nil || s.recordTxCall(observed) {
		return
	}
	name := strings.ToLower(observed.Fn.Name())
	if strings.Contains(name, "outbox") {
		s.outboxSeen = true
	}
	if s.txWrite != nil && !s.outboxSeen && observed.Package != "database/sql" && isPublishCallName(name) {
		copied := observed
		s.published = &copied
	}
}

func (s *directPublishScan) recordTxCall(observed model.CallSource) bool {
	if observed.Package == "database/sql" && observed.Fn.Name() == "BeginTx" {
		copied := observed
		s.txBegin = &copied
		return true
	}
	if s.txBegin != nil && model.MethodReceiver(observed, "database/sql", "Tx") != nil && txWriteMethodNames[observed.Fn.Name()] {
		copied := observed
		s.txWrite = &copied
		return true
	}
	return false
}

func isPublishCallName(name string) bool {
	return strings.Contains(name, "publish") || strings.Contains(name, "produce") || strings.Contains(name, "send")
}

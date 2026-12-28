package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

const (
	silentFailClosed = "arch.error.silent_fail_closed_drop"
	txDirectPublish  = "arch.contract.tx_write_direct_mq_publish_no_outbox"
)

// ArchitectureFact is a typed, source-backed witness for a phase-three
// architecture predicate. A non-empty Reason keeps the fact unresolved.
type ArchitectureFact struct {
	Rule    string         `json:"rule"`
	Scope   string         `json:"scope"`
	Reason  string         `json:"reason,omitempty"`
	Source  BoundaryEntity `json:"source"`
	Target  BoundaryEntity `json:"target,omitempty"`
	Anchors []Anchor       `json:"anchors"`
}

func collectArchitectureFacts(root string, calls []callSource, functions map[string]functionSource, g *Go) {
	byExpr := directCallIndex(calls)
	for _, src := range orderedFunctions(functions) {
		if !linearEntry(src) {
			continue
		}
		collectSilentFailFacts(root, src, byExpr, g)
		collectDirectPublishFacts(root, src, byExpr, g)
	}
}

func collectSilentFailFacts(root string, src functionSource, calls map[*ast.CallExpr]callSource, g *Go) {
	boundaryAt, ok := findSilentBoundaryCall(src, calls)
	if !ok {
		return
	}
	for _, stmt := range src.decl.Body.List {
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || guard.Else != nil || len(guard.Body.List) != 1 {
			continue
		}
		ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
		if !ok || !silentErrorGuard(src, guard.Cond) || !returnsNilError(src, ret) {
			continue
		}
		g.Architecture = append(g.Architecture, ArchitectureFact{
			Rule: silentFailClosed, Scope: "go-boundary-error-return", Source: boundaryFunction(src),
			Anchors: []Anchor{boundaryAt, exprAnchor(root, src, guard.Cond), exprAnchor(root, src, ret)},
		})
	}
}

func findSilentBoundaryCall(src functionSource, calls map[*ast.CallExpr]callSource) (Anchor, bool) {
	var boundaryAt Anchor
	found := false
	ast.Inspect(src.decl.Body, func(node ast.Node) bool {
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

func silentErrorGuard(src functionSource, expr ast.Expr) bool {
	binary, ok := ast.Unparen(expr).(*ast.BinaryExpr)
	if !ok || binary.Op != token.NEQ || identObject(src, binary.Y) != types.Universe.Lookup("nil") {
		return false
	}
	err, ok := identObject(src, binary.X).(*types.Var)
	return ok && types.Identical(err.Type(), types.Universe.Lookup("error").Type())
}

func returnsNilError(src functionSource, ret *ast.ReturnStmt) bool {
	if src.fn.Signature().Results().Len() == 0 || len(ret.Results) != src.fn.Signature().Results().Len() {
		return false
	}
	last := ret.Results[len(ret.Results)-1]
	return identObject(src, last) == types.Universe.Lookup("nil")
}

type directPublishScan struct {
	txBegin    *callSource
	txWrite    *callSource
	published  *callSource
	outboxSeen bool
}

var txWriteMethodNames = map[string]bool{
	"Exec": true, "ExecContext": true, "Query": true,
	"QueryContext": true, "QueryRow": true, "QueryRowContext": true,
}

func collectDirectPublishFacts(root string, src functionSource, calls map[*ast.CallExpr]callSource, g *Go) {
	var scan directPublishScan
	for _, stmt := range src.decl.Body.List {
		scan.inspectRootExprs(stmtExprList(stmt), calls)
	}
	if scan.txBegin == nil || scan.txWrite == nil || scan.published == nil || scan.outboxSeen {
		return
	}
	g.Architecture = append(g.Architecture, ArchitectureFact{
		Rule: txDirectPublish, Scope: "go-tx-direct-mq-publish", Source: boundaryFunction(src),
		Anchors: []Anchor{scan.txBegin.At, scan.txWrite.At, scan.published.At},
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

func (s *directPublishScan) inspectRootExprs(exprs []ast.Expr, calls map[*ast.CallExpr]callSource) {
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

func (s *directPublishScan) observeCall(observed callSource) {
	if observed.fn == nil || s.recordTxCall(observed) {
		return
	}
	name := strings.ToLower(observed.fn.Name())
	if strings.Contains(name, "outbox") {
		s.outboxSeen = true
	}
	if s.txWrite != nil && !s.outboxSeen && observed.Package != "database/sql" && isPublishCallName(name) {
		copied := observed
		s.published = &copied
	}
}

func (s *directPublishScan) recordTxCall(observed callSource) bool {
	if observed.Package == "database/sql" && observed.fn.Name() == "BeginTx" {
		copied := observed
		s.txBegin = &copied
		return true
	}
	if s.txBegin != nil && methodReceiver(observed, "database/sql", "Tx") != nil && txWriteMethodNames[observed.fn.Name()] {
		copied := observed
		s.txWrite = &copied
		return true
	}
	return false
}

func isPublishCallName(name string) bool {
	return strings.Contains(name, "publish") || strings.Contains(name, "produce") || strings.Contains(name, "send")
}

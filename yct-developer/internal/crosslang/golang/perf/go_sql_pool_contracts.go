package perf

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type replicaWorkerCounts struct {
	workerCount, replicaCount int64
	workerLine, replicaLine   int
}

func (rw *replicaWorkerCounts) recordIdent(fset *token.FileSet, id *ast.Ident, rhs ast.Expr, pos token.Pos) {
	if id == nil || id.Obj == nil {
		return
	}
	parsed, known := astutil.ParseGoIntLit(rhs)
	if !known {
		return
	}
	line := fset.Position(pos).Line
	low := strings.ToLower(id.Name)
	if strings.Contains(low, "worker") {
		rw.workerCount, rw.workerLine = parsed, line
	}
	if strings.Contains(low, "replica") {
		rw.replicaCount, rw.replicaLine = parsed, line
	}
}

var sqlPoolConstructorArity = map[string][2]int{
	"Open":   {2, 2},
	"OpenDB": {1, 1},
}

func goSQLPoolConstructor(rhs []ast.Expr, destinations int, imports map[string]string) string {
	if len(rhs) != 1 {
		return ""
	}
	call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr)
	if !ok || call.Ellipsis.IsValid() {
		return ""
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || !astutil.GoImportedSelector(sel, imports, "database/sql") {
		return ""
	}
	sig, ok := sqlPoolConstructorArity[sel.Sel.Name]
	if ok && destinations == sig[0] && len(call.Args) == sig[1] {
		return sel.Sel.Name
	}
	return ""
}

func matchNilIdentComparison(cmp *ast.BinaryExpr, err *ast.Object, imports map[string]string) bool {
	left, okL := ast.Unparen(cmp.X).(*ast.Ident)
	right, okR := ast.Unparen(cmp.Y).(*ast.Ident)
	if !okL || !okR {
		return false
	}
	if left.Obj != err {
		left, right = right, left
	}
	return left.Obj == err && right.Name == "nil" && right.Obj == nil && imports["nil"] == ""
}

func goSQLPoolOpenCheck(stmt *ast.IfStmt, err *ast.Object, imports map[string]string) token.Token {
	if err == nil || stmt.Init != nil {
		return token.ILLEGAL
	}
	cmp, ok := ast.Unparen(stmt.Cond).(*ast.BinaryExpr)
	if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) {
		return token.ILLEGAL
	}
	if matchNilIdentComparison(cmp, err, imports) {
		return cmp.Op
	}
	return token.ILLEGAL
}

func resolveSQLPoolOpenOutcome(stmt *ast.IfStmt, err *ast.Object, imports map[string]string, unsafeErr bool) goSQLPoolOpenOutcome {
	check := token.ILLEGAL
	if !unsafeErr {
		check = goSQLPoolOpenCheck(stmt, err, imports)
	}
	return goSQLPoolOpenOutcomes[check]
}

func blockIsSingleReturn(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) != 1 {
		return false
	}
	_, returns := body.List[0].(*ast.ReturnStmt)
	return returns
}

func collectSQLReplicaWorkerCounts(fset *token.FileSet, body *ast.BlockStmt) (workerCount, replicaCount int64, workerLine, replicaLine int) {
	var rw replicaWorkerCounts
	ast.Inspect(body, func(node ast.Node) bool {
		if n, ok := node.(*ast.AssignStmt); ok && len(n.Lhs) == 1 && len(n.Rhs) == 1 {
			if id, ok := ast.Unparen(n.Lhs[0]).(*ast.Ident); ok {
				rw.recordIdent(fset, id, n.Rhs[0], n.Pos())
			}
		} else if n, ok := node.(*ast.ValueSpec); ok {
			for i, value := range n.Values {
				if i < len(n.Names) {
					rw.recordIdent(fset, n.Names[i], value, n.Pos())
				}
			}
		}
		return true
	})
	return rw.workerCount, rw.replicaCount, rw.workerLine, rw.replicaLine
}

func findUnboundedSQLPoolWait(fset *token.FileSet, body *ast.BlockStmt, receiver *ast.Object) (int, string, bool) {
	waitLine, waitMethod, waitBounded := 0, "", false
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := ast.Unparen(sel.X).(*ast.Ident)
		if !ok || id.Obj != receiver {
			return true
		}
		switch sel.Sel.Name {
		case "QueryContext", "QueryRowContext", "ExecContext", "BeginTx":
			waitBounded = true
		case "Query", "QueryRow", "Exec", "Begin", "Prepare", "Ping":
			if waitLine == 0 {
				waitLine, waitMethod = fset.Position(call.Pos()).Line, sel.Sel.Name
			}
		}
		return true
	})
	return waitLine, waitMethod, waitBounded
}

func emitSQLReplicaOversubscription(in goSQLPoolContractInput, open goSQLPoolValue) {
	workerCount, replicaCount, workerLine, replicaLine := collectSQLReplicaWorkerCounts(in.fset, in.fn.Body)
	if workerCount <= 0 {
		return
	}
	if replicaCount <= 0 {
		replicaCount = 1
	}
	total := workerCount * replicaCount
	if total <= open.value {
		return
	}
	line := max(workerLine, replicaLine)
	in.add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, in.sym, line, line, "audit_required", "high",
		fmt.Sprintf("sql.DB pool oversubscription: %d replica worker slots exceed SetMaxOpenConns(%d)", total, open.value),
		"Keep the same database pool capacity at or above the proven replica-worker concurrency, or bound worker admission.")
	in.decorate(func(sig *protocol.HighLevelSignal) {
		sig.Capability = "go-db-replica-worker-oversubscription"
		sig.GoDBPoolContract = &protocol.GoDBPoolContractDeclaration{
			DBAnchor: archfacts.Anchor{File: sig.File, Line: open.line, Column: 1}, CapacityAnchor: archfacts.Anchor{File: sig.File, Line: open.line, Column: 1}, Capacity: open.value,
			CounterpartAnchor: archfacts.Anchor{File: sig.File, Line: line, Column: 1}, Counterpart: total, CounterpartKind: "replica_worker_slots", Operation: "replica_worker_oversubscription",
		}
	})
}

func emitGoSQLPoolNetworkContracts(in goSQLPoolContractInput) {
	if in.fn == nil || in.fn.Body == nil || in.receiver == nil {
		return
	}
	open := in.settings["SetMaxOpenConns"]
	if !open.known || open.value <= 0 {
		return
	}
	emitSQLReplicaOversubscription(in, open)
	waitLine, waitMethod, waitBounded := findUnboundedSQLPoolWait(in.fset, in.fn.Body, in.receiver)
	if waitLine > 0 && (waitMethod != "Ping" || !waitBounded) {
		in.add(protocol.SigNetConnPoolOrKeepAliveMissing, protocol.DomainNetworkLB, in.sym, waitLine, waitLine, "audit_required", "high",
			fmt.Sprintf("sql.DB %s may wait indefinitely for a pooled connection because the same DB instance has no context-bounded acquire path", waitMethod),
			"Use QueryContext/ExecContext/BeginTx with a caller deadline when acquiring from a saturated pool.")
		in.decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-db-acquire-wait-unbounded"
			sig.GoDBPoolContract = &protocol.GoDBPoolContractDeclaration{
				DBAnchor: archfacts.Anchor{File: sig.File, Line: open.line, Column: 1}, CapacityAnchor: archfacts.Anchor{File: sig.File, Line: open.line, Column: 1}, Capacity: open.value,
				WaitAnchor: archfacts.Anchor{File: sig.File, Line: waitLine, Column: 1}, WaitBounded: false, Operation: "acquire_wait_unbounded",
			}
		})
	}
}

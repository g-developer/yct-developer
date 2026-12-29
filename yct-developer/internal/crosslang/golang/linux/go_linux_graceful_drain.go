package linux

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"
)

func isShutdownStorageReceiver(recvLow string) bool {
	for _, kw := range []string{"db", "pool", "redis", "rdb", "store", "cache"} {
		if strings.Contains(recvLow, kw) {
			return true
		}
	}
	return false
}

type drainOrderScan struct {
	isShutdownFunc       bool
	firstStorageClosePos token.Pos
	firstDrainPos        token.Pos
	storageCloseLine     int
	storageCloseTarget   string
}

func (s *drainOrderScan) recordDrainTarget(fset *token.FileSet, call *ast.CallExpr, sel *ast.SelectorExpr) {
	if sel.Sel.Name == "Shutdown" || sel.Sel.Name == "Wait" || sel.Sel.Name == "GracefulStop" {
		if sel.Sel.Name == "Shutdown" {
			s.isShutdownFunc = true
		}
		if !s.firstDrainPos.IsValid() || call.Pos() < s.firstDrainPos {
			s.firstDrainPos = call.Pos()
		}
		return
	}
	if sel.Sel.Name == "Close" && isShutdownStorageReceiver(strings.ToLower(protocol.GoExprIdent(sel.X))) &&
		(!s.firstStorageClosePos.IsValid() || call.Pos() < s.firstStorageClosePos) {
		s.firstStorageClosePos = call.Pos()
		s.storageCloseLine = fset.Position(call.Pos()).Line
		s.storageCloseTarget = protocol.GoExprIdent(sel.X) + ".Close()"
	}
}

func (s *drainOrderScan) inspectNode(fset *token.FileSet, n ast.Node) bool {
	if _, ok := n.(*ast.DeferStmt); ok {
		return false
	}
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return true
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		s.recordDrainTarget(fset, call, sel)
	}
	return true
}

// observeGoGracefulDrainOrder verifies shutdown sequencing: stopping ingress and waiting for
// in-flight workers/requests (Shutdown / GracefulStop / Wait) must happen before closing storage pools/DBs.
func observeGoGracefulDrainOrder(in goLinuxKernelInput) {
	lowSym := strings.ToLower(in.fn.Name.Name)
	s := drainOrderScan{
		isShutdownFunc: strings.Contains(lowSym, "shutdown") || strings.Contains(lowSym, "drain") || strings.Contains(lowSym, "stop") || strings.Contains(lowSym, "close"),
	}
	ast.Inspect(in.fn.Body, func(n ast.Node) bool {
		return s.inspectNode(in.fset, n)
	})
	if s.isShutdownFunc && s.firstStorageClosePos.IsValid() && s.firstDrainPos.IsValid() && s.firstStorageClosePos < s.firstDrainPos {
		in.add(protocol.SigNetLBHealthcheckOrDrainRisk, protocol.DomainNetworkLB, in.sym, s.storageCloseLine, s.storageCloseLine, "audit_required", "high",
			fmt.Sprintf("graceful drain order inversion: %s executes before Shutdown()/Wait() drains active requests", s.storageCloseTarget),
			"Drain ingress and in-flight workers first (server.Shutdown -> wg.Wait), then close DB/cache/connection pools.")
	}
}

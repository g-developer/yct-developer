package linux

import (
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

func collectReusedBuffersInLoop(body *ast.BlockStmt) map[*ast.Object]bool {
	reused := make(map[*ast.Object]bool)
	ast.Inspect(body, func(inner ast.Node) bool {
		call, ok := inner.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "Reset" || sel.Sel.Name == "Discard" {
			if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Obj != nil {
				reused[id.Obj] = true
			}
		} else if sel.Sel.Name == "Read" && len(call.Args) == 1 {
			if id, ok := ast.Unparen(call.Args[0]).(*ast.Ident); ok && id.Obj != nil {
				reused[id.Obj] = true
			}
		}
		return true
	})
	return reused
}

func scratchBaseObject(arg ast.Expr) *ast.Object {
	switch u := ast.Unparen(arg).(type) {
	case *ast.SliceExpr:
		if bID, okB := ast.Unparen(u.X).(*ast.Ident); okB {
			return bID.Obj
		}
	case *ast.CallExpr:
		if sel, okS := ast.Unparen(u.Fun).(*ast.SelectorExpr); okS && sel.Sel.Name == "Bytes" && len(u.Args) == 0 {
			if bID, okB := ast.Unparen(sel.X).(*ast.Ident); okB {
				return bID.Obj
			}
		}
	}
	return nil
}

func checkScratchEscapeInLoop(in goLinuxKernelInput, body *ast.BlockStmt, reused map[*ast.Object]bool) {
	aliases := collectScratchAliasesInLoop(body, reused)
	ast.Inspect(body, func(inner ast.Node) bool {
		checkScratchCallOrStmtEscape(in, inner, reused, aliases)
		return true
	})
}

func collectScratchAliasesInLoop(body *ast.BlockStmt, reused map[*ast.Object]bool) map[*ast.Object]bool {
	aliases := make(map[*ast.Object]bool)
	ast.Inspect(body, func(inner ast.Node) bool {
		as, ok := inner.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		id, ok := ast.Unparen(as.Lhs[0]).(*ast.Ident)
		if ok && id.Obj != nil {
			if base := scratchBaseObject(as.Rhs[0]); base != nil && reused[base] {
				aliases[id.Obj] = true
			}
		}
		return true
	})
	return aliases
}

func exprUsesScratch(arg ast.Expr, reused, aliases map[*ast.Object]bool) bool {
	if base := scratchBaseObject(arg); base != nil && reused[base] {
		return true
	}
	id, ok := ast.Unparen(arg).(*ast.Ident)
	return ok && id.Obj != nil && aliases[id.Obj]
}

func emitScratchEscape(in goLinuxKernelInput, pos token.Pos) {
	ln := in.fset.Position(pos).Line
	in.add(protocol.SigLinuxUnboundedMemoryOrIO, protocol.DomainLinuxSystem, in.sym, ln, ln, "audit_required", "high",
		"zero-copy subslice from reusable scratch buffer is retained across Read/Reset iterations without copying",
		"Clone the subslice (bytes.Clone / append([]byte(nil), chunk...)) before the next Reset/Read overwrites its backing array.")
}

func checkScratchAppendEscape(in goLinuxKernelInput, x *ast.CallExpr, reused, aliases map[*ast.Object]bool) {
	id, ok := ast.Unparen(x.Fun).(*ast.Ident)
	if !ok || id.Name != "append" || len(x.Args) < 2 || x.Ellipsis.IsValid() {
		return
	}
	for _, arg := range x.Args[1:] {
		if exprUsesScratch(arg, reused, aliases) {
			emitScratchEscape(in, x.Pos())
		}
	}
}

func checkScratchAssignEscape(in goLinuxKernelInput, x *ast.AssignStmt, reused, aliases map[*ast.Object]bool) {
	for i, lhs := range x.Lhs {
		if _, isIdx := ast.Unparen(lhs).(*ast.IndexExpr); isIdx && i < len(x.Rhs) && exprUsesScratch(x.Rhs[i], reused, aliases) {
			emitScratchEscape(in, x.Pos())
		}
	}
}

func checkScratchCallOrStmtEscape(in goLinuxKernelInput, inner ast.Node, reused, aliases map[*ast.Object]bool) {
	switch x := inner.(type) {
	case *ast.CallExpr:
		checkScratchAppendEscape(in, x, reused, aliases)
	case *ast.SendStmt:
		if exprUsesScratch(x.Value, reused, aliases) {
			emitScratchEscape(in, x.Pos())
		}
	case *ast.ReturnStmt:
		for _, r := range x.Results {
			if exprUsesScratch(r, reused, aliases) {
				emitScratchEscape(in, x.Pos())
			}
		}
	case *ast.AssignStmt:
		checkScratchAssignEscape(in, x, reused, aliases)
	}
}

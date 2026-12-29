package perf

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

const (
	syncPoolGot uint8 = 1 << iota
	syncPoolPut
	syncPoolDeferredPut
	syncPoolReset
	syncPoolUsedAfter
	syncPoolCapGuard
	syncPoolDoublePut
	syncPoolAsyncCapture
)

type syncPoolLifecycle struct {
	poolKey                          string
	poolName, objectName, objectType string
	poolPos, getPos, putPos, usePos  token.Pos
	flags                            uint8
	putCount                         int
}

type syncPoolTracker struct {
	env           astutil.GoInspectEnv
	pools         map[string]*syncPoolLifecycle
	objectToPool  map[*ast.Object]*syncPoolLifecycle
	deferredCalls map[*ast.CallExpr]bool
}

func syncPoolObjectType(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	if ta, ok := ast.Unparen(expr).(*ast.TypeAssertExpr); ok {
		return syncPoolObjectType(ta.Type)
	}
	if astutil.IsSelectorType(expr, "bytes", "Buffer") {
		return "bytes.Buffer"
	}
	if astutil.IsSelectorType(expr, "strings", "Builder") {
		return "strings.Builder"
	}
	if call := astutil.IsNewBytesBufferCall(expr); call != nil {
		return "bytes.Buffer"
	}
	return protocol.GoExprIdent(expr)
}

func isSyncPoolExpr(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	e := ast.Unparen(expr)
	if s, ok := e.(*ast.StarExpr); ok {
		e = ast.Unparen(s.X)
	}
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	if cl, ok := e.(*ast.CompositeLit); ok {
		e = cl.Type
	} else if call, ok := e.(*ast.CallExpr); ok {
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Name == "new" && len(call.Args) == 1 {
			e = call.Args[0]
		}
	}
	return astutil.IsSelectorType(e, "sync", "Pool")
}

func (tr *syncPoolTracker) poolExprKey(expr ast.Expr) (string, string, bool) {
	expr = ast.Unparen(expr)
	switch x := expr.(type) {
	case *ast.Ident:
		if x.Obj == nil {
			return "", "", false
		}
		return fmt.Sprintf("obj:%p", x.Obj), x.Name, true
	case *ast.SelectorExpr:
		txt := protocol.GoNodeText(tr.env.Fset, tr.env.Src, x)
		low := strings.ToLower(x.Sel.Name)
		if strings.Contains(low, "pool") || x.Sel.Name == "p" {
			return "sel:" + txt, txt, false
		}
	}
	return "", "", false
}

func identDeclaresSyncPoolInValueSpec(id *ast.Ident, decl *ast.ValueSpec) (token.Pos, bool) {
	if isSyncPoolExpr(decl.Type) {
		return decl.Pos(), true
	}
	for i, nm := range decl.Names {
		if nm.Name == id.Name && i < len(decl.Values) && isSyncPoolExpr(decl.Values[i]) {
			return decl.Pos(), true
		}
	}
	return token.NoPos, false
}

func identDeclaresSyncPool(id *ast.Ident) (token.Pos, bool) {
	if fld, ok := id.Obj.Decl.(*ast.Field); ok && isSyncPoolExpr(fld.Type) {
		return fld.Pos(), true
	}
	if vs, ok := id.Obj.Decl.(*ast.ValueSpec); ok {
		return identDeclaresSyncPoolInValueSpec(id, vs)
	}
	if as, ok := id.Obj.Decl.(*ast.AssignStmt); ok {
		for i, lhs := range as.Lhs {
			if lhsID, ok := ast.Unparen(lhs).(*ast.Ident); ok && lhsID.Name == id.Name && i < len(as.Rhs) && isSyncPoolExpr(as.Rhs[i]) {
				return as.Pos(), true
			}
		}
	}
	return token.NoPos, false
}

func (tr *syncPoolTracker) ensurePoolExpr(expr ast.Expr) *syncPoolLifecycle {
	key, name, isIdent := tr.poolExprKey(expr)
	if key == "" {
		return nil
	}
	if p := tr.pools[key]; p != nil {
		return p
	}
	if !isIdent {
		p := &syncPoolLifecycle{poolKey: key, poolName: name, poolPos: expr.Pos()}
		tr.pools[key] = p
		return p
	}
	id, ok := ast.Unparen(expr).(*ast.Ident)
	if !ok || id.Obj == nil {
		return nil
	}
	if pos, ok := identDeclaresSyncPool(id); ok {
		p := &syncPoolLifecycle{poolKey: key, poolName: name, poolPos: pos}
		tr.pools[key] = p
		return p
	}
	return nil
}

func syncPoolObjKey(obj *ast.Object) string {
	return fmt.Sprintf("obj:%p", obj)
}

func (tr *syncPoolTracker) recordPoolValueSpec(vs *ast.ValueSpec) {
	for i, id := range vs.Names {
		typ := vs.Type
		if typ == nil && i < len(vs.Values) {
			typ = vs.Values[i]
		}
		if id != nil && id.Obj != nil && isSyncPoolExpr(typ) {
			key := syncPoolObjKey(id.Obj)
			if tr.pools[key] == nil {
				tr.pools[key] = &syncPoolLifecycle{poolKey: key, poolName: id.Name, poolPos: vs.Pos()}
			}
		}
	}
}

func (tr *syncPoolTracker) recordPoolVarDecl(gen *ast.GenDecl) {
	if gen.Tok != token.VAR {
		return
	}
	for _, spec := range gen.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			tr.recordPoolValueSpec(vs)
		}
	}
}

func (tr *syncPoolTracker) recordPoolAssignDecl(x *ast.AssignStmt) {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			continue
		}
		id, ok := ast.Unparen(x.Lhs[i]).(*ast.Ident)
		if !ok || id.Obj == nil || !isSyncPoolExpr(rhs) {
			continue
		}
		key := syncPoolObjKey(id.Obj)
		if tr.pools[key] == nil {
			tr.pools[key] = &syncPoolLifecycle{poolKey: key, poolName: id.Name, poolPos: x.Pos()}
		}
	}
}

func hasMixedDirectAndDeferredPut(p *syncPoolLifecycle, isDeferred bool) bool {
	if (p.flags & syncPoolPut) == 0 {
		return false
	}
	prevDeferred := (p.flags & syncPoolDeferredPut) != 0
	return isDeferred != prevDeferred
}

func recordPoolPutCall(p *syncPoolLifecycle, x *ast.CallExpr, isDeferred bool) {
	if hasMixedDirectAndDeferredPut(p, isDeferred) {
		p.flags |= syncPoolDoublePut | syncPoolUsedAfter
		p.usePos = x.Pos()
	}
	p.putCount++
	p.flags |= syncPoolPut
	if isDeferred {
		p.flags |= syncPoolDeferredPut
	}
	if !p.putPos.IsValid() || x.Pos() < p.putPos {
		p.putPos = x.Pos()
	}
	if len(x.Args) == 1 {
		if obj, ok := ast.Unparen(x.Args[0]).(*ast.Ident); ok && obj.Obj != nil {
			p.objectName = obj.Name
		}
	}
}

func (tr *syncPoolTracker) recordPoolGetPutCall(x *ast.CallExpr) {
	sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Get" && sel.Sel.Name != "Put") {
		return
	}
	p := tr.ensurePoolExpr(sel.X)
	if p == nil {
		return
	}
	if sel.Sel.Name == "Get" {
		p.flags |= syncPoolGot
		p.getPos = x.Pos()
		return
	}
	recordPoolPutCall(p, x, tr.deferredCalls[x])
}

func (tr *syncPoolTracker) bindGetAssignment(as *ast.AssignStmt) {
	if len(as.Lhs) < 1 || len(as.Lhs) > 2 || len(as.Rhs) != 1 {
		return
	}
	obj, ok := as.Lhs[0].(*ast.Ident)
	if !ok || obj.Obj == nil {
		return
	}
	recv, getPos, ok := extractPoolGetReceiver(as.Rhs[0])
	if !ok {
		return
	}
	if p := tr.ensurePoolExpr(recv); p != nil {
		p.objectName, p.objectType, p.getPos = obj.Name, syncPoolObjectType(as.Rhs[0]), getPos
		tr.objectToPool[obj.Obj] = p
	}
}

func (tr *syncPoolTracker) bindGetAssignments(body *ast.BlockStmt) {
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			tr.bindGetAssignment(as)
		}
		return true
	})
}

func applyOrderedPoolCallMethod(p *syncPoolLifecycle, method string, callPos token.Pos) {
	putSeen := (p.flags & syncPoolPut) != 0
	deferredPut := (p.flags & syncPoolDeferredPut) != 0
	if method == "Reset" && (!putSeen || deferredPut || callPos < p.putPos) {
		p.flags |= syncPoolReset
	}
	if putSeen && !deferredPut && callPos > p.putPos {
		p.flags |= syncPoolUsedAfter
		p.usePos = callPos
	}
	if method == "Cap" && (deferredPut || callPos < p.putPos) {
		p.flags |= syncPoolCapGuard
	}
}

func (tr *syncPoolTracker) recordOrderedPoolCall(call *ast.CallExpr) {
	if tr.deferredCalls[call] {
		return
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || id.Obj == nil {
		return
	}
	if p := tr.objectToPool[id.Obj]; p != nil {
		applyOrderedPoolCallMethod(p, sel.Sel.Name, call.Pos())
	}
}

func (tr *syncPoolTracker) trackOrderedCalls(body *ast.BlockStmt) {
	var ordered []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			ordered = append(ordered, call)
		}
		return true
	})
	for _, call := range ordered {
		tr.recordOrderedPoolCall(call)
	}
}

func markPoolBytesReturn(body *ast.BlockStmt, call *ast.CallExpr, p *syncPoolLifecycle) {
	ast.Inspect(body, func(pNode ast.Node) bool {
		ret, ok := pNode.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		for _, r := range ret.Results {
			if ast.Unparen(r) == call {
				p.flags |= syncPoolUsedAfter
				p.usePos = ret.Pos()
				return false
			}
		}
		return true
	})
}

func checkReturnedBytesAfterPut(objectToPool map[*ast.Object]*syncPoolLifecycle, body *ast.BlockStmt) {
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Bytes" {
			return true
		}
		id, ok := ast.Unparen(sel.X).(*ast.Ident)
		if !ok || id.Obj == nil {
			return true
		}
		if p := objectToPool[id.Obj]; p != nil && (p.flags&syncPoolPut) != 0 {
			markPoolBytesReturn(body, call, p)
		}
		return true
	})
}

func emitPoolSignal(env astutil.GoInspectEnv, p *syncPoolLifecycle) {
	if p.flags&(syncPoolGot|syncPoolPut) != (syncPoolGot|syncPoolPut) || p.objectName == "" || p.objectType == "" {
		return
	}
	fset, relPath := env.Fset, env.RelPath
	poolAnchor := archfacts.Anchor{File: relPath, Line: fset.Position(p.poolPos).Line, Column: fset.Position(p.poolPos).Column}
	getAnchor := archfacts.Anchor{File: relPath, Line: fset.Position(p.getPos).Line, Column: fset.Position(p.getPos).Column}
	putAnchor := archfacts.Anchor{File: relPath, Line: fset.Position(p.putPos).Line, Column: fset.Position(p.putPos).Column}
	line := putAnchor.Line
	decorate := func(capability, operation, detail string, use token.Pos) {
		env.Mark(capability, func(sig *protocol.HighLevelSignal) {
			sig.GoPool = &protocol.GoPoolEvidence{
				PoolAnchor: poolAnchor, GetAnchor: getAnchor, PutAnchor: putAnchor,
				PoolObject: p.poolName, ObjectType: p.objectType, Operation: operation, Detail: detail,
			}
			if use.IsValid() {
				sig.GoPool.UseAnchor = archfacts.Anchor{File: relPath, Line: fset.Position(use).Line, Column: fset.Position(use).Column}
			}
		})
	}
	if (p.flags & syncPoolDoublePut) != 0 {
		useLine := fset.Position(p.usePos).Line
		env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, env.Sym, useLine, useLine, "audit_required", "high",
			"pool object "+strconv.Quote(p.objectName)+" is Put twice on the same sync.Pool lifecycle",
			"Ensure each pooled object from Get() is returned to Put() at most once.")
		decorate("go-pool-used-after-return", "used-after-return", "same pool object is returned twice via Put", p.usePos)
		return
	}
	if (p.flags & syncPoolAsyncCapture) != 0 {
		useLine := fset.Position(p.usePos).Line
		env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, env.Sym, useLine, useLine, "audit_required", "high",
			"pool object "+strconv.Quote(p.objectName)+" with defer Put is captured by async goroutine",
			"Clone data before spawning or transfer Put ownership into the goroutine.")
		decorate("go-pool-used-after-return", "used-after-return", "pooled object with defer Put is captured by goroutine", p.usePos)
		return
	}
	if (p.flags & syncPoolUsedAfter) != 0 {
		useLine := fset.Position(p.usePos).Line
		env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, env.Sym, useLine, useLine, "advisory", "high",
			"pool object "+strconv.Quote(p.objectName)+" is used after Put on the same sync.Pool lifecycle",
			"Do not access an object after returning it to sync.Pool.")
		decorate("go-pool-used-after-return", "used-after-return", "same pool object is accessed after Put", p.usePos)
		return
	}
	if (p.flags & syncPoolReset) == 0 {
		env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, env.Sym, line, line, "advisory", "high",
			"pool object "+strconv.Quote(p.objectName)+" is returned without a Reset operation",
			"Reset pooled mutable objects before Put.")
		decorate("go-pool-object-reset-missing", "object-reset-missing", "same pool object reaches Put without Reset", token.NoPos)
		return
	}
	if p.objectType == "bytes.Buffer" && (p.flags&syncPoolCapGuard) == 0 {
		env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, env.Sym, line, line, "advisory", "high",
			"bytes.Buffer "+strconv.Quote(p.objectName)+" is returned to the pool without a capacity bound",
			"Drop oversized buffers before Put so one large request does not retain the backing store.")
		decorate("go-pool-oversized-buffer-retained", "oversized-buffer-retained", "bytes.Buffer reaches Put without a Cap-based discard guard", token.NoPos)
	}
}

func InspectGoPoolLifecycleSignals(env astutil.GoInspectEnv, body *ast.BlockStmt) {
	tr := &syncPoolTracker{
		env:           env,
		pools:         make(map[string]*syncPoolLifecycle),
		objectToPool:  make(map[*ast.Object]*syncPoolLifecycle),
		deferredCalls: collectDeferredPoolCalls(body),
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.DeclStmt:
			if gen, ok := x.Decl.(*ast.GenDecl); ok {
				tr.recordPoolVarDecl(gen)
			}
		case *ast.AssignStmt:
			tr.recordPoolAssignDecl(x)
		case *ast.CallExpr:
			tr.recordPoolGetPutCall(x)
		}
		return true
	})
	tr.bindGetAssignments(body)
	if len(tr.objectToPool) == 0 {
		return
	}
	tr.trackOrderedCalls(body)
	checkSameBlockDoublePut(tr, body)
	checkReturnedBytesAfterPut(tr.objectToPool, body)
	checkPoolBytesAndAsyncEscape(tr.objectToPool, body)
	for _, p := range tr.pools {
		emitPoolSignal(env, p)
	}
}

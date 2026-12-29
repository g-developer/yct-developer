package linux

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type goLinuxKernelInput struct {
	fn       *ast.FuncDecl
	pf       *ast.File
	fset     *token.FileSet
	relPath  string
	sym      string
	imports  map[string]string
	add      func(signalID string, domain protocol.Domain, section string, lStart, lEnd int, severity, confidence, detail, action string)
	decorate func(func(*protocol.HighLevelSignal))
}

type kernelLeakSpec struct {
	callKind, cleanupMethod, leakMsg, earlyMsg string
}

func emitKernelHandleLeak(in goLinuxKernelInput, x *ast.CallExpr, sel *ast.SelectorExpr, spec kernelLeakSpec) {
	handleName, structured := goOpenHandleBinding(in.fn, x)
	if !structured {
		return
	}
	ln := in.fset.Position(x.Pos()).Line
	col := in.fset.Position(x.Pos()).Column
	pkgName := "syscall"
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
		pkgName = id.Name
	}
	emitDecorate := func() {
		in.decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-unclosed-handle"
			sig.GoResource = &protocol.GoResourceDeclaration{
				CallAnchor: archfacts.Anchor{File: in.relPath, Line: ln, Column: col},
				CallKind:   spec.callKind, CloseGuardObserved: false,
			}
		})
	}
	if !goCleanupMethodObserved(in.fn.Body, handleName, spec.cleanupMethod) {
		in.add(protocol.SigLinuxFDOrResourceLeak, protocol.DomainLinuxSystem, in.sym, ln, ln, "audit_required", "high",
			fmt.Sprintf(spec.leakMsg, handleName, pkgName),
			"Close/unmap raw kernel resources deterministically (e.g., defer "+pkgName+"."+spec.cleanupMethod+"(...)) to prevent resource exhaustion.")
		emitDecorate()
		return
	}
	if goKernelLeaksOnEarlyReturn(in.fn.Body, x.Pos(), handleName, spec.cleanupMethod) {
		in.add(protocol.SigLinuxFDOrResourceLeak, protocol.DomainLinuxSystem, in.sym, ln, ln, "audit_required", "high",
			fmt.Sprintf(spec.earlyMsg, handleName, pkgName),
			"Defer "+spec.cleanupMethod+" right after the allocation error check so early returns cannot leak kernel resources.")
		emitDecorate()
	}
}

func isKernelSyscallSelector(sel *ast.SelectorExpr, imports map[string]string) bool {
	return astutil.GoImportedSelector(sel, imports, "syscall") || astutil.GoImportedSelector(sel, imports, "golang.org/x/sys/unix")
}

func inspectKernelCallExpr(in goLinuxKernelInput, x *ast.CallExpr, epollLine *int) {
	sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
	if !ok || !isKernelSyscallSelector(sel, in.imports) {
		return
	}
	switch sel.Sel.Name {
	case "EpollWait":
		if *epollLine == 0 {
			*epollLine = in.fset.Position(x.Pos()).Line
		}
	case "Mmap":
		emitKernelHandleLeak(in, x, sel, kernelLeakSpec{
			callKind: "mmap", cleanupMethod: "Munmap",
			leakMsg:  "mapped memory region %q via %s.Mmap without matching Munmap in function scope",
			earlyMsg: "mapped memory region %q via %s.Mmap uses non-deferred Munmap and can leak on early returns",
		})
	case "Open", "Socket":
		emitKernelHandleLeak(in, x, sel, kernelLeakSpec{
			callKind: strings.ToLower(sel.Sel.Name), cleanupMethod: "Close",
			leakMsg:  "raw kernel descriptor %q opened via %s." + sel.Sel.Name + " without matching Close in function scope",
			earlyMsg: "raw kernel descriptor %q opened via %s." + sel.Sel.Name + " uses non-deferred Close and can leak on early returns",
		})
	}
}

func inspectKernelEpollNode(in goLinuxKernelInput, n ast.Node, epollLine *int, epollDrainSeen *bool) {
	if sel, ok := n.(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "EAGAIN" || sel.Sel.Name == "EWOULDBLOCK" {
			*epollDrainSeen = true
		} else if sel.Sel.Name == "EPOLLET" && isKernelSyscallSelector(sel, in.imports) && *epollLine == 0 {
			*epollLine = in.fset.Position(sel.Pos()).Line
		}
		return
	}
	if call, ok := n.(*ast.CallExpr); ok {
		inspectKernelCallExpr(in, call, epollLine)
	}
}

// observeGoLinuxKernelSyscalls detects POSIX/Linux low-level FD/mmap leaks (including early-return
// non-deferred leaks), RCU/CoW post-publish mutations, zero-copy scratch subslice escapes across
// Reset/Read loops, edge-triggered epoll handlers missing EAGAIN drain loops, and graceful drain
// ordering inversions (closing storage/pools before Shutdown()/Wait()).
func observeGoLinuxKernelSyscalls(in goLinuxKernelInput) {
	if in.fn == nil || in.fn.Body == nil {
		return
	}
	epollLine := 0
	epollDrainSeen := false
	ast.Inspect(in.fn.Body, func(n ast.Node) bool {
		inspectKernelEpollNode(in, n, &epollLine, &epollDrainSeen)
		return true
	})

	if epollLine > 0 && !epollDrainSeen && goHasKernelReadCall(in.fn.Body) {
		in.add(protocol.SigLinuxUnboundedPipeProcess, protocol.DomainLinuxSystem, in.sym, epollLine, epollLine, "audit_required", "high",
			"epoll edge-triggered (EPOLLET) / EpollWait handler reads without EAGAIN/EWOULDBLOCK drain loop",
			"Drain non-blocking file descriptors in a loop until syscall.EAGAIN/EWOULDBLOCK under EPOLLET so queued bytes do not stall.")
	}

	observeGoRCUCoWMutation(in)
	observeGoZeroCopyScratchEscape(in)
	observeGoGracefulDrainOrder(in)
}

func callTargetsHandleCleanup(call *ast.CallExpr, handleName, cleanupMethod string) bool {
	if call == nil {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != cleanupMethod {
		return false
	}
	for _, arg := range call.Args {
		if id, ok := ast.Unparen(arg).(*ast.Ident); ok && id.Name == handleName {
			return true
		}
	}
	return false
}

func findKernelCleanupBounds(body *ast.BlockStmt, allocPos token.Pos, handleName, cleanupMethod string) (bool, token.Pos) {
	hasDefer := false
	earliestNonDeferPos := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
		if ds, ok := n.(*ast.DeferStmt); ok {
			if callTargetsHandleCleanup(ds.Call, handleName, cleanupMethod) {
				hasDefer = true
				return false
			}
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && call.Pos() > allocPos {
			if callTargetsHandleCleanup(call, handleName, cleanupMethod) {
				if !earliestNonDeferPos.IsValid() || call.Pos() < earliestNonDeferPos {
					earliestNonDeferPos = call.Pos()
				}
			}
		}
		return true
	})
	return hasDefer, earliestNonDeferPos
}

func isImmediateErrCheck(ifs *ast.IfStmt) bool {
	be, ok := ast.Unparen(ifs.Cond).(*ast.BinaryExpr)
	if !ok || be.Op != token.NEQ {
		return false
	}
	id, ok := ast.Unparen(be.X).(*ast.Ident)
	return ok && id.Name == "err"
}

func blockHasReturnWithoutCleanup(body *ast.BlockStmt, cleanupMethod string) bool {
	hasReturn := false
	hasCleanup := false
	ast.Inspect(body, func(inner ast.Node) bool {
		if _, ok := inner.(*ast.ReturnStmt); ok {
			hasReturn = true
		}
		if call, ok := inner.(*ast.CallExpr); ok {
			if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == cleanupMethod {
				hasCleanup = true
			}
		}
		return true
	})
	return hasReturn && !hasCleanup
}

func kernelIfLeaksInWindow(ifs *ast.IfStmt, allocPos, earliestNonDeferPos token.Pos, firstIfPos *token.Pos, cleanupMethod string) bool {
	if ifs.Pos() <= allocPos || ifs.End() >= earliestNonDeferPos {
		return false
	}
	if !firstIfPos.IsValid() {
		*firstIfPos = ifs.Pos()
		if isImmediateErrCheck(ifs) {
			return false
		}
	}
	return blockHasReturnWithoutCleanup(ifs.Body, cleanupMethod)
}

func goKernelLeaksOnEarlyReturn(body *ast.BlockStmt, allocPos token.Pos, handleName, cleanupMethod string) bool {
	if body == nil || handleName == "" {
		return false
	}
	hasDefer, earliestNonDeferPos := findKernelCleanupBounds(body, allocPos, handleName, cleanupMethod)
	if hasDefer || !earliestNonDeferPos.IsValid() {
		return false
	}
	foundLeak := false
	var firstIfPos token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		if foundLeak {
			return false
		}
		if ifs, ok := n.(*ast.IfStmt); ok && kernelIfLeaksInWindow(ifs, allocPos, earliestNonDeferPos, &firstIfPos, cleanupMethod) {
			foundLeak = true
			return false
		}
		return true
	})
	return foundLeak
}

func goHasKernelReadCall(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Read", "Recvfrom", "Recvmsg", "Accept":
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func isAtomicStoreReceiver(expr ast.Expr) bool {
	recvLow := strings.ToLower(protocol.GoExprIdent(expr))
	for _, kw := range []string{"atomic", "snap", "rcu", "cfg", "config", "state"} {
		if strings.Contains(recvLow, kw) {
			return true
		}
	}
	return false
}

func unwrapAtomicPublishIdent(expr ast.Expr, ptrAliases map[*ast.Object]*ast.Object) *ast.Ident {
	cur := ast.Unparen(expr)
	if ue, ok := cur.(*ast.UnaryExpr); ok && ue.Op == token.AND {
		cur = ast.Unparen(ue.X)
	}
	id, ok := cur.(*ast.Ident)
	if !ok || id.Obj == nil || id.Name == "nil" {
		return nil
	}
	if orig, aliased := ptrAliases[id.Obj]; aliased && orig != nil {
		return &ast.Ident{Name: orig.Name, Obj: orig, NamePos: id.NamePos}
	}
	return id
}

func recordAtomicStoreSnapshot(x *ast.CallExpr, atomicIdx *atomicTypeIndex, ptrAliases map[*ast.Object]*ast.Object, storedPos map[*ast.Object]token.Pos) {
	sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Store" && sel.Sel.Name != "Swap") || len(x.Args) != 1 || !atomicIdx.isAtomicReceiver(sel.X) {
		return
	}
	if id := unwrapAtomicPublishIdent(x.Args[0], ptrAliases); id != nil {
		if prev, exists := storedPos[id.Obj]; !exists || x.Pos() < prev {
			storedPos[id.Obj] = x.Pos()
		}
	}
}

func rcuTargetBaseObj(expr ast.Expr, ptrAliases map[*ast.Object]*ast.Object) (*ast.Ident, string) {
	cur := ast.Unparen(expr)
	var field string
	if sel, ok := cur.(*ast.SelectorExpr); ok {
		field = sel.Sel.Name
		cur = ast.Unparen(sel.X)
	}
	if id, ok := cur.(*ast.Ident); ok && id.Obj != nil {
		if orig, aliased := ptrAliases[id.Obj]; aliased && orig != nil {
			return &ast.Ident{Name: orig.Name, Obj: orig, NamePos: id.NamePos}, field
		}
		return id, field
	}
	return nil, ""
}

func emitPostStoreRCUHazard(in goLinuxKernelInput, pos token.Pos, name, detail, action string) {
	ln := in.fset.Position(pos).Line
	in.add(protocol.SigLinuxUnboundedMemoryOrIO, protocol.DomainLinuxSystem, in.sym, ln, ln, "audit_required", "high", detail, action)
}

func checkRCUBuiltinCallPostStore(in goLinuxKernelInput, x *ast.CallExpr, ptrAliases map[*ast.Object]*ast.Object, storedPos map[*ast.Object]token.Pos) bool {
	funID, okF := ast.Unparen(x.Fun).(*ast.Ident)
	if !okF || len(x.Args) == 0 {
		return false
	}
	var target ast.Expr
	var verb string
	switch funID.Name {
	case "delete":
		if len(x.Args) == 2 {
			target, verb = x.Args[0], "deleted in-place"
		}
	case "copy":
		if len(x.Args) >= 2 {
			target, verb = x.Args[0], "copied in-place"
		}
	case "clear":
		if len(x.Args) == 1 {
			target, verb = x.Args[0], "cleared in-place"
		}
	case "append":
		if len(x.Args) >= 2 {
			target, verb = x.Args[0], "appended in-place"
		}
	}
	if target == nil {
		return false
	}
	base, _ := rcuTargetBaseObj(target, ptrAliases)
	if base == nil || base.Obj == nil {
		return false
	}
	if stPos, okS := storedPos[base.Obj]; okS && x.Pos() > stPos {
		emitPostStoreRCUHazard(in, x.Pos(), base.Name,
			fmt.Sprintf("RCU/CoW hazard: %q %s after atomic Store() while concurrent readers hold the snapshot", base.Name, verb),
			"Clone the map/slice/struct cleanly before modifying and publish a fresh copy via atomic Store().")
		return true
	}
	return false
}

func checkRCUCallMutation(in goLinuxKernelInput, x *ast.CallExpr, atomicIdx *atomicTypeIndex, ptrAliases map[*ast.Object]*ast.Object, storedPos map[*ast.Object]token.Pos) {
	if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
		recordAtomicStoreSnapshot(x, atomicIdx, ptrAliases, storedPos)
		if base, field := rcuTargetBaseObj(sel.X, ptrAliases); base != nil && field == "" {
			if stPos, okS := storedPos[base.Obj]; okS && x.Pos() > stPos && atomicIdx.isMutatingMethodCall(base.Obj, sel.Sel.Name, nil) {
				emitPostStoreRCUHazard(in, x.Pos(), base.Name,
					fmt.Sprintf("RCU/CoW hazard: %q mutated via %s() after atomic Store() while concurrent readers hold the snapshot", base.Name, sel.Sel.Name),
					"Clone the snapshot before mutating and publish a new copy via atomic Store().")
			}
		}
		return
	}
	checkRCUBuiltinCallPostStore(in, x, ptrAliases, storedPos)
}

func checkRCUAssignMutation(in goLinuxKernelInput, x *ast.AssignStmt, ptrAliases map[*ast.Object]*ast.Object, storedPos map[*ast.Object]token.Pos) {
	for _, lhs := range x.Lhs {
		var base *ast.Ident
		switch target := ast.Unparen(lhs).(type) {
		case *ast.IndexExpr:
			base, _ = rcuTargetBaseObj(target.X, ptrAliases)
		case *ast.SelectorExpr:
			base, _ = rcuTargetBaseObj(target.X, ptrAliases)
		case *ast.Ident:
			// Reassigning the local variable to a newly created object ends alias with published snapshot.
			delete(storedPos, target.Obj)
		}
		if base != nil && base.Obj != nil {
			if stPos, okS := storedPos[base.Obj]; okS && x.Pos() > stPos {
				emitPostStoreRCUHazard(in, x.Pos(), base.Name,
					"RCU/CoW hazard: snapshot \""+base.Name+"\" mutated in-place after atomic Store() causing data race with lock-free readers",
					"Copy-on-write: allocate/clone a new snapshot, mutate the copy, then Store() the new pointer.")
				delete(storedPos, base.Obj)
			}
		}
	}
}

// observeGoRCUCoWMutation catches RCU / Copy-on-Write violations where an object stored into
// atomic.Pointer / atomic.Value is mutated in place after Store() or via uncloned shallow-copy fields before Store().
func observeGoRCUCoWMutation(in goLinuxKernelInput) {
	atomicIdx := buildAtomicTypeIndex(in.pf, in.fn, in.imports)
	storedPos := make(map[*ast.Object]token.Pos)
	shallow := newRCUShallowState(atomicIdx)
	ast.Inspect(in.fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			shallow.recordValueSpec(x)
		case *ast.CallExpr:
			checkRCUCallMutation(in, x, atomicIdx, shallow.ptrAliases, storedPos)
			shallow.recordCall(x)
		case *ast.AssignStmt:
			checkRCUAssignMutation(in, x, shallow.ptrAliases, storedPos)
			shallow.recordAssign(x)
		}
		return true
	})
	emitShallowRCUHazards(in, shallow, storedPos)
}

// observeGoZeroCopyScratchEscape catches subslices derived from reusable buffers/scratch arrays
// inside Reset()/Read() loops that are retained without copying.
func observeGoZeroCopyScratchEscape(in goLinuxKernelInput) {
	ast.Inspect(in.fn.Body, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch l := n.(type) {
		case *ast.ForStmt:
			body = l.Body
		case *ast.RangeStmt:
			body = l.Body
		default:
			return true
		}
		if body != nil {
			if reused := collectReusedBuffersInLoop(body); len(reused) > 0 {
				checkScratchEscapeInLoop(in, body, reused)
			}
		}
		return true
	})
}

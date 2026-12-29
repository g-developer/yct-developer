package linux

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

type rcuShallowState struct {
	atomicIdx     *atomicTypeIndex
	loadedPtrs    map[*ast.Object]bool
	shallowCopies map[*ast.Object]bool
	ptrAliases    map[*ast.Object]*ast.Object
	clonedLocals  map[*ast.Object]bool
	clonedFields  map[*ast.Object]map[string]bool
	fieldMutPos   map[*ast.Object]token.Pos
}

func newRCUShallowState(atomicIdx *atomicTypeIndex) *rcuShallowState {
	return &rcuShallowState{
		atomicIdx:     atomicIdx,
		loadedPtrs:    make(map[*ast.Object]bool),
		shallowCopies: make(map[*ast.Object]bool),
		ptrAliases:    make(map[*ast.Object]*ast.Object),
		clonedLocals:  make(map[*ast.Object]bool),
		clonedFields:  make(map[*ast.Object]map[string]bool),
		fieldMutPos:   make(map[*ast.Object]token.Pos),
	}
}

func unwrapLoadExpr(expr ast.Expr) ast.Expr {
	cur := ast.Unparen(expr)
	for {
		switch x := cur.(type) {
		case *ast.ParenExpr:
			cur = x.X
		case *ast.TypeAssertExpr:
			cur = ast.Unparen(x.X)
		default:
			return cur
		}
	}
}

func (st *rcuShallowState) isAtomicLoadCall(expr ast.Expr) bool {
	call, ok := unwrapLoadExpr(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Load" && st.atomicIdx.isAtomicReceiver(sel.X)
}

func (st *rcuShallowState) recordLoadedOrDerefCopy(lhs *ast.Ident, rhs ast.Expr) {
	if st.isAtomicLoadCall(rhs) {
		st.loadedPtrs[lhs.Obj] = true
		return
	}
	cur := ast.Unparen(rhs)
	if ue, ok := cur.(*ast.UnaryExpr); ok && ue.Op == token.AND {
		if target, okID := ast.Unparen(ue.X).(*ast.Ident); okID && target.Obj != nil && st.shallowCopies[target.Obj] {
			st.ptrAliases[lhs.Obj] = target.Obj
			return
		}
	}
	deref, ok := cur.(*ast.StarExpr)
	if !ok {
		return
	}
	base, isID := ast.Unparen(deref.X).(*ast.Ident)
	if st.isAtomicLoadCall(deref.X) || (isID && base.Obj != nil && st.loadedPtrs[base.Obj]) {
		st.shallowCopies[lhs.Obj] = true
		return
	}
}

func isEmptySliceOrNilConv(e ast.Expr) bool {
	cur := ast.Unparen(e)
	if cl, ok := cur.(*ast.CompositeLit); ok && len(cl.Elts) == 0 {
		return true
	}
	if call, ok := cur.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if id, okID := ast.Unparen(call.Args[0]).(*ast.Ident); okID && id.Name == "nil" {
			return true
		}
	}
	return false
}

func (st *rcuShallowState) isSafeCloneRHS(rhs ast.Expr) bool {
	cur := ast.Unparen(rhs)
	switch x := cur.(type) {
	case *ast.CompositeLit:
		return true
	case *ast.Ident:
		return x.Obj != nil && st.clonedLocals[x.Obj]
	case *ast.CallExpr:
		if id, ok := ast.Unparen(x.Fun).(*ast.Ident); ok {
			if id.Name == "make" {
				return true
			}
			if id.Name == "append" && len(x.Args) >= 1 {
				if isEmptySliceOrNilConv(x.Args[0]) || st.isSafeCloneRHS(x.Args[0]) {
					return true
				}
			}
		}
		if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Clone" || sel.Sel.Name == "DeepCopy" {
				return true
			}
		}
	}
	return false
}

func (st *rcuShallowState) resolveAliasObj(id *ast.Ident) *ast.Object {
	if id == nil || id.Obj == nil {
		return nil
	}
	if orig, ok := st.ptrAliases[id.Obj]; ok && orig != nil {
		return orig
	}
	return id.Obj
}

func (st *rcuShallowState) recordSingleAssign(lhs, rhs ast.Expr) {
	if star, ok := ast.Unparen(lhs).(*ast.StarExpr); ok {
		if lhsID, okID := ast.Unparen(star.X).(*ast.Ident); okID && lhsID.Obj != nil {
			if deref, okR := ast.Unparen(rhs).(*ast.StarExpr); okR {
				base, isID := ast.Unparen(deref.X).(*ast.Ident)
				if st.isAtomicLoadCall(deref.X) || (isID && base.Obj != nil && st.loadedPtrs[base.Obj]) {
					st.shallowCopies[lhsID.Obj] = true
				}
			}
		}
		return
	}
	if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Obj != nil {
		st.recordLoadedOrDerefCopy(id, rhs)
		if st.isSafeCloneRHS(rhs) {
			st.clonedLocals[id.Obj] = true
		}
		return
	}
	sel, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
	if !ok {
		return
	}
	base, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || base.Obj == nil {
		return
	}
	baseObj := st.resolveAliasObj(base)
	if !st.shallowCopies[baseObj] {
		return
	}
	if !st.isSafeCloneRHS(rhs) {
		if call, okC := ast.Unparen(rhs).(*ast.CallExpr); okC {
			if funID, okF := ast.Unparen(call.Fun).(*ast.Ident); okF && funID.Name == "append" && len(call.Args) >= 1 {
				if argSel, okS := ast.Unparen(call.Args[0]).(*ast.SelectorExpr); okS {
					if argBase, okB := ast.Unparen(argSel.X).(*ast.Ident); okB && st.resolveAliasObj(argBase) == baseObj && argSel.Sel.Name == sel.Sel.Name && st.clonedFields[baseObj][sel.Sel.Name] {
						return
					}
				}
			}
		}
		delete(st.clonedFields[baseObj], sel.Sel.Name)
		return
	}
	if st.clonedFields[baseObj] == nil {
		st.clonedFields[baseObj] = make(map[string]bool)
	}
	st.clonedFields[baseObj][sel.Sel.Name] = true
}

func (st *rcuShallowState) recordValueSpec(vs *ast.ValueSpec) {
	for i, nm := range vs.Names {
		if nm == nil || nm.Obj == nil || nm.Name == "_" || i >= len(vs.Values) {
			continue
		}
		st.recordSingleAssign(nm, vs.Values[i])
	}
}

func (st *rcuShallowState) recordAssign(x *ast.AssignStmt) {
	if len(x.Rhs) == 1 && (len(x.Lhs) == 1 || (len(x.Lhs) == 2 && st.isAtomicLoadCall(x.Rhs[0]))) {
		st.recordSingleAssign(x.Lhs[0], x.Rhs[0])
	}
	for _, lhs := range x.Lhs {
		idx, ok := ast.Unparen(lhs).(*ast.IndexExpr)
		if !ok {
			continue
		}
		if sel, ok := ast.Unparen(idx.X).(*ast.SelectorExpr); ok {
			st.recordUnclonedFieldMutation(sel, x.Pos())
		} else if id, ok := ast.Unparen(idx.X).(*ast.Ident); ok {
			st.recordDirectLoadedMutation(id, x.Pos())
		}
	}
}

func (st *rcuShallowState) recordDirectLoadedMutation(id *ast.Ident, pos token.Pos) {
	if id == nil || id.Obj == nil || !st.loadedPtrs[id.Obj] {
		return
	}
	if _, exists := st.fieldMutPos[id.Obj]; !exists {
		st.fieldMutPos[id.Obj] = pos
	}
}

func (st *rcuShallowState) recordUnclonedFieldMutation(sel *ast.SelectorExpr, pos token.Pos) {
	base, ok := ast.Unparen(sel.X).(*ast.Ident)
	if !ok || base.Obj == nil {
		return
	}
	baseObj := st.resolveAliasObj(base)
	if st.loadedPtrs[baseObj] {
		st.recordDirectLoadedMutation(base, pos)
		return
	}
	if !st.shallowCopies[baseObj] || st.clonedFields[baseObj][sel.Sel.Name] {
		return
	}
	if _, exists := st.fieldMutPos[baseObj]; !exists {
		st.fieldMutPos[baseObj] = pos
	}
}

func (st *rcuShallowState) recordCall(x *ast.CallExpr) {
	if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
		if base, okB := ast.Unparen(sel.X).(*ast.Ident); okB && base.Obj != nil {
			baseObj := st.resolveAliasObj(base)
			if st.shallowCopies[baseObj] && st.atomicIdx.isMutatingMethodCall(baseObj, sel.Sel.Name, st.clonedFields[baseObj]) {
				if _, exists := st.fieldMutPos[baseObj]; !exists {
					st.fieldMutPos[baseObj] = x.Pos()
				}
			} else if st.loadedPtrs[baseObj] && st.atomicIdx.isMutatingMethodCall(baseObj, sel.Sel.Name, nil) {
				st.recordDirectLoadedMutation(base, x.Pos())
			}
		}
		return
	}
	funID, ok := ast.Unparen(x.Fun).(*ast.Ident)
	if !ok || len(x.Args) == 0 {
		return
	}
	var target ast.Expr
	switch funID.Name {
	case "delete":
		if len(x.Args) == 2 {
			target = x.Args[0]
		}
	case "copy":
		if len(x.Args) >= 2 {
			target = x.Args[0]
		}
	case "clear":
		if len(x.Args) == 1 {
			target = x.Args[0]
		}
	case "append":
		if len(x.Args) >= 2 {
			target = x.Args[0]
		}
	}
	if target == nil {
		return
	}
	if sel, ok := ast.Unparen(target).(*ast.SelectorExpr); ok {
		st.recordUnclonedFieldMutation(sel, x.Pos())
	} else if id, ok := ast.Unparen(target).(*ast.Ident); ok {
		st.recordDirectLoadedMutation(id, x.Pos())
	}
}

func emitShallowRCUHazards(in goLinuxKernelInput, shallow *rcuShallowState, storedPos map[*ast.Object]token.Pos) {
	for obj, mutPos := range shallow.fieldMutPos {
		if storedPos[obj].IsValid() || shallow.loadedPtrs[obj] {
			ln := in.fset.Position(mutPos).Line
			in.add(protocol.SigLinuxUnboundedMemoryOrIO, protocol.DomainLinuxSystem, in.sym, ln, ln, "audit_required", "high",
				fmt.Sprintf("RCU/CoW hazard: shallow copy %q mutates shared map/slice field in-place without deep cloning before atomic publication", obj.Name),
				"Deep-clone reference fields (maps.Clone / slices.Clone / copy) on the new snapshot before mutating and publishing via Store()/Swap().")
		}
	}
}

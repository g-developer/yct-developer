package linux

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"
)

type atomicTypeIndex struct {
	imports            map[string]string
	atomicObjs         map[*ast.Object]bool
	varTypes           map[*ast.Object]string
	structAtomicFields map[string]map[string]bool
	structRefFields    map[string]bool
	methods            map[string]*ast.FuncDecl
}

func isAtomicTypeExpr(expr ast.Expr, imports map[string]string) bool {
	cur := ast.Unparen(expr)
	for {
		switch x := cur.(type) {
		case *ast.ParenExpr:
			cur = x.X
		case *ast.StarExpr:
			cur = ast.Unparen(x.X)
		case *ast.IndexExpr:
			cur = ast.Unparen(x.X)
		case *ast.IndexListExpr:
			cur = ast.Unparen(x.X)
		case *ast.SelectorExpr:
			if x.Sel.Name != "Pointer" && x.Sel.Name != "Value" {
				return false
			}
			id, ok := ast.Unparen(x.X).(*ast.Ident)
			if !ok {
				return false
			}
			if imports != nil && imports[id.Name] == "sync/atomic" {
				return true
			}
			return len(imports) == 0 && id.Name == "atomic"
		default:
			return false
		}
	}
}

func extractStructTypeName(expr ast.Expr) string {
	cur := ast.Unparen(expr)
	for {
		switch x := cur.(type) {
		case *ast.ParenExpr:
			cur = x.X
		case *ast.StarExpr:
			cur = ast.Unparen(x.X)
		case *ast.IndexExpr:
			cur = ast.Unparen(x.X)
		case *ast.IndexListExpr:
			cur = ast.Unparen(x.X)
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			return x.Sel.Name
		default:
			return ""
		}
	}
}

func exprIsSliceMapOrPtrType(expr ast.Expr) bool {
	switch t := ast.Unparen(expr).(type) {
	case *ast.ArrayType:
		return t.Len == nil
	case *ast.MapType, *ast.StarExpr:
		return true
	}
	return false
}

func atomicExprInitType(rhs ast.Expr, imports map[string]string) (isAtomic bool, typeName string) {
	cur := ast.Unparen(rhs)
	if ue, ok := cur.(*ast.UnaryExpr); ok && ue.Op == token.AND {
		cur = ast.Unparen(ue.X)
	}
	if cl, ok := cur.(*ast.CompositeLit); ok && cl.Type != nil {
		return isAtomicTypeExpr(cl.Type, imports), extractStructTypeName(cl.Type)
	}
	if call, ok := cur.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Name == "new" {
			return isAtomicTypeExpr(call.Args[0], imports), extractStructTypeName(call.Args[0])
		}
	}
	return false, ""
}

func (idx *atomicTypeIndex) recordValueSpec(vs *ast.ValueSpec) {
	typeAtomic := vs.Type != nil && isAtomicTypeExpr(vs.Type, idx.imports)
	typeName := ""
	if vs.Type != nil {
		typeName = extractStructTypeName(vs.Type)
	}
	for i, nm := range vs.Names {
		if nm == nil || nm.Obj == nil || nm.Name == "_" {
			continue
		}
		isAt := typeAtomic
		tn := typeName
		if i < len(vs.Values) {
			rhsAt, rhsTN := atomicExprInitType(vs.Values[i], idx.imports)
			isAt = isAt || rhsAt
			if tn == "" {
				tn = rhsTN
			}
			if !isAt && idx.isAtomicReceiver(vs.Values[i]) {
				isAt = true
			}
		}
		if isAt {
			idx.atomicObjs[nm.Obj] = true
		}
		if tn != "" {
			idx.varTypes[nm.Obj] = tn
		}
	}
}

func (idx *atomicTypeIndex) recordDeclFile(pf *ast.File) {
	if pf == nil {
		return
	}
	for _, decl := range pf.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			idx.recordGenDecl(d)
		case *ast.FuncDecl:
			if d.Recv != nil && len(d.Recv.List) > 0 && d.Name != nil && d.Body != nil {
				if recvType := extractStructTypeName(d.Recv.List[0].Type); recvType != "" {
					idx.methods[recvType+"."+d.Name.Name] = d
				}
			}
		}
	}
}

func (idx *atomicTypeIndex) recordGenDecl(d *ast.GenDecl) {
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			st, ok := s.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			for _, f := range st.Fields.List {
				if exprIsSliceMapOrPtrType(f.Type) {
					idx.structRefFields[s.Name.Name] = true
				}
				if isAtomicTypeExpr(f.Type, idx.imports) {
					if idx.structAtomicFields[s.Name.Name] == nil {
						idx.structAtomicFields[s.Name.Name] = make(map[string]bool)
					}
					for _, fn := range f.Names {
						idx.structAtomicFields[s.Name.Name][fn.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			idx.recordValueSpec(s)
		}
	}
}

func buildAtomicTypeIndex(pf *ast.File, fn *ast.FuncDecl, imports map[string]string) *atomicTypeIndex {
	idx := &atomicTypeIndex{
		imports:            imports,
		atomicObjs:         make(map[*ast.Object]bool),
		varTypes:           make(map[*ast.Object]string),
		structAtomicFields: make(map[string]map[string]bool),
		structRefFields:    make(map[string]bool),
		methods:            make(map[string]*ast.FuncDecl),
	}
	idx.recordDeclFile(pf)
	if fn == nil {
		return idx
	}
	for _, fl := range []*ast.FieldList{fn.Recv, fn.Type.Params} {
		if fl == nil {
			continue
		}
		for _, field := range fl.List {
			isAt := isAtomicTypeExpr(field.Type, imports)
			tn := extractStructTypeName(field.Type)
			for _, nm := range field.Names {
				if nm == nil || nm.Obj == nil || nm.Name == "_" {
					continue
				}
				if isAt {
					idx.atomicObjs[nm.Obj] = true
				}
				if tn != "" {
					idx.varTypes[nm.Obj] = tn
				}
			}
		}
	}
	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				idx.recordValueSpec(x)
			case *ast.AssignStmt:
				for i, rhs := range x.Rhs {
					if i >= len(x.Lhs) {
						break
					}
					id, ok := ast.Unparen(x.Lhs[i]).(*ast.Ident)
					if !ok || id.Obj == nil {
						continue
					}
					if rhsAt, rhsTN := atomicExprInitType(rhs, imports); rhsAt {
						idx.atomicObjs[id.Obj] = true
					} else if idx.isAtomicReceiver(rhs) {
						idx.atomicObjs[id.Obj] = true
					} else if rhsTN != "" && idx.varTypes[id.Obj] == "" {
						idx.varTypes[id.Obj] = rhsTN
					}
					if ta, ok := ast.Unparen(rhs).(*ast.TypeAssertExpr); ok {
						if tn := extractStructTypeName(ta.Type); tn != "" {
							idx.varTypes[id.Obj] = tn
						}
					}
				}
			}
			return true
		})
	}
	return idx
}

func (idx *atomicTypeIndex) isAtomicReceiver(expr ast.Expr) bool {
	if idx == nil {
		return isAtomicStoreReceiver(expr)
	}
	cur := ast.Unparen(expr)
	if id, ok := cur.(*ast.Ident); ok && id.Obj != nil && idx.atomicObjs[id.Obj] {
		return true
	}
	if sel, ok := cur.(*ast.SelectorExpr); ok {
		if base, okB := ast.Unparen(sel.X).(*ast.Ident); okB && base.Obj != nil {
			if tn := idx.varTypes[base.Obj]; tn != "" && idx.structAtomicFields[tn][sel.Sel.Name] {
				return true
			}
		}
	}
	return isAtomicStoreReceiver(expr)
}

var (
	rcuReadOnlyMethodPrefixes = []string{"Get", "Load", "Read", "Has", "Contains", "Equal", "Is", "Validate", "Check", "Find", "Lookup"}
	rcuReadOnlyMethodExact    = map[string]bool{"Clone": true, "Copy": true, "DeepCopy": true, "Len": true, "Cap": true, "Size": true, "Count": true, "String": true, "Bytes": true}
	rcuMutatingMethodPrefixes = []string{"Mutate", "Modify", "Update", "Set", "Add", "Put", "Insert", "Append", "Delete", "Remove", "Clear", "Reset", "Merge", "Patch", "Push", "Pop", "Sort", "Write"}
)

func isLikelyMutatingMethodName(name string) bool {
	if rcuReadOnlyMethodExact[name] {
		return false
	}
	for _, p := range rcuReadOnlyMethodPrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	for _, p := range rcuMutatingMethodPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (idx *atomicTypeIndex) methodMutatesUnclonedField(fn *ast.FuncDecl, clonedFields map[string]bool) bool {
	if fn == nil || fn.Body == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
		return false
	}
	var recvObj *ast.Object
	for _, nm := range fn.Recv.List[0].Names {
		if nm != nil && nm.Obj != nil {
			recvObj = nm.Obj
		}
	}
	if recvObj == nil {
		return false
	}
	mutated := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if mutated {
			return false
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if ix, ok := ast.Unparen(lhs).(*ast.IndexExpr); ok {
					if sel, okS := ast.Unparen(ix.X).(*ast.SelectorExpr); okS {
						if id, okI := ast.Unparen(sel.X).(*ast.Ident); okI && id.Obj == recvObj && !clonedFields[sel.Sel.Name] {
							mutated = true
							return false
						}
					}
				}
			}
		case *ast.CallExpr:
			if funID, okF := ast.Unparen(x.Fun).(*ast.Ident); okF && len(x.Args) > 0 {
				if funID.Name == "delete" || funID.Name == "copy" || funID.Name == "clear" || funID.Name == "append" {
					if sel, okS := ast.Unparen(x.Args[0]).(*ast.SelectorExpr); okS {
						if id, okI := ast.Unparen(sel.X).(*ast.Ident); okI && id.Obj == recvObj && !clonedFields[sel.Sel.Name] {
							mutated = true
							return false
						}
					}
				}
			}
		}
		return true
	})
	return mutated
}

func (idx *atomicTypeIndex) isMutatingMethodCall(obj *ast.Object, method string, clonedFields map[string]bool) bool {
	if idx != nil && obj != nil {
		if tn := idx.varTypes[obj]; tn != "" {
			if fn, ok := idx.methods[tn+"."+method]; ok {
				return idx.methodMutatesUnclonedField(fn, clonedFields)
			}
			if _, hasType := idx.structAtomicFields[tn]; hasType && !idx.structRefFields[tn] {
				// Known struct with only scalar fields cannot share slice/map storage on a shallow copy.
				return isLikelyMutatingMethodName(method) && idx.structRefFields[tn]
			}
		}
	}
	return isLikelyMutatingMethodName(method)
}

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

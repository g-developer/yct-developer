package linux

import (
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

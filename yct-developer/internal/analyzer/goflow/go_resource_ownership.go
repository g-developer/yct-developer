package goflow

import (
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

type ownershipCell struct {
	id int
}

type ownershipCellData struct {
	fields map[string]ownershipVal
}

type ownershipVal struct {
	resPos   token.Pos
	cell     *ownershipCell
	isPtr    bool
	cellType string
	fnLit    *ast.FuncLit
}

type ownershipState struct {
	env   map[any]ownershipVal
	cells map[*ownershipCell]ownershipCellData
}

type deferredOwnershipAction struct {
	kind    string
	callee  string
	args    []ownershipVal
	callPos token.Pos
	fnLit   *ast.FuncLit
}

type ownershipAnalysisCtx struct {
	fn              *ast.FuncDecl
	helpers         ResourceHelperSummary
	originsByPos    map[token.Pos]ResourceOriginSpec
	outcomes        map[token.Pos]*ResourceOwnershipOutcome
	structFields    map[string][]string
	valueStructObjs map[*ast.Object]bool
	objTypes        map[*ast.Object]string
	nextCellID      int
	deferred        []deferredOwnershipAction
	activeFuncLits  map[*ast.FuncLit]bool
}

// AnalyzeFuncResourceOwnership computes order-aware ownership outcomes for tracked resources
// across wrapper structs, pointer aliases, field rebindings, defers, helper calls, and returns.
func AnalyzeFuncResourceOwnership(
	file *ast.File,
	fn *ast.FuncDecl,
	helpers ResourceHelperSummary,
	origins []ResourceOriginSpec,
) map[token.Pos]*ResourceOwnershipOutcome {
	outcomes := make(map[token.Pos]*ResourceOwnershipOutcome, len(origins))
	if fn == nil || fn.Body == nil || len(origins) == 0 {
		return outcomes
	}
	originsByPos := make(map[token.Pos]ResourceOriginSpec, len(origins))
	for _, org := range origins {
		originsByPos[org.Pos] = org
		outcomes[org.Pos] = &ResourceOwnershipOutcome{}
	}
	valStructObjs, objTypes := collectFuncStructObjMeta(fn)
	ctx := &ownershipAnalysisCtx{
		fn:              fn,
		helpers:         helpers,
		originsByPos:    originsByPos,
		outcomes:        outcomes,
		structFields:    collectFileStructFieldOrder(file),
		valueStructObjs: valStructObjs,
		objTypes:        objTypes,
	}
	st := newOwnershipState()
	_, stops := ctx.walkBlock(fn.Body, st)
	if !stops {
		ctx.applyDeferred(st)
	}
	return outcomes
}

func collectFileStructFieldOrder(f *ast.File) map[string][]string {
	out := make(map[string][]string)
	if f == nil {
		return out
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, okTS := spec.(*ast.TypeSpec)
			if !okTS {
				continue
			}
			st, okST := ts.Type.(*ast.StructType)
			if !okST || st.Fields == nil {
				continue
			}
			var names []string
			for _, field := range st.Fields.List {
				for _, nm := range field.Names {
					names = append(names, nm.Name)
				}
				if len(field.Names) == 0 {
					names = append(names, astcore.ExprName(field.Type))
				}
			}
			out[ts.Name.Name] = names
		}
	}
	return out
}

func stripPtrTypeName(e ast.Expr) (name string, isPtr bool) {
	cur := ast.Unparen(e)
	if st, ok := cur.(*ast.StarExpr); ok {
		isPtr = true
		cur = ast.Unparen(st.X)
	}
	name = astcore.ExprName(cur)
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		name = name[dot+1:]
	}
	return name, isPtr
}

func collectFuncStructObjMeta(fn *ast.FuncDecl) (map[*ast.Object]bool, map[*ast.Object]string) {
	valObjs := make(map[*ast.Object]bool)
	objTypes := make(map[*ast.Object]string)
	recordFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			tn, isPtr := stripPtrTypeName(f.Type)
			for _, nm := range f.Names {
				if nm == nil || nm.Obj == nil {
					continue
				}
				if tn != "" {
					objTypes[nm.Obj] = tn
				}
				if !isPtr {
					if _, isId := ast.Unparen(f.Type).(*ast.Ident); isId {
						valObjs[nm.Obj] = true
					}
				}
			}
		}
	}
	if fn.Type != nil {
		recordFieldList(fn.Type.Params)
	}
	recordFieldList(fn.Recv)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok && vs.Type != nil {
			tn, isPtr := stripPtrTypeName(vs.Type)
			for _, nm := range vs.Names {
				if nm == nil || nm.Obj == nil {
					continue
				}
				if tn != "" {
					objTypes[nm.Obj] = tn
				}
				if !isPtr {
					valObjs[nm.Obj] = true
				}
			}
		}
		return true
	})
	return valObjs, objTypes
}

func newOwnershipState() *ownershipState {
	return &ownershipState{
		env:   make(map[any]ownershipVal),
		cells: make(map[*ownershipCell]ownershipCellData),
	}
}

func (st *ownershipState) cloneForCallback() *ownershipState {
	cp := newOwnershipState()
	for k, v := range st.env {
		if v.fnLit != nil {
			cp.env[k] = ownershipVal{fnLit: v.fnLit}
		}
	}
	return cp
}

func (st *ownershipState) clone() *ownershipState {
	cp := &ownershipState{
		env:   maps.Clone(st.env),
		cells: make(map[*ownershipCell]ownershipCellData, len(st.cells)),
	}
	for cell, data := range st.cells {
		cp.cells[cell] = ownershipCellData{fields: maps.Clone(data.fields)}
	}
	return cp
}

func ownershipKey(id *ast.Ident) any {
	if id == nil {
		return nil
	}
	if id.Obj != nil {
		return id.Obj
	}
	return id.Name
}

func (c *ownershipAnalysisCtx) newCell(st *ownershipState) *ownershipCell {
	c.nextCellID++
	cell := &ownershipCell{id: c.nextCellID}
	st.cells[cell] = ownershipCellData{fields: make(map[string]ownershipVal)}
	return cell
}

func (c *ownershipAnalysisCtx) cloneCell(src *ownershipCell, st *ownershipState) *ownershipCell {
	dst := c.newCell(st)
	if data, ok := st.cells[src]; ok && len(data.fields) > 0 {
		fields := make(map[string]ownershipVal, len(data.fields))
		for k, fv := range data.fields {
			if fv.cell != nil && !fv.isPtr {
				fv.cell = c.cloneCell(fv.cell, st)
			}
			fields[k] = fv
		}
		st.cells[dst] = ownershipCellData{fields: fields}
	}
	return dst
}

func (c *ownershipAnalysisCtx) ensureIdentCell(id *ast.Ident, st *ownershipState, isPtr bool) ownershipVal {
	k := ownershipKey(id)
	if v, ok := st.env[k]; ok && (v.cell != nil || v.resPos != 0) {
		return v
	}
	cell := c.newCell(st)
	v := ownershipVal{cell: cell, isPtr: isPtr, cellType: c.objTypes[id.Obj]}
	st.env[k] = v
	return v
}

func (c *ownershipAnalysisCtx) evalExpr(e ast.Expr, st *ownershipState) ownershipVal {
	if e == nil {
		return ownershipVal{}
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if x.Name == "_" || x.Name == "nil" {
			return ownershipVal{}
		}
		k := ownershipKey(x)
		v, ok := st.env[k]
		if !ok {
			return c.ensureIdentCell(x, st, !c.valueStructObjs[x.Obj])
		}
		if v.cell != nil && !v.isPtr {
			return ownershipVal{cell: c.cloneCell(v.cell, st), isPtr: false, cellType: v.cellType}
		}
		return v
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return c.evalAddrOf(x.X, st)
		}
	case *ast.StarExpr:
		v := c.evalExpr(x.X, st)
		if v.cell != nil {
			return ownershipVal{cell: c.cloneCell(v.cell, st), isPtr: false, cellType: v.cellType}
		}
		return v
	case *ast.CompositeLit:
		return c.evalCompositeLit(x, st)
	case *ast.SelectorExpr:
		if x.Sel.Name == "Body" {
			return c.evalExpr(x.X, st)
		}
		base := c.evalSelectorBase(x.X, st)
		if base.cell != nil {
			return st.cells[base.cell].fields[x.Sel.Name]
		}
	case *ast.FuncLit:
		return ownershipVal{fnLit: x}
	case *ast.CallExpr:
		return c.evalCallExprResult(x, st)
	}
	return ownershipVal{}
}

func (c *ownershipAnalysisCtx) evalSelectorBase(e ast.Expr, st *ownershipState) ownershipVal {
	cur := ast.Unparen(e)
	if id, ok := cur.(*ast.Ident); ok {
		if id.Name == "_" || id.Name == "nil" {
			return ownershipVal{}
		}
		return c.ensureIdentCell(id, st, !c.valueStructObjs[id.Obj])
	}
	if sel, ok := cur.(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "Body" {
			return c.evalSelectorBase(sel.X, st)
		}
		base := c.evalSelectorBase(sel.X, st)
		if base.cell == nil {
			return ownershipVal{}
		}
		data := st.cells[base.cell]
		fv, ok := data.fields[sel.Sel.Name]
		if !ok || (fv.cell == nil && fv.resPos == 0) {
			fv = ownershipVal{cell: c.newCell(st), isPtr: true}
			data.fields[sel.Sel.Name] = fv
			st.cells[base.cell] = data
		}
		return fv
	}
	return c.evalExpr(cur, st)
}

func (c *ownershipAnalysisCtx) evalAddrOf(e ast.Expr, st *ownershipState) ownershipVal {
	cur := ast.Unparen(e)
	if id, ok := cur.(*ast.Ident); ok && id.Name != "_" && id.Name != "nil" {
		v := c.ensureIdentCell(id, st, !c.valueStructObjs[id.Obj])
		if v.cell != nil {
			return ownershipVal{cell: v.cell, isPtr: true, cellType: v.cellType}
		}
		return v
	}
	v := c.evalExpr(cur, st)
	if v.cell != nil {
		v.isPtr = true
	}
	return v
}

func (c *ownershipAnalysisCtx) evalCompositeLit(x *ast.CompositeLit, st *ownershipState) ownershipVal {
	cell := c.newCell(st)
	data := st.cells[cell]
	tName := strings.TrimPrefix(astcore.ExprName(x.Type), "*")
	if dot := strings.LastIndexByte(tName, '.'); dot >= 0 {
		tName = tName[dot+1:]
	}
	posFields := c.structFields[tName]
	for i, elt := range x.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if fid, okID := kv.Key.(*ast.Ident); okID {
				data.fields[fid.Name] = c.evalExpr(kv.Value, st)
			}
		} else if i < len(posFields) {
			data.fields[posFields[i]] = c.evalExpr(elt, st)
		} else {
			data.fields[fmt.Sprintf("#%d", i)] = c.evalExpr(elt, st)
		}
	}
	st.cells[cell] = data
	return ownershipVal{cell: cell, isPtr: false, cellType: tName}
}

func (c *ownershipAnalysisCtx) evalCallExprResult(x *ast.CallExpr, st *ownershipState) ownershipVal {
	callee := astcore.ExprName(x.Fun)
	if callee == "new" && len(x.Args) == 1 {
		return ownershipVal{cell: c.newCell(st), isPtr: true}
	}
	for argIdx, arg := range x.Args {
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.TransfersParamFields) {
			argVal := c.evalExpr(arg, st)
			if fp == "" {
				return argVal
			}
			cell := c.newCell(st)
			data := st.cells[cell]
			data.fields[fp] = argVal
			st.cells[cell] = data
			return ownershipVal{cell: cell, isPtr: true}
		}
	}
	if astcore.IsWrapperConstructorCallee(callee) {
		for _, arg := range x.Args {
			v := c.evalExpr(arg, st)
			if v.resPos != 0 || v.cell != nil {
				return v
			}
		}
	}
	return ownershipVal{}
}

func (c *ownershipAnalysisCtx) assignExpr(lhs ast.Expr, val ownershipVal, st *ownershipState) {
	switch x := ast.Unparen(lhs).(type) {
	case *ast.Ident:
		if x.Name != "_" {
			st.env[ownershipKey(x)] = val
		}
	case *ast.SelectorExpr:
		if x.Sel.Name == "Body" {
			return
		}
		base := c.evalSelectorBase(x.X, st)
		if base.cell != nil {
			data := st.cells[base.cell]
			if data.fields == nil {
				data.fields = make(map[string]ownershipVal)
			}
			data.fields[x.Sel.Name] = val
			st.cells[base.cell] = data
		}
	case *ast.StarExpr:
		base := c.evalSelectorBase(x.X, st)
		if base.cell != nil {
			if val.cell != nil {
				st.cells[base.cell] = ownershipCellData{fields: maps.Clone(st.cells[val.cell].fields)}
			} else {
				st.cells[base.cell] = ownershipCellData{fields: make(map[string]ownershipVal)}
			}
		}
	}
}

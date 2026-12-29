package goflow

import (
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

// ResourceHelperSummary describes per-callee parameter field paths closed, err-checked,
// bounded-drained, or transferred by helper functions. Field path "" means the parameter itself.
type ResourceHelperSummary struct {
	ClosesParamFields    map[string]map[int]map[string]bool
	ErrChecksParamFields map[string]map[int]map[string]bool
	BoundedParamFields   map[string]map[int]map[string]bool
	TransfersParamFields map[string]map[int]map[string]bool
	IsRowsCollector      func(callee string) bool
	IsBoundedDrain       func(call *ast.CallExpr) bool
}

// ResourceOriginSpec identifies a tracked resource allocation site inside a function.
type ResourceOriginSpec struct {
	Pos  token.Pos
	Obj  *ast.Object
	Name string
}

// ResourceOwnershipOutcome summarizes observed ownership lifecycle events for a resource.
type ResourceOwnershipOutcome struct {
	Returned    bool
	Closed      bool
	ClosePos    token.Pos
	ErrChecked  bool
	ErrCheckPos token.Pos
	Bounded     bool
	DrainPos    token.Pos
}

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

func addParamFieldFlag(m map[string]map[int]map[string]bool, key string, idx int, fieldPath string) {
	if m[key] == nil {
		m[key] = make(map[int]map[string]bool)
	}
	if m[key][idx] == nil {
		m[key][idx] = make(map[string]bool)
	}
	m[key][idx][fieldPath] = true
}

func matchingParamFieldPaths(callee string, argIdx int, m map[string]map[int]map[string]bool) map[string]bool {
	if callee == "" || argIdx < -1 || len(m) == 0 {
		return nil
	}
	if pm := m[callee]; pm != nil && len(pm[argIdx]) > 0 {
		return pm[argIdx]
	}
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		if pm := m[callee[dot+1:]]; pm != nil && len(pm[argIdx]) > 0 {
			return pm[argIdx]
		}
	}
	return nil
}

func composeFieldPath(prefix, suffix string) string {
	switch {
	case prefix == "":
		return suffix
	case suffix == "":
		return prefix
	default:
		return prefix + "." + suffix
	}
}

// ExtractExprParamFieldPath resolves an expression against known parameter bindings,
// stripping any trailing ".Body" selector and returning (paramIdx, fieldPath, ok).
func ExtractExprParamFieldPath(e ast.Expr, paramIdx map[string]int, paramPaths map[string]string) (int, string, bool) {
	if e == nil || len(paramIdx) == 0 {
		return -1, "", false
	}
	var segs []string
	cur := ast.Unparen(e)
	if sel, ok := cur.(*ast.SelectorExpr); ok && sel.Sel != nil && sel.Sel.Name == "Body" {
		cur = ast.Unparen(sel.X)
	}
	for {
		switch x := cur.(type) {
		case *ast.ParenExpr:
			cur = x.X
		case *ast.StarExpr:
			cur = x.X
		case *ast.SelectorExpr:
			if x.Sel != nil {
				segs = append(segs, x.Sel.Name)
			}
			cur = ast.Unparen(x.X)
		case *ast.Ident:
			idx, ok := paramIdx[x.Name]
			if !ok {
				return -1, "", false
			}
			for i, j := 0, len(segs)-1; i < j; i, j = i+1, j-1 {
				segs[i], segs[j] = segs[j], segs[i]
			}
			return idx, composeFieldPath(paramPaths[x.Name], strings.Join(segs, ".")), true
		default:
			return -1, "", false
		}
	}
}

type fileHelperScanEntry struct {
	keys       []string
	recvKey    string
	paramCalls []fileHelperParamCall
}

type fileHelperParamCall struct {
	callee    string
	argIdx    int
	paramIdx  int
	fieldPath string
}

// CollectFileResourceHelperSummary extracts field-aware close, err-check, bounded-drain,
// and ownership-transfer helper summaries across all functions in pf.
func CollectFileResourceHelperSummary(pf *ast.File, isBoundedDrain func(*ast.CallExpr) bool) ResourceHelperSummary {
	return CollectFilesResourceHelperSummary([]*ast.File{pf}, isBoundedDrain)
}

// CollectFilesResourceHelperSummary extracts field-aware close, err-check, bounded-drain,
// and ownership-transfer helper summaries across all files in a package.
func CollectFilesResourceHelperSummary(files []*ast.File, isBoundedDrain func(*ast.CallExpr) bool) ResourceHelperSummary {
	sum := ResourceHelperSummary{
		ClosesParamFields:    make(map[string]map[int]map[string]bool),
		ErrChecksParamFields: make(map[string]map[int]map[string]bool),
		BoundedParamFields:   make(map[string]map[int]map[string]bool),
		TransfersParamFields: make(map[string]map[int]map[string]bool),
		IsRowsCollector:      astcore.IsRowsCollectorHelperCall,
		IsBoundedDrain:       isBoundedDrain,
	}
	var entries []fileHelperScanEntry
	for _, pf := range files {
		if pf == nil {
			continue
		}
		for _, decl := range pf.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name == nil {
				continue
			}
			paramIdx := astcore.FlattenFuncParamIndices(fn.Type)
			recv := astcore.ReceiverTypeName(fn.Recv)
			if recv != "" && fn.Recv != nil {
				for _, field := range fn.Recv.List {
					for _, nm := range field.Names {
						if nm != nil && nm.Name != "" && nm.Name != "_" {
							paramIdx[nm.Name] = -1
						}
					}
				}
			}
			if len(paramIdx) == 0 {
				continue
			}
			var keys []string
			if recv != "" {
				keys = append(keys, recv+"."+fn.Name.Name)
				if len(astcore.FlattenFuncParamIndices(fn.Type)) > 0 {
					keys = append(keys, fn.Name.Name)
				}
			} else {
				keys = append(keys, fn.Name.Name)
			}
			entries = append(entries, scanSingleFileHelperBody(fn.Body, keys, recv, paramIdx, isBoundedDrain, &sum))
		}
	}
	for range 2 {
		propagateFileHelperSummary(entries, &sum)
	}
	return sum
}

func helperKeysForIdx(keys []string, recvKey string, idx int) []string {
	if idx < 0 {
		if recvKey == "" {
			return nil
		}
		return []string{recvKey}
	}
	return keys
}

func scanSingleFileHelperBody(
	body *ast.BlockStmt,
	keys []string,
	recv string,
	paramIdx map[string]int,
	isBoundedDrain func(*ast.CallExpr) bool,
	sum *ResourceHelperSummary,
) fileHelperScanEntry {
	recvKey := ""
	if recv != "" && len(keys) > 0 {
		recvKey = keys[0]
	}
	paramPaths := make(map[string]string)
	var calls []fileHelperParamCall
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			scanHelperFieldAssign(x, paramIdx, paramPaths)
		case *ast.ReturnStmt:
			scanHelperFieldReturn(x, keys, recvKey, paramIdx, paramPaths, sum)
		case *ast.CallExpr:
			scanHelperFieldCall(x, keys, recvKey, paramIdx, paramPaths, isBoundedDrain, sum, &calls)
		}
		return true
	})
	return fileHelperScanEntry{keys: keys, recvKey: recvKey, paramCalls: calls}
}

func scanHelperFieldAssign(x *ast.AssignStmt, paramIdx map[string]int, paramPaths map[string]string) {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			break
		}
		id, ok := ast.Unparen(x.Lhs[i]).(*ast.Ident)
		if !ok || id.Name == "" || id.Name == "_" {
			continue
		}
		if idx, fp, hit := ExtractExprParamFieldPath(rhs, paramIdx, paramPaths); hit {
			paramIdx[id.Name] = idx
			paramPaths[id.Name] = fp
		} else if x.Tok == token.ASSIGN {
			delete(paramIdx, id.Name)
			delete(paramPaths, id.Name)
		}
	}
}

func scanHelperFieldReturn(x *ast.ReturnStmt, keys []string, recvKey string, paramIdx map[string]int, paramPaths map[string]string, sum *ResourceHelperSummary) {
	for _, res := range x.Results {
		if idx, fp, hit := ExtractExprParamFieldPath(res, paramIdx, paramPaths); hit && fp == "" {
			for _, k := range helperKeysForIdx(keys, recvKey, idx) {
				addParamFieldFlag(sum.TransfersParamFields, k, idx, "")
			}
			continue
		}
		recordCompositeReturnTransfers(res, keys, recvKey, paramIdx, paramPaths, sum)
	}
}

func recordCompositeReturnTransfers(e ast.Expr, keys []string, recvKey string, paramIdx map[string]int, paramPaths map[string]string, sum *ResourceHelperSummary) {
	cur := ast.Unparen(e)
	if ue, ok := cur.(*ast.UnaryExpr); ok && ue.Op == token.AND {
		cur = ast.Unparen(ue.X)
	}
	cl, ok := cur.(*ast.CompositeLit)
	if !ok {
		return
	}
	for _, elt := range cl.Elts {
		kv, okKV := elt.(*ast.KeyValueExpr)
		if !okKV {
			continue
		}
		fid, okID := kv.Key.(*ast.Ident)
		if !okID {
			continue
		}
		if idx, fp, hit := ExtractExprParamFieldPath(kv.Value, paramIdx, paramPaths); hit && fp == "" {
			for _, k := range helperKeysForIdx(keys, recvKey, idx) {
				addParamFieldFlag(sum.TransfersParamFields, k, idx, fid.Name)
			}
		}
	}
}

func scanHelperFieldCall(
	x *ast.CallExpr,
	keys []string,
	recvKey string,
	paramIdx map[string]int,
	paramPaths map[string]string,
	isBoundedDrain func(*ast.CallExpr) bool,
	sum *ResourceHelperSummary,
	calls *[]fileHelperParamCall,
) {
	if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "Close" {
			if idx, fp, hit := ExtractExprParamFieldPath(sel.X, paramIdx, paramPaths); hit {
				for _, k := range helperKeysForIdx(keys, recvKey, idx) {
					addParamFieldFlag(sum.ClosesParamFields, k, idx, fp)
				}
			}
		} else if sel.Sel.Name == "Err" {
			if idx, fp, hit := ExtractExprParamFieldPath(sel.X, paramIdx, paramPaths); hit {
				for _, k := range helperKeysForIdx(keys, recvKey, idx) {
					addParamFieldFlag(sum.ErrChecksParamFields, k, idx, fp)
				}
			}
		}
	}
	if isBoundedDrain != nil && isBoundedDrain(x) {
		for _, arg := range x.Args {
			ast.Inspect(arg, func(sub ast.Node) bool {
				if expr, ok := sub.(ast.Expr); ok {
					if idx, fp, hit := ExtractExprParamFieldPath(expr, paramIdx, paramPaths); hit {
						for _, k := range helperKeysForIdx(keys, recvKey, idx) {
							addParamFieldFlag(sum.BoundedParamFields, k, idx, fp)
						}
					}
				}
				return true
			})
		}
	}
	callee := astcore.ExprName(x.Fun)
	if callee == "" {
		return
	}
	if astcore.IsRowsCollectorHelperCall(callee) {
		for _, arg := range x.Args {
			if idx, fp, hit := ExtractExprParamFieldPath(arg, paramIdx, paramPaths); hit {
				for _, k := range helperKeysForIdx(keys, recvKey, idx) {
					addParamFieldFlag(sum.ClosesParamFields, k, idx, fp)
					addParamFieldFlag(sum.ErrChecksParamFields, k, idx, fp)
				}
			}
		}
	}
	for argIdx, arg := range x.Args {
		if idx, fp, hit := ExtractExprParamFieldPath(arg, paramIdx, paramPaths); hit {
			*calls = append(*calls, fileHelperParamCall{callee: callee, argIdx: argIdx, paramIdx: idx, fieldPath: fp})
		}
	}
}

func propagateFileHelperSummary(entries []fileHelperScanEntry, sum *ResourceHelperSummary) {
	for _, ent := range entries {
		for _, pc := range ent.paramCalls {
			for _, m := range []map[string]map[int]map[string]bool{
				sum.ClosesParamFields,
				sum.ErrChecksParamFields,
				sum.BoundedParamFields,
			} {
				for suffix := range matchingParamFieldPaths(pc.callee, pc.argIdx, m) {
					fullPath := composeFieldPath(pc.fieldPath, suffix)
					for _, k := range helperKeysForIdx(ent.keys, ent.recvKey, pc.paramIdx) {
						addParamFieldFlag(m, k, pc.paramIdx, fullPath)
					}
				}
			}
		}
	}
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

func resolveValByFieldPath(v ownershipVal, fp string, st *ownershipState) ownershipVal {
	if fp == "" {
		return v
	}
	for _, seg := range strings.Split(fp, ".") {
		if v.cell == nil {
			return ownershipVal{}
		}
		v = st.cells[v.cell].fields[seg]
	}
	return v
}

func (c *ownershipAnalysisCtx) markClosed(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.Closed = true
		if out.ClosePos == 0 {
			out.ClosePos = pos
		}
	}
}

func (c *ownershipAnalysisCtx) markErrChecked(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.ErrChecked = true
		if out.ErrCheckPos == 0 {
			out.ErrCheckPos = pos
		}
	}
}

func (c *ownershipAnalysisCtx) markBounded(v ownershipVal, pos token.Pos) {
	if v.resPos == 0 {
		return
	}
	if out := c.outcomes[v.resPos]; out != nil {
		out.Bounded = true
		out.DrainPos = pos
	}
}

func (c *ownershipAnalysisCtx) markReturned(v ownershipVal, st *ownershipState, seen map[*ownershipCell]bool) {
	if v.resPos != 0 {
		if out := c.outcomes[v.resPos]; out != nil {
			out.Returned = true
		}
	}
	if v.cell == nil || seen[v.cell] {
		return
	}
	seen[v.cell] = true
	for _, fv := range st.cells[v.cell].fields {
		c.markReturned(fv, st, seen)
	}
}

func (c *ownershipAnalysisCtx) applyHelperRecv(sel *ast.SelectorExpr, pos token.Pos, st *ownershipState) {
	if sel == nil || sel.Sel == nil {
		return
	}
	recvVal := c.evalExpr(sel.X, st)
	if recvVal.cell == nil || recvVal.cellType == "" {
		return
	}
	key := recvVal.cellType + "." + sel.Sel.Name
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.ClosesParamFields) {
		c.markClosed(resolveValByFieldPath(recvVal, fp, st), pos)
	}
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.ErrChecksParamFields) {
		c.markErrChecked(resolveValByFieldPath(recvVal, fp, st), pos)
	}
	for fp := range matchingParamFieldPaths(key, -1, c.helpers.BoundedParamFields) {
		c.markBounded(resolveValByFieldPath(recvVal, fp, st), pos)
	}
}

func (c *ownershipAnalysisCtx) inspectCall(call *ast.CallExpr, st *ownershipState) {
	if call == nil {
		return
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "Close" {
			c.markClosed(c.evalExpr(sel.X, st), call.Pos())
		} else if sel.Sel.Name == "Err" {
			c.markErrChecked(c.evalExpr(sel.X, st), call.Pos())
		}
		c.applyHelperRecv(sel, call.Pos(), st)
	}
	if c.helpers.IsBoundedDrain != nil && c.helpers.IsBoundedDrain(call) {
		for _, arg := range call.Args {
			ast.Inspect(arg, func(sub ast.Node) bool {
				if expr, ok := sub.(ast.Expr); ok {
					c.markBounded(c.evalExpr(expr, st), call.Pos())
				}
				return true
			})
		}
	}
	callee := astcore.ExprName(call.Fun)
	if c.helpers.IsRowsCollector != nil && c.helpers.IsRowsCollector(callee) {
		for _, arg := range call.Args {
			v := c.evalExpr(arg, st)
			c.markClosed(v, call.Pos())
			c.markErrChecked(v, call.Pos())
		}
	}
	args := make([]ownershipVal, len(call.Args))
	for i, arg := range call.Args {
		args[i] = c.evalExpr(arg, st)
	}
	c.applyHelperArgs(callee, args, call.Pos(), st)
	if v := c.evalExpr(call.Fun, st); v.fnLit != nil {
		c.walkIsolatedFuncLit(v.fnLit, st)
	}
	for _, arg := range call.Args {
		switch a := ast.Unparen(arg).(type) {
		case *ast.CallExpr:
			c.inspectCall(a, st)
		case *ast.FuncLit:
			// Inspect callback closure body with callable fnLit bindings only, keeping outer resources isolated.
			c.walkIsolatedFuncLit(a, st.cloneForCallback())
		}
	}
}

func (c *ownershipAnalysisCtx) walkIsolatedFuncLit(fl *ast.FuncLit, cbSt *ownershipState) {
	if fl == nil || fl.Body == nil || cbSt == nil || c.activeFuncLits[fl] {
		return
	}
	if c.activeFuncLits == nil {
		c.activeFuncLits = make(map[*ast.FuncLit]bool)
	}
	c.activeFuncLits[fl] = true
	outerDeferred := c.deferred
	c.deferred = nil
	defer func() {
		c.deferred = outerDeferred
		delete(c.activeFuncLits, fl)
	}()
	_, stops := c.walkBlock(fl.Body, cbSt)
	if !stops {
		c.applyDeferred(cbSt)
	}
}

func (c *ownershipAnalysisCtx) applyHelperArgs(callee string, args []ownershipVal, pos token.Pos, st *ownershipState) {
	for argIdx, argVal := range args {
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.ClosesParamFields) {
			c.markClosed(resolveValByFieldPath(argVal, fp, st), pos)
		}
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.ErrChecksParamFields) {
			c.markErrChecked(resolveValByFieldPath(argVal, fp, st), pos)
		}
		for fp := range matchingParamFieldPaths(callee, argIdx, c.helpers.BoundedParamFields) {
			c.markBounded(resolveValByFieldPath(argVal, fp, st), pos)
		}
	}
}

func (c *ownershipAnalysisCtx) handleDeferStmt(ds *ast.DeferStmt, st *ownershipState) {
	if ds == nil || ds.Call == nil {
		return
	}
	call := ds.Call
	if v := c.evalExpr(call.Fun, st); v.fnLit != nil {
		c.deferred = append(c.deferred, deferredOwnershipAction{kind: "closure", fnLit: v.fnLit, callPos: call.Pos()})
		return
	}
	// Direct receiver close/err/drain evaluates its receiver and args at the defer statement,
	// whereas a wrapper method call (defer w.Close()) evaluates w at defer and reads fields at return.
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && (sel.Sel.Name == "Close" || sel.Sel.Name == "Err") {
		recvVal := c.evalExpr(sel.X, st)
		if recvVal.cell != nil && recvVal.cellType != "" {
			key := recvVal.cellType + "." + sel.Sel.Name
			if len(matchingParamFieldPaths(key, -1, c.helpers.ClosesParamFields)) > 0 ||
				len(matchingParamFieldPaths(key, -1, c.helpers.ErrChecksParamFields)) > 0 {
				c.deferred = append(c.deferred, deferredOwnershipAction{kind: "recv", callee: key, args: []ownershipVal{recvVal}, callPos: call.Pos()})
				return
			}
		}
		c.inspectCall(call, st)
		return
	}
	if c.helpers.IsBoundedDrain != nil && c.helpers.IsBoundedDrain(call) {
		c.inspectCall(call, st)
		return
	}
	callee := astcore.ExprName(call.Fun)
	args := make([]ownershipVal, len(call.Args))
	for i, arg := range call.Args {
		args[i] = c.evalExpr(arg, st)
	}
	c.deferred = append(c.deferred, deferredOwnershipAction{kind: "helper", callee: callee, args: args, callPos: call.Pos()})
}

func (c *ownershipAnalysisCtx) applyDeferred(st *ownershipState) {
	for i := len(c.deferred) - 1; i >= 0; i-- {
		d := c.deferred[i]
		if d.kind == "closure" && d.fnLit != nil {
			c.walkBlock(d.fnLit.Body, st)
			continue
		}
		if d.kind == "recv" && len(d.args) == 1 {
			for fp := range matchingParamFieldPaths(d.callee, -1, c.helpers.ClosesParamFields) {
				c.markClosed(resolveValByFieldPath(d.args[0], fp, st), d.callPos)
			}
			for fp := range matchingParamFieldPaths(d.callee, -1, c.helpers.ErrChecksParamFields) {
				c.markErrChecked(resolveValByFieldPath(d.args[0], fp, st), d.callPos)
			}
			continue
		}
		c.applyHelperArgs(d.callee, d.args, d.callPos, st)
	}
}

func (c *ownershipAnalysisCtx) inspectExprCalls(e ast.Expr, st *ownershipState) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(sub ast.Node) bool {
		if _, isFn := sub.(*ast.FuncLit); isFn {
			return false
		}
		if call, ok := sub.(*ast.CallExpr); ok {
			c.inspectCall(call, st)
			return false
		}
		return true
	})
}

func (c *ownershipAnalysisCtx) stepAssign(x *ast.AssignStmt, st *ownershipState) {
	if _, isOrigin := c.originsByPos[x.Pos()]; isOrigin && len(x.Lhs) > 0 {
		for _, rhs := range x.Rhs {
			if call, ok := ast.Unparen(rhs).(*ast.CallExpr); ok {
				c.inspectCall(call, st)
			}
		}
		c.assignExpr(x.Lhs[0], ownershipVal{resPos: x.Pos()}, st)
		return
	}
	rhsVals := make([]ownershipVal, len(x.Rhs))
	for i, rhs := range x.Rhs {
		c.inspectExprCalls(rhs, st)
		rhsVals[i] = c.evalExpr(rhs, st)
	}
	for i, lhs := range x.Lhs {
		var val ownershipVal
		if i < len(rhsVals) {
			val = rhsVals[i]
		}
		c.assignExpr(lhs, val, st)
	}
}

func (c *ownershipAnalysisCtx) stepDeclStmt(x *ast.DeclStmt, st *ownershipState) {
	gd, ok := x.Decl.(*ast.GenDecl)
	if !ok || (gd.Tok != token.VAR && gd.Tok != token.CONST) {
		return
	}
	for _, spec := range gd.Specs {
		vs, okVS := spec.(*ast.ValueSpec)
		if !okVS {
			continue
		}
		for i, nm := range vs.Names {
			if nm == nil || nm.Name == "_" {
				continue
			}
			if i < len(vs.Values) {
				c.inspectExprCalls(vs.Values[i], st)
				c.assignExpr(nm, c.evalExpr(vs.Values[i], st), st)
			} else if vs.Type != nil {
				_, isPtr := ast.Unparen(vs.Type).(*ast.StarExpr)
				c.ensureIdentCell(nm, st, isPtr)
			}
		}
	}
}

func (c *ownershipAnalysisCtx) stepIfStmt(x *ast.IfStmt, st *ownershipState) bool {
	if x.Init != nil {
		c.stepStmt(x.Init, st)
	}
	c.inspectExprCalls(x.Cond, st)
	savedDeferred := len(c.deferred)
	thenSt := st.clone()
	elseSt := st.clone()
	_, thenStops := c.walkBlock(x.Body, thenSt)
	c.deferred = c.deferred[:savedDeferred]
	elseStops := false
	if x.Else != nil {
		_, elseStops = c.walkStmtAsBlock(x.Else, elseSt)
		c.deferred = c.deferred[:savedDeferred]
	}
	switch {
	case thenStops && !elseStops:
		*st = *elseSt
	case elseStops && !thenStops:
		*st = *thenSt
	default:
		*st = *thenSt
	}
	return thenStops && elseStops
}

func (c *ownershipAnalysisCtx) walkStmtAsBlock(stmt ast.Stmt, st *ownershipState) (ownershipVal, bool) {
	if bs, ok := stmt.(*ast.BlockStmt); ok {
		return c.walkBlock(bs, st)
	}
	return c.walkBlock(&ast.BlockStmt{List: []ast.Stmt{stmt}}, st)
}

func (c *ownershipAnalysisCtx) stepBranchStmt(stmt ast.Stmt, st *ownershipState) (handled, stops bool) {
	switch x := stmt.(type) {
	case *ast.IfStmt:
		return true, c.stepIfStmt(x, st)
	case *ast.SwitchStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		if x.Body != nil {
			for _, cl := range x.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					branch := st.clone()
					savedDef := len(c.deferred)
					c.walkBlock(&ast.BlockStmt{List: cc.Body}, branch)
					c.deferred = c.deferred[:savedDef]
				}
			}
		}
		return true, false
	case *ast.TypeSwitchStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		if x.Assign != nil {
			c.stepStmt(x.Assign, st)
		}
		if x.Body != nil {
			for _, cl := range x.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					branch := st.clone()
					savedDef := len(c.deferred)
					c.walkBlock(&ast.BlockStmt{List: cc.Body}, branch)
					c.deferred = c.deferred[:savedDef]
				}
			}
		}
		return true, false
	case *ast.ForStmt:
		if x.Init != nil {
			c.stepStmt(x.Init, st)
		}
		c.walkBlock(x.Body, st)
		if x.Post != nil {
			c.stepStmt(x.Post, st)
		}
		return true, false
	case *ast.GoStmt:
		if x.Call != nil {
			c.inspectCall(x.Call, st.cloneForCallback())
		}
		return true, false
	case *ast.RangeStmt:
		c.walkBlock(x.Body, st)
		return true, false
	}
	return false, false
}

func (c *ownershipAnalysisCtx) stepStmt(stmt ast.Stmt, st *ownershipState) bool {
	if stmt == nil {
		return false
	}
	switch x := stmt.(type) {
	case *ast.AssignStmt:
		c.stepAssign(x, st)
		return false
	case *ast.DeclStmt:
		c.stepDeclStmt(x, st)
		return false
	case *ast.ExprStmt:
		c.inspectExprCalls(x.X, st)
		return false
	case *ast.DeferStmt:
		c.handleDeferStmt(x, st)
		return false
	case *ast.ReturnStmt:
		for _, res := range x.Results {
			c.inspectExprCalls(res, st)
		}
		exitSt := st.clone()
		c.applyDeferred(exitSt)
		seen := make(map[*ownershipCell]bool)
		for _, res := range x.Results {
			c.markReturned(c.evalExpr(res, exitSt), exitSt, seen)
		}
		return true
	case *ast.BlockStmt:
		_, stops := c.walkBlock(x, st)
		return stops
	}
	_, stops := c.stepBranchStmt(stmt, st)
	return stops
}

func (c *ownershipAnalysisCtx) walkBlock(body *ast.BlockStmt, st *ownershipState) (ownershipVal, bool) {
	if body == nil {
		return ownershipVal{}, false
	}
	for _, stmt := range body.List {
		if c.stepStmt(stmt, st) {
			return ownershipVal{}, true
		}
	}
	return ownershipVal{}, false
}

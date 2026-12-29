package goflow

import (
	"go/ast"
	"go/token"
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

package perf

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type goPreallocState struct {
	unpreallocSlice   map[*ast.Object]bool
	preallocatedSlice map[*ast.Object]bool
	unpreallocMap     map[string]bool
	preallocated      map[string]bool
	priorWrittenMaps  map[string]bool
}

// inspectGoPreallocAndHotLoopSignals detects:
//   - Known-length loops growing unpreallocated slices via append (1:1 mapping, 0 FP on sparse filter / early break / preallocated)
//   - Known-length loops populating unpreallocated maps without capacity hint
//   - Hot-loop repeated allocations: regexp.Compile/MustCompile, string +=, per-iteration bytes.Buffer/strings.Builder,
//     non-error-path fmt.Sprintf, and repeated json.Marshal/yaml.Marshal without buffer reuse/pool.
func InspectGoPreallocAndHotLoopSignals(env astutil.GoInspectEnv) {
	state := collectGoPreallocState(env.Fn)
	InspectGoPoolLifecycleSignals(env, env.Fn.Body)

	// Traverse all loops in function body (including loops inside if/else blocks, skipping FuncLits).
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		switch loop := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.RangeStmt:
			known := astutil.GoKnownRangeSource(env.Fset, env.Src, loop)
			inspectGoLoopPrealloc(env, &state, loop, loop.Body, known)
			inspectGoHotLoopBody(env, loop, loop.Body, false)
			recordLoopMapWrites(loop.Body, state.unpreallocMap, state.priorWrittenMaps)
			return false
		case *ast.ForStmt:
			known := astutil.GoKnownForLenSource(env.Fset, env.Src, loop)
			isSmall := astutil.GoSmallCountedLoop(loop)
			inspectGoLoopPrealloc(env, &state, loop, loop.Body, known)
			inspectGoHotLoopBody(env, loop, loop.Body, isSmall)
			recordLoopMapWrites(loop.Body, state.unpreallocMap, state.priorWrittenMaps)
			return false
		}
		return true
	})
}

func collectPreallocVarDecls(state *goPreallocState, x *ast.GenDecl) {
	if x.Tok != token.VAR {
		return
	}
	for _, sp := range x.Specs {
		vs, ok := sp.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for idx, nm := range vs.Names {
			var rhs ast.Expr
			if idx < len(vs.Values) {
				rhs = vs.Values[idx]
			}
			recordGoPreallocDecl(state, nm, vs.Type, rhs)
		}
	}
}

func collectPreallocAssignDecls(state *goPreallocState, x *ast.AssignStmt) {
	if x.Tok != token.DEFINE && x.Tok != token.ASSIGN {
		return
	}
	for idx, lhs := range x.Lhs {
		id, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		var rhs ast.Expr
		if idx < len(x.Rhs) {
			rhs = x.Rhs[idx]
		}
		recordGoPreallocDecl(state, id, nil, rhs)
	}
}

func collectGoPreallocState(fn *ast.FuncDecl) goPreallocState {
	state := goPreallocState{
		unpreallocSlice:   make(map[*ast.Object]bool),
		preallocatedSlice: make(map[*ast.Object]bool),
		unpreallocMap:     make(map[string]bool),
		// 保留 map 分支原有的按名称预分配判定。
		preallocated:     make(map[string]bool),
		priorWrittenMaps: make(map[string]bool),
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
			return false
		case *ast.GenDecl:
			collectPreallocVarDecls(&state, x)
		case *ast.AssignStmt:
			collectPreallocAssignDecls(&state, x)
		}
		return true
	})
	if fn.Type != nil && fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			recordNamedResultPrealloc(&state, field)
		}
	}
	return state
}

func recordNamedResultPrealloc(state *goPreallocState, field *ast.Field) {
	for _, nm := range field.Names {
		switch ft := field.Type.(type) {
		case *ast.ArrayType:
			if ft.Len == nil && !state.preallocatedSlice[nm.Obj] {
				state.unpreallocSlice[nm.Obj] = true
			}
		case *ast.MapType:
			if !state.preallocated[nm.Name] {
				state.unpreallocMap[nm.Name] = true
			}
		}
	}
}

func recordTypedPreallocDecl(state *goPreallocState, name string, obj *ast.Object, typ ast.Expr) {
	switch at := typ.(type) {
	case *ast.ArrayType:
		if at.Len == nil {
			state.unpreallocSlice[obj] = true
		}
	case *ast.MapType:
		state.unpreallocMap[name] = true
	}
}

func recordArrayMakePrealloc(state *goPreallocState, name string, obj *ast.Object, args []ast.Expr) {
	if len(args) >= 3 {
		state.preallocated[name] = true
		state.preallocatedSlice[obj] = true
		delete(state.unpreallocSlice, obj)
		return
	}
	if len(args) == 2 {
		if v, ok := astutil.ParseGoIntLit(args[1]); ok && v == 0 {
			state.unpreallocSlice[obj] = true
			return
		}
		state.preallocated[name] = true
		state.preallocatedSlice[obj] = true
		delete(state.unpreallocSlice, obj)
	}
}

func recordMapMakePrealloc(state *goPreallocState, name string, args []ast.Expr) {
	if len(args) < 2 {
		state.unpreallocMap[name] = true
		return
	}
	if v, ok := astutil.ParseGoIntLit(args[1]); ok && v == 0 {
		state.unpreallocMap[name] = true
		return
	}
	state.preallocated[name] = true
	delete(state.unpreallocMap, name)
}

func isEmptyNilSliceConv(r *ast.CallExpr) bool {
	arr, ok := r.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil || len(r.Args) != 1 {
		return false
	}
	nilID, ok := ast.Unparen(r.Args[0]).(*ast.Ident)
	return ok && nilID.Name == "nil"
}

func recordMakeCallPrealloc(state *goPreallocState, name string, obj *ast.Object, r *ast.CallExpr) {
	if isEmptyNilSliceConv(r) {
		state.unpreallocSlice[obj] = true
	}
	mkID, ok := ast.Unparen(r.Fun).(*ast.Ident)
	if !ok || mkID.Name != "make" || len(r.Args) < 1 {
		return
	}
	if mt, ok := r.Args[0].(*ast.ArrayType); ok && mt.Len == nil {
		recordArrayMakePrealloc(state, name, obj, r.Args)
	} else if _, ok := r.Args[0].(*ast.MapType); ok {
		recordMapMakePrealloc(state, name, r.Args)
	}
}

func recordGoPreallocDecl(state *goPreallocState, id *ast.Ident, typ ast.Expr, rhs ast.Expr) {
	name, obj := id.Name, id.Obj
	if name == "" || name == "_" {
		return
	}
	if typ != nil && rhs == nil {
		recordTypedPreallocDecl(state, name, obj, typ)
	}
	if rhs == nil {
		return
	}
	switch r := ast.Unparen(rhs).(type) {
	case *ast.CompositeLit:
		if len(r.Elts) != 0 {
			return
		}
		recordTypedPreallocDecl(state, name, obj, r.Type)
	case *ast.CallExpr:
		recordMakeCallPrealloc(state, name, obj, r)
	}
}

func loopBodyHasSkipOrBreak(body *ast.BlockStmt) bool {
	hasSkipOrBreak := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			return false
		case *ast.BranchStmt:
			if x.Tok == token.CONTINUE || x.Tok == token.BREAK {
				hasSkipOrBreak = true
				return false
			}
		}
		return true
	})
	return hasSkipOrBreak
}

func isSelfAppendCall(rhs ast.Expr, obj *ast.Object) bool {
	call, ok := ast.Unparen(rhs).(*ast.CallExpr)
	if !ok || len(call.Args) < 2 {
		return false
	}
	fnID, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || fnID.Name != "append" || fnID.Obj != nil {
		return false
	}
	firstArg, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	return ok && firstArg.Obj == obj
}

type loopPreallocCheckCtx struct {
	env           astutil.GoInspectEnv
	state         *goPreallocState
	loop          ast.Stmt
	knownSource   string
	reducedKeys   map[*ast.Object]bool
	reportedSlice map[*ast.Object]bool
	reportedMap   map[string]bool
}

func checkSliceAppendPrealloc(lc *loopPreallocCheckCtx, as *ast.AssignStmt) {
	lhsID, ok := as.Lhs[0].(*ast.Ident)
	if !ok || lhsID.Obj == nil || !lc.state.unpreallocSlice[lhsID.Obj] || lc.state.preallocatedSlice[lhsID.Obj] || lc.reportedSlice[lhsID.Obj] {
		return
	}
	if !isSelfAppendCall(as.Rhs[0], lhsID.Obj) {
		return
	}
	lc.reportedSlice[lhsID.Obj] = true
	ln := lc.env.Fset.Position(as.Pos()).Line
	lc.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, lc.env.Sym, ln, ln, "advisory", "high",
		"slice \""+lhsID.Name+"\" grows unconditionally via append inside known-length loop over "+lc.knownSource+" without preallocation",
		"Preallocate with make([]T, 0, len("+lc.knownSource+")) before the loop to avoid repeated slice reallocations.")
	lc.env.Mark("go-known-length-slice-growth", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{
			LoopAnchor: archfacts.Anchor{File: lc.env.RelPath, Line: lc.env.Fset.Position(lc.loop.Pos()).Line, Column: lc.env.Fset.Position(lc.loop.Pos()).Column},
			CallAnchor: archfacts.Anchor{File: lc.env.RelPath, Line: ln, Column: lc.env.Fset.Position(as.Pos()).Column},
			Operation:  "known-length-slice-growth",
			Detail:     "append grows a slice inside a known-length loop without preallocation",
		}
	})
}

func checkMapWritePrealloc(lc *loopPreallocCheckCtx, as *ast.AssignStmt) {
	idx, ok := as.Lhs[0].(*ast.IndexExpr)
	if !ok || astutil.IsReducedMapKey(idx.Index, lc.reducedKeys, lc.env.Imports, lc.loop) {
		return
	}
	mapID, ok := ast.Unparen(idx.X).(*ast.Ident)
	if !ok || !lc.state.unpreallocMap[mapID.Name] || lc.state.preallocated[mapID.Name] || lc.state.priorWrittenMaps[mapID.Name] || lc.reportedMap[mapID.Name] {
		return
	}
	lc.reportedMap[mapID.Name] = true
	ln := lc.env.Fset.Position(as.Pos()).Line
	lc.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, lc.env.Sym, ln, ln, "advisory", "high",
		"map \""+mapID.Name+"\" populated unconditionally inside known-length loop over "+lc.knownSource+" without initial capacity hint",
		"Pre-size with make(map[K]V, len("+lc.knownSource+")) before the loop to prevent repeated map bucket growth.")
}

func inspectGoLoopPrealloc(env astutil.GoInspectEnv, state *goPreallocState, loop ast.Stmt, body *ast.BlockStmt, knownSource string) {
	if knownSource == "" || body == nil || loopBodyHasSkipOrBreak(body) {
		return
	}
	lc := &loopPreallocCheckCtx{
		env:           env,
		state:         state,
		loop:          loop,
		knownSource:   knownSource,
		reducedKeys:   make(map[*ast.Object]bool),
		reportedSlice: make(map[*ast.Object]bool),
		reportedMap:   make(map[string]bool),
	}
	for _, st := range body.List {
		// 按执行顺序追踪局部绑定；分支写入只撤销目标绑定的确定降维证据。
		updateReducedMapKeysForStmt(st, lc.reducedKeys, env.Imports, loop)
		as, ok := st.(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			continue
		}
		checkSliceAppendPrealloc(lc, as)
		checkMapWritePrealloc(lc, as)
	}
}

func updateAssignReducedKeys(as *ast.AssignStmt, reducedKeys map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) {
	values := make([]bool, len(as.Lhs))
	sameLen := len(as.Rhs) == len(as.Lhs)
	assignTok := as.Tok == token.ASSIGN || as.Tok == token.DEFINE
	for i := range values {
		if !assignTok {
			continue
		}
		if sameLen {
			values[i] = astutil.IsReducedMapKey(as.Rhs[i], reducedKeys, imports, loop)
		} else if len(as.Rhs) == 1 {
			values[i] = astutil.IsReducedMapKey(as.Rhs[0], reducedKeys, imports, loop)
		}
	}
	for i, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
			reducedKeys[id.Obj] = values[i]
		}
	}
}

func updateReducedMapKeysForStmt(st ast.Stmt, reducedKeys map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) {
	if as, ok := st.(*ast.AssignStmt); ok {
		updateAssignReducedKeys(as, reducedKeys, imports, loop)
		return
	}
	if decl, ok := st.(*ast.DeclStmt); ok {
		if gen, ok := decl.Decl.(*ast.GenDecl); ok {
			recordGenDeclReducedMapKeys(gen, reducedKeys, imports, loop)
		}
		return
	}
	ast.Inspect(st, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		for _, lhs := range writeTargetsForNode(n) {
			if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Obj != nil {
				reducedKeys[id.Obj] = false
			}
		}
		return true
	})
}

func writeTargetsForNode(n ast.Node) []ast.Expr {
	switch write := n.(type) {
	case *ast.AssignStmt:
		return write.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{write.X}
	case *ast.RangeStmt:
		if write.Tok == token.ASSIGN {
			return []ast.Expr{write.Key, write.Value}
		}
	}
	return nil
}

func recordGenDeclReducedMapKeys(gen *ast.GenDecl, reducedKeys map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) {
	for _, spec := range gen.Specs {
		if val, ok := spec.(*ast.ValueSpec); ok {
			recordValueSpecReducedMapKeys(val, reducedKeys, imports, loop)
		}
	}
}

func recordValueSpecReducedMapKeys(val *ast.ValueSpec, reducedKeys map[*ast.Object]bool, imports map[string]string, loop ast.Stmt) {
	for i, name := range val.Names {
		if i < len(val.Values) {
			reducedKeys[name.Obj] = astutil.IsReducedMapKey(val.Values[i], reducedKeys, imports, loop)
		} else if len(val.Values) == 1 {
			reducedKeys[name.Obj] = astutil.IsReducedMapKey(val.Values[0], reducedKeys, imports, loop)
		}
	}
}

func markWrittenMapTarget(lhs ast.Expr, unpreallocMap, written map[string]bool) {
	idx, ok := ast.Unparen(lhs).(*ast.IndexExpr)
	if !ok {
		return
	}
	if mapID, ok := ast.Unparen(idx.X).(*ast.Ident); ok && unpreallocMap[mapID.Name] {
		written[mapID.Name] = true
	}
}

func recordLoopMapWrites(body *ast.BlockStmt, unpreallocMap, written map[string]bool) {
	if body == nil || len(unpreallocMap) == 0 {
		return
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				markWrittenMapTarget(lhs, unpreallocMap, written)
			}
		case *ast.IncDecStmt:
			markWrittenMapTarget(x.X, unpreallocMap, written)
		}
		return true
	})
}

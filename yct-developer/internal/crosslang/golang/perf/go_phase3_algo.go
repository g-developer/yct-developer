package perf

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type goHotLoopWalker struct {
	env          astutil.GoInspectEnv
	loop         ast.Stmt
	isSmallRetry bool
	escapingBuf  map[ast.Node]bool
	errIfBodies  map[*ast.BlockStmt]bool
}

func collectErrIfBodies(fset *token.FileSet, src string, body *ast.BlockStmt) map[*ast.BlockStmt]bool {
	errIfBodies := make(map[*ast.BlockStmt]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok && ifs.Body != nil {
			cond := strings.ReplaceAll(protocol.GoNodeText(fset, src, ifs.Cond), " ", "")
			if strings.Contains(cond, "err!=nil") {
				errIfBodies[ifs.Body] = true
			}
		}
		return true
	})
	return errIfBodies
}

func (w *goHotLoopWalker) loopAnchor() archfacts.Anchor {
	return archfacts.Anchor{
		File:   w.env.RelPath,
		Line:   w.env.Fset.Position(w.loop.Pos()).Line,
		Column: w.env.Fset.Position(w.loop.Pos()).Column,
	}
}

func (w *goHotLoopWalker) checkNestedRange(x *ast.RangeStmt) {
	innerTxt := protocol.GoNodeText(w.env.Fset, w.env.Src, x)
	if !strings.Contains(innerTxt, "==") {
		return
	}
	ln := w.env.Fset.Position(x.Pos()).Line
	col := w.env.Fset.Position(x.Pos()).Column
	w.env.Add(protocol.SigAlgoNestedLookupInLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "advisory", "medium",
		"nested loop performing linear equality scan inside outer loop (potential O(N^2) hot path)",
		"Pre-index the inner slice into a map[K]V before the outer loop for O(1) lookup.")
	w.env.Mark("go-nested-linear-lookup", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{
			LoopAnchor: w.loopAnchor(),
			CallAnchor: archfacts.Anchor{File: w.env.RelPath, Line: ln, Column: col},
			Operation:  "nested-equality-scan",
			Detail:     "nested loop body contains equality scan",
		}
	})
}

type hotLoopSelectorHandler func(w *goHotLoopWalker, sel *ast.SelectorExpr, callAnchor archfacts.Anchor, ln int)

func handleHotRegexpCall(w *goHotLoopWalker, sel *ast.SelectorExpr, callAnchor archfacts.Anchor, ln int) {
	if sel.Sel.Name != "Compile" && sel.Sel.Name != "MustCompile" {
		return
	}
	w.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "audit_required", "high",
		"regexp compiled repeatedly inside loop causes excessive CPU and heap allocation",
		"Hoist compiled *regexp.Regexp to package level or outside the loop.")
	w.env.Mark("go-loop-invariant-compile", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{LoopAnchor: w.loopAnchor(), CallAnchor: callAnchor, Operation: "regexp-compile", Detail: "regexp.Compile/MustCompile executes inside loop"}
	})
}

func handleHotFmtCall(w *goHotLoopWalker, sel *ast.SelectorExpr, callAnchor archfacts.Anchor, ln int) {
	if sel.Sel.Name != "Sprintf" {
		return
	}
	w.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "advisory", "medium",
		"fmt.Sprintf allocated repeatedly on loop hot path (reflection + heap allocation per iteration)",
		"Use strconv / strings.Builder with Grow() or a hoisted template buffer on hot loops.")
	w.env.Mark("go-hot-format-allocation", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{LoopAnchor: w.loopAnchor(), CallAnchor: callAnchor, Operation: "fmt.Sprintf", Detail: "fmt.Sprintf executes inside loop"}
	})
}

func handleHotEncoderCall(w *goHotLoopWalker, sel *ast.SelectorExpr, callAnchor archfacts.Anchor, ln int) {
	if sel.Sel.Name != "Marshal" && sel.Sel.Name != "MarshalIndent" {
		return
	}
	pkgID, _ := ast.Unparen(sel.X).(*ast.Ident)
	if pkgID == nil || (sel.Sel.Name == "MarshalIndent" && pkgID.Name != "json") {
		return
	}
	w.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "advisory", "medium",
		fmt.Sprintf("%s.%s allocates fresh buffers repeatedly inside loop without reusable encoder or sync.Pool", pkgID.Name, sel.Sel.Name),
		"Reuse a single bytes.Buffer + Encoder (with Reset) or sync.Pool, or hoist invariant marshaling outside the loop.")
	w.env.Mark("go-hot-encoder-allocation", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{LoopAnchor: w.loopAnchor(), CallAnchor: callAnchor, Operation: "encoder-marshal", Detail: "JSON/YAML Marshal executes inside loop without sync.Pool reuse"}
	})
}

var hotLoopPkgHandlers = map[string]hotLoopSelectorHandler{
	"regexp":        handleHotRegexpCall,
	"fmt":           handleHotFmtCall,
	"encoding/json": handleHotEncoderCall,
	"json":          handleHotEncoderCall,
	"yaml":          handleHotEncoderCall,
}

func normalizeHotLoopPkg(pkgPath string) string {
	if strings.HasSuffix(pkgPath, "/yaml") || strings.Contains(pkgPath, "yaml.v") {
		return "yaml"
	}
	return pkgPath
}

func (w *goHotLoopWalker) checkSelectorHotCall(x *ast.CallExpr, sel *ast.SelectorExpr, inErrBranch bool) {
	pkgID, _ := ast.Unparen(sel.X).(*ast.Ident)
	pkgPath := ""
	if pkgID != nil {
		pkgPath = w.env.Imports[pkgID.Name]
		if pkgPath == "" {
			pkgPath = pkgID.Name
		}
	}
	ln := w.env.Fset.Position(x.Pos()).Line
	col := w.env.Fset.Position(x.Pos()).Column
	callAnchor := archfacts.Anchor{File: w.env.RelPath, Line: ln, Column: col}
	norm := normalizeHotLoopPkg(pkgPath)
	if norm == "regexp" {
		handleHotRegexpCall(w, sel, callAnchor, ln)
		return
	}
	if inErrBranch || w.isSmallRetry {
		return
	}
	if h := hotLoopPkgHandlers[norm]; h != nil {
		h(w, sel, callAnchor, ln)
	}
}

func (w *goHotLoopWalker) emitHotBufferAlloc(declNode ast.Node, msg, action, op, detail string) {
	ln := w.env.Fset.Position(declNode.Pos()).Line
	col := w.env.Fset.Position(declNode.Pos()).Column
	w.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "advisory", "high", msg, action)
	w.env.Mark("go-hot-buffer-allocation", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{
			LoopAnchor:        w.loopAnchor(),
			DeclarationAnchor: archfacts.Anchor{File: w.env.RelPath, Line: ln, Column: col},
			Operation:         op,
			Detail:            detail,
		}
	})
}

func (w *goHotLoopWalker) checkCallExpr(x *ast.CallExpr, inErrBranch bool) {
	if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok {
		w.checkSelectorHotCall(x, sel, inErrBranch)
	}
	if fnID, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && fnID.Name == "new" && len(x.Args) == 1 && !w.isSmallRetry && !w.escapingBuf[x] {
		if astutil.IsSelectorType(x.Args[0], "bytes", "Buffer") || astutil.IsSelectorType(x.Args[0], "strings", "Builder") {
			w.emitHotBufferAlloc(x,
				"fresh bytes.Buffer / strings.Builder allocated per loop iteration without reuse",
				"Declare the buffer outside the loop and call Reset() on each iteration (or use sync.Pool).",
				"new-buffer", "new(bytes.Buffer) or new(strings.Builder) executes inside loop")
		}
	}
}

func (w *goHotLoopWalker) checkVarGenDecl(x *ast.GenDecl) {
	if x.Tok != token.VAR || w.isSmallRetry {
		return
	}
	for _, sp := range x.Specs {
		vs, ok := sp.(*ast.ValueSpec)
		if !ok || w.escapingBuf[vs] {
			continue
		}
		if astutil.IsSelectorType(vs.Type, "bytes", "Buffer") || astutil.IsSelectorType(vs.Type, "strings", "Builder") {
			w.emitHotBufferAlloc(vs,
				"var bytes.Buffer / strings.Builder declared per loop iteration instead of hoisting and calling Reset()",
				"Declare the buffer outside the loop and call Reset() per iteration.",
				"buffer-var-declaration", "bytes.Buffer or strings.Builder var declared inside loop")
		}
	}
}

func (w *goHotLoopWalker) checkAddAssign(x *ast.AssignStmt) {
	if x.Tok != token.ADD_ASSIGN || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
		return
	}
	if w.env.TypesInfo == nil || !protocol.IsStringTypesType(w.env.TypesInfo.TypeOf(x.Lhs[0])) {
		return
	}
	rhs := protocol.GoNodeText(w.env.Fset, w.env.Src, x.Rhs[0])
	if !strings.Contains(rhs, `"`) && !strings.Contains(rhs, "`") && !strings.Contains(rhs, "fmt.Sprintf") && !strings.Contains(rhs, "string(") {
		return
	}
	ln := w.env.Fset.Position(x.Pos()).Line
	col := w.env.Fset.Position(x.Pos()).Column
	w.env.Add(protocol.SigAlgoRepeatedAllocInHotLoop, protocol.DomainAlgorithmHotDS, w.env.Sym, ln, ln, "advisory", "high",
		"repeated string concatenation (+=) inside loop causes quadratic allocations",
		"Use strings.Builder with Grow() instead of repeated string += in loops.")
	w.env.Mark("go-quadratic-string-accumulation", func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{
			LoopAnchor: w.loopAnchor(),
			CallAnchor: archfacts.Anchor{File: w.env.RelPath, Line: ln, Column: col},
			Operation:  "string-add-assign",
			Detail:     "string += RHS contains literal, fmt.Sprintf, or string conversion",
		}
	})
}

func (w *goHotLoopWalker) walkLeafNode(node ast.Node, inErrBranch bool) {
	switch x := node.(type) {
	case *ast.CallExpr:
		w.checkCallExpr(x, inErrBranch)
	case *ast.CompositeLit:
		if !w.isSmallRetry && !w.escapingBuf[x] && (astutil.IsSelectorType(x.Type, "bytes", "Buffer") || astutil.IsSelectorType(x.Type, "strings", "Builder")) {
			w.emitHotBufferAlloc(x,
				"bytes.Buffer / strings.Builder constructed inside loop instead of reusing with Reset()",
				"Hoist the buffer before the loop and call Reset() per iteration (or use sync.Pool).",
				"buffer-composite-literal", "bytes.Buffer or strings.Builder composite literal executes inside loop")
		}
	case *ast.GenDecl:
		w.checkVarGenDecl(x)
	case *ast.AssignStmt:
		w.checkAddAssign(x)
	}
}

func (w *goHotLoopWalker) walk(node ast.Node, inErrBranch bool) {
	if node == nil {
		return
	}
	switch x := node.(type) {
	case *ast.FuncLit, *ast.ForStmt:
		return
	case *ast.BlockStmt:
		nextErr := inErrBranch || w.errIfBodies[x]
		for _, st := range x.List {
			w.walk(st, nextErr)
		}
		return
	case *ast.RangeStmt:
		w.checkNestedRange(x)
		return
	default:
		w.walkLeafNode(node, inErrBranch)
	}
	ast.Inspect(node, func(child ast.Node) bool {
		if child == node || child == nil {
			return true
		}
		w.walk(child, inErrBranch)
		return false
	})
}

func inspectGoHotLoopBody(env astutil.GoInspectEnv, loop ast.Stmt, body *ast.BlockStmt, isSmallRetry bool) {
	if body == nil {
		return
	}
	InspectGoPhase3AlgorithmSignals(env, loop, body, knownLoopSource(env.Fset, env.Src, loop))
	w := &goHotLoopWalker{
		env:          env,
		loop:         loop,
		isSmallRetry: isSmallRetry,
		escapingBuf:  astutil.FindEscapingBufferNodes(loop, body),
		errIfBodies:  collectErrIfBodies(env.Fset, env.Src, body),
	}
	w.walk(body, false)
}

func knownLoopSource(fset *token.FileSet, src string, loop ast.Stmt) string {
	switch x := loop.(type) {
	case *ast.RangeStmt:
		return astutil.GoKnownRangeSource(fset, src, x)
	case *ast.ForStmt:
		return astutil.GoKnownForLenSource(fset, src, x)
	default:
		return ""
	}
}

func findLoopRemoteIOCall(body *ast.BlockStmt, imports map[string]string) *ast.CallExpr {
	var remoteCall *ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		if remoteCall != nil {
			return false
		}
		switch ce := n.(type) {
		case *ast.FuncLit, *ast.ForStmt, *ast.RangeStmt:
			return false
		case *ast.CallExpr:
			if sel, ok := ast.Unparen(ce.Fun).(*ast.SelectorExpr); ok && protocol.IsGoDownstreamHTTPRPCSelector(sel, imports) {
				remoteCall = ce
				return false
			}
		}
		return true
	})
	return remoteCall
}

func classifySliceShiftAssign(env astutil.GoInspectEnv, body *ast.BlockStmt, as *ast.AssignStmt) (*ast.Ident, bool, bool) {
	if as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return nil, false, false
	}
	lhs, ok := ast.Unparen(as.Lhs[0]).(*ast.Ident)
	if !ok || lhs.Obj == nil {
		return nil, false, false
	}
	rhs := strings.ReplaceAll(protocol.GoNodeText(env.Fset, env.Src, as.Rhs[0]), " ", "")
	name := lhs.Name
	shift := (strings.Contains(rhs, "append("+name+"[:") && strings.Contains(rhs, "+1:]...)")) ||
		(strings.HasPrefix(rhs, "append([]") && strings.HasSuffix(rhs, ","+name+"...)"))
	head := rhs == name+"[1:]" && !strings.Contains(protocol.GoNodeText(env.Fset, env.Src, body), "append("+name+",")
	return lhs, shift, head
}

func checkLoopSliceShiftAssign(env astutil.GoInspectEnv, body *ast.BlockStmt, as *ast.AssignStmt, loopLine, loopColumn int) {
	lhs, shift, head := classifySliceShiftAssign(env, body, as)
	if !shift && !head {
		return
	}
	name := lhs.Name
	ln, col := env.Fset.Position(as.Pos()).Line, env.Fset.Position(as.Pos()).Column
	capName, op, detail, msg, action := "go-container-repeated-element-shift", "repeated-element-shift",
		"slice assignment shifts or prepends elements per iteration",
		fmt.Sprintf("bounded loop repeatedly shifts elements in slice %q", name),
		"Compact in one pass or use a ring buffer/swap-delete when ordering permits."
	if head && lhs.Obj.Pos() != token.NoPos && env.Fset.Position(lhs.Obj.Pos()).Line < loopLine {
		capName, op, detail = "go-container-backing-store-retained", "backing-store-retained", "outer slice is repeatedly resliced from index one"
		msg = fmt.Sprintf("bounded loop repeatedly reslices %q from the head and retains its backing store", name)
		action = "Use a head index or ring buffer and copy out retained elements when the queue is long lived."
	}
	env.Add(protocol.SigAlgoLargeContainerDegrade, protocol.DomainAlgorithmHotDS, env.Sym, ln, ln, "advisory", "high", msg, action)
	env.Mark(capName, func(sig *protocol.HighLevelSignal) {
		sig.GoHotLoop = &protocol.GoHotLoopEvidence{
			LoopAnchor: archfacts.Anchor{File: env.RelPath, Line: loopLine, Column: loopColumn},
			CallAnchor: archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
			Operation:  op,
			Detail:     detail,
		}
	})
}

// inspectGoPhase3AlgorithmSignals emits the six bounded Go algorithm/pool
// branches. It deliberately requires a known loop source and identity-bearing
// AST bindings; opaque types and unbounded loops remain raw/unsupported.
func InspectGoPhase3AlgorithmSignals(env astutil.GoInspectEnv, loop ast.Stmt, body *ast.BlockStmt, knownSource string) {
	if body == nil || knownSource == "" {
		return
	}
	loopLine := env.Fset.Position(loop.Pos()).Line
	loopColumn := env.Fset.Position(loop.Pos()).Column
	loopKind := "for"
	if _, ok := loop.(*ast.RangeStmt); ok {
		loopKind = "range"
	}
	if remoteCall := findLoopRemoteIOCall(body, env.Imports); remoteCall != nil {
		ln, col := env.Fset.Position(remoteCall.Pos()).Line, env.Fset.Position(remoteCall.Pos()).Column
		env.Add(protocol.SigAlgoLargeContainerDegrade, protocol.DomainAlgorithmHotDS, env.Sym, ln, ln, "advisory", "high",
			fmt.Sprintf("bounded %s loop over %s performs recognized downstream I/O %s once per iteration", loopKind, knownSource, protocol.GoNodeText(env.Fset, env.Src, remoteCall.Fun)),
			"Batch the remote operation or move it behind a bounded bulk API before iterating locally.")
		env.Mark("go-remote-n-plus-one-io", func(sig *protocol.HighLevelSignal) {
			sig.GoHotLoop = &protocol.GoHotLoopEvidence{
				LoopAnchor: archfacts.Anchor{File: env.RelPath, Line: loopLine, Column: loopColumn},
				CallAnchor: archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
				Operation:  "remote-n-plus-one-io",
				Detail:     "recognized downstream I/O is executed in the loop iteration scope",
			}
		})
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			checkLoopSliceShiftAssign(env, body, as, loopLine, loopColumn)
		}
		return true
	})
}

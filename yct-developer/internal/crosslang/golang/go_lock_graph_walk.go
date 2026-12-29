package golang

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type lockEdgeOrigin struct {
	file        string
	sym         string
	line        int
	viaCall     string
	snippet     string
	isDirect    bool
	acquisition *lockAcquisition
}

// 每个调用点只保存指向下一级的证据，避免传递闭包反复复制整条路径。
type lockAcquisition struct {
	at   archfacts.Anchor
	next *lockAcquisition
}

type callUnderLock struct {
	heldLocks []string
	callee    string
	file      string
	sym       string
	line      int
	snippet   string
}

type goFuncLockSummary struct {
	locks           map[string]*lockAcquisition
	directEdges     [][2]string
	edgeOrigins     map[string]lockEdgeOrigin
	calls           []callUnderLock
	instanceSignals []protocol.HighLevelSignal
}

type heldLockEntry struct {
	name string
	raw  string
	mode string // "W" | "R"
}

type funcLockWalker struct {
	file               parsedGoLockFile
	knownFuncs         map[string]bool
	sym                string
	fnLine             int
	localVarTypes      map[string]string
	hasOrderComparison bool
	sum                *goFuncLockSummary
	signalsLocal       []protocol.HighLevelSignal
}

func collectFileLockSummaries(
	p parsedGoLockFile,
	knownFuncs map[string]bool,
	summaries map[string]*goFuncLockSummary,
	orderedSummaries *[]*goFuncLockSummary,
) {
	for _, decl := range p.pf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		sym := protocol.GoFuncQualifiedName(fn)
		recvVar, recvType := goFuncReceiverInfo(fn)
		localVarTypes := collectLocalVarTypes(fn)
		if recvVar != "" && recvType != "" {
			localVarTypes[recvVar] = recvType
		}
		w := &funcLockWalker{
			file: p, knownFuncs: knownFuncs, sym: sym,
			fnLine:             p.fset.Position(fn.Pos()).Line,
			localVarTypes:      localVarTypes,
			hasOrderComparison: goFuncHasOrderingGuard(fn.Body),
			sum: &goFuncLockSummary{
				locks:       make(map[string]*lockAcquisition),
				edgeOrigins: make(map[string]lockEdgeOrigin),
			},
		}
		_ = w.walkStmts(fn.Body.List, nil)
		w.sum.instanceSignals = append(w.sum.instanceSignals, w.signalsLocal...)
		summaries[sym] = w.sum
		*orderedSummaries = append(*orderedSummaries, w.sum)
	}
}

func (w *funcLockWalker) snippetAt(line int) string {
	if line >= 1 && line <= len(w.file.lines) {
		return strings.TrimSpace(w.file.lines[line-1])
	}
	return ""
}

func (w *funcLockWalker) canonLock(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if dot := strings.IndexByte(raw, '.'); dot > 0 {
		if tName, ok := w.localVarTypes[raw[:dot]]; ok && tName != "" {
			return tName + raw[dot:]
		}
	}
	return raw
}

func (w *funcLockWalker) resolveCallee(call *ast.CallExpr) string {
	if call == nil {
		return ""
	}
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if w.knownFuncs[f.Name] {
			return f.Name
		}
	case *ast.SelectorExpr:
		if baseID, ok := ast.Unparen(f.X).(*ast.Ident); ok {
			if tName, okT := w.localVarTypes[baseID.Name]; okT && tName != "" {
				cand := tName + "." + f.Sel.Name
				if w.knownFuncs[cand] {
					return cand
				}
			}
		}
	}
	return ""
}

func heldLockNames(cur []heldLockEntry) []string {
	out := make([]string, len(cur))
	for i, e := range cur {
		out[i] = e.name
	}
	return out
}

func intersectHeldEntries(a, b []heldLockEntry) []heldLockEntry {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	bSet := make(map[string]bool, len(b))
	for _, x := range b {
		bSet[x.name] = true
	}
	var out []heldLockEntry
	for _, x := range a {
		if bSet[x.name] {
			out = append(out, x)
		}
	}
	return out
}

func (w *funcLockWalker) emitDualInstanceCycle(lk string, prev heldLockEntry, lockRaw string, lineNo int, acq *lockAcquisition) {
	firstNode := fmt.Sprintf("%s[%s]", lk, strings.Split(prev.raw, ".")[0])
	secondNode := fmt.Sprintf("%s[%s]", lk, strings.Split(lockRaw, ".")[0])
	anchor := archfacts.Anchor{File: w.file.rel, Line: lineNo}
	w.signalsLocal = append(w.signalsLocal, protocol.HighLevelSignal{
		SignalID: protocol.SigConcLockOrderInversion, Domain: protocol.DomainConcurrency, AdapterKind: "go",
		File: w.file.rel, SectionOrSymbol: w.sym, LineStart: lineNo, LineEnd: lineNo,
		Severity: "block", Confidence: "high", Snippet: w.snippetAt(lineNo),
		Detail: fmt.Sprintf("dual-instance lock acquisition %s -> %s on same lock type without canonical ordering guard (AB-BA deadlock under reversed arguments)", firstNode, secondNode),
		LockOrder: []protocol.GoLockWitness{
			{From: firstNode, To: secondNode, Function: w.sym},
			{From: secondNode, To: firstNode, Function: w.sym},
		},
		GoLockOrderCycle: &protocol.GoLockOrderCycle{
			Edges: []protocol.GoLockOrderEdge{
				{From: firstNode, To: secondNode, Function: w.sym, Anchor: anchor, Acquisition: acq.at},
				{From: secondNode, To: firstNode, Function: w.sym, Anchor: anchor, Acquisition: acq.at},
			},
		},
		Capability:      "go-lock-order",
		SuggestedAction: "Order dual-instance locks canonically by immutable ID or pointer address before acquiring both.",
	})
}

type lockAcqEvent struct {
	lk          string
	lockRaw     string
	method      string
	mode        string
	lineNo      int
	acquisition *lockAcquisition
}

func (w *funcLockWalker) emitSingleLockSelfCycle(prev heldLockEntry, ev lockAcqEvent) {
	if !w.hasOrderComparison && prev.raw != "" && ev.lockRaw != "" && prev.raw != ev.lockRaw {
		w.emitDualInstanceCycle(ev.lk, prev, ev.lockRaw, ev.lineNo, ev.acquisition)
		return
	}
	if prev.raw != ev.lockRaw {
		return
	}
	severity, detail, action := "audit_required",
		fmt.Sprintf("recursive %s on already read-held lock %s risks writer-starvation deadlock in sync.RWMutex", ev.method, ev.lk),
		"Do not recursively RLock the same sync.RWMutex; hold a single read lock at the outer boundary."
	if prev.mode == "W" || ev.mode == "W" {
		severity = "block"
		detail = fmt.Sprintf("re-entrant %s on already-held lock %s deadlocks (sync.Mutex/RWMutex is not re-entrant)", ev.method, ev.lk)
		action = "Do not re-acquire the same non-reentrant mutex in nested paths; extract unlocked inner helper."
	} else if prev.mode != "R" || ev.mode != "R" {
		return
	}
	anchor := archfacts.Anchor{File: w.file.rel, Line: ev.lineNo}
	w.signalsLocal = append(w.signalsLocal, protocol.HighLevelSignal{
		SignalID: protocol.SigConcLockOrderInversion, Domain: protocol.DomainConcurrency, AdapterKind: "go",
		File: w.file.rel, SectionOrSymbol: w.sym, LineStart: ev.lineNo, LineEnd: ev.lineNo,
		Severity: severity, Confidence: "high", Snippet: w.snippetAt(ev.lineNo),
		Detail: detail, LockOrder: []protocol.GoLockWitness{{From: ev.lk, To: ev.lk, Function: w.sym}},
		GoLockOrderCycle: &protocol.GoLockOrderCycle{Edges: []protocol.GoLockOrderEdge{{From: ev.lk, To: ev.lk, Function: w.sym, Anchor: anchor, Acquisition: ev.acquisition.at}}},
		Capability:       "go-lock-order", SuggestedAction: action,
	})
}

func (w *funcLockWalker) recordLockAcquireEdge(prev heldLockEntry, ev lockAcqEvent) {
	if prev.name == ev.lk {
		w.emitSingleLockSelfCycle(prev, ev)
		return
	}
	ek := prev.name + "->" + ev.lk
	if _, exists := w.sum.edgeOrigins[ek]; !exists {
		w.sum.directEdges = append(w.sum.directEdges, [2]string{prev.name, ev.lk})
		w.sum.edgeOrigins[ek] = lockEdgeOrigin{
			file: w.file.rel, sym: w.sym, line: ev.lineNo,
			snippet: w.snippetAt(ev.lineNo), isDirect: true, acquisition: ev.acquisition,
		}
	}
}

func hasHeldEntry(cur []heldLockEntry, lk, lockRaw string) bool {
	for _, e := range cur {
		if e.name == lk && e.raw == lockRaw {
			return true
		}
	}
	return false
}

var lockMethodMode = map[string]string{
	"Lock":    "W",
	"RLock":   "R",
	"Unlock":  "-",
	"RUnlock": "-",
}

func (w *funcLockWalker) handleLockAcquire(cur []heldLockEntry, lockRaw, method, mode string, lineNo int) []heldLockEntry {
	lk := w.canonLock(lockRaw)
	acquisition := &lockAcquisition{at: archfacts.Anchor{File: w.file.rel, Line: lineNo}}
	if _, exists := w.sum.locks[lk]; !exists {
		w.sum.locks[lk] = acquisition
	}
	ev := lockAcqEvent{lk: lk, lockRaw: lockRaw, method: method, mode: mode, lineNo: lineNo, acquisition: acquisition}
	for _, prev := range cur {
		w.recordLockAcquireEdge(prev, ev)
	}
	if hasHeldEntry(cur, lk, lockRaw) {
		return cur
	}
	return append(cur, heldLockEntry{name: lk, raw: lockRaw, mode: mode})
}

func removeHeldLock(cur []heldLockEntry, lk string) []heldLockEntry {
	removeIdx := -1
	for idx := len(cur) - 1; idx >= 0; idx-- {
		if cur[idx].name == lk {
			removeIdx = idx
			break
		}
	}
	if removeIdx < 0 {
		return cur
	}
	out := make([]heldLockEntry, 0, len(cur)-1)
	out = append(out, cur[:removeIdx]...)
	return append(out, cur[removeIdx+1:]...)
}

func (w *funcLockWalker) walkIfStmt(s *ast.IfStmt, cur []heldLockEntry) []heldLockEntry {
	if s.Init != nil {
		w.recordCallsInNode(s.Init, heldLockNames(cur))
	}
	w.recordCallsInNode(s.Cond, heldLockNames(cur))
	thenAfter := w.walkStmts(s.Body.List, cur)
	thenReturns := blockAlwaysExits(s.Body)
	if s.Else == nil {
		if !thenReturns {
			return intersectHeldEntries(cur, thenAfter)
		}
		return cur
	}
	var elseStmts []ast.Stmt
	var elseReturns bool
	if eb, ok := s.Else.(*ast.BlockStmt); ok {
		elseStmts = eb.List
		elseReturns = blockAlwaysExits(eb)
	} else {
		elseStmts = []ast.Stmt{s.Else}
	}
	elseAfter := w.walkStmts(elseStmts, cur)
	if thenReturns && !elseReturns {
		return elseAfter
	}
	if !thenReturns && elseReturns {
		return thenAfter
	}
	if !thenReturns && !elseReturns {
		return intersectHeldEntries(thenAfter, elseAfter)
	}
	return cur
}

func (w *funcLockWalker) walkLoopOrSwitch(st ast.Stmt, cur []heldLockEntry) bool {
	if s, ok := st.(*ast.ForStmt); ok {
		if s.Body != nil {
			_ = w.walkStmts(s.Body.List, cur)
		}
		return true
	}
	if s, ok := st.(*ast.RangeStmt); ok {
		if s.Body != nil {
			_ = w.walkStmts(s.Body.List, cur)
		}
		return true
	}
	if s, ok := st.(*ast.SwitchStmt); ok {
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					_ = w.walkStmts(clause.Body, cur)
				}
			}
		}
		return true
	}
	return false
}

func (w *funcLockWalker) walkExprStmt(s *ast.ExprStmt, cur []heldLockEntry) []heldLockEntry {
	if lockRaw, method := astutil.GoLockCall(w.file.fset, w.file.src, s); method != "" {
		switch mode := lockMethodMode[method]; mode {
		case "W", "R":
			return w.handleLockAcquire(cur, lockRaw, method, mode, w.file.fset.Position(s.Pos()).Line)
		case "-":
			return removeHeldLock(cur, w.canonLock(lockRaw))
		}
		return cur
	}
	w.recordCallsInNode(s, heldLockNames(cur))
	return cur
}

func (w *funcLockWalker) walkStmt(st ast.Stmt, cur []heldLockEntry) []heldLockEntry {
	switch s := st.(type) {
	case *ast.DeferStmt:
		return cur
	case *ast.ExprStmt:
		return w.walkExprStmt(s, cur)
	case *ast.BlockStmt:
		return w.walkStmts(s.List, cur)
	default:
		if ifs, ok := st.(*ast.IfStmt); ok {
			return w.walkIfStmt(ifs, cur)
		}
		if !w.walkLoopOrSwitch(st, cur) {
			w.recordCallsInNode(st, heldLockNames(cur))
		}
		return cur
	}
}

func (w *funcLockWalker) walkStmts(stmts []ast.Stmt, held []heldLockEntry) []heldLockEntry {
	cur := append([]heldLockEntry(nil), held...)
	for _, st := range stmts {
		cur = w.walkStmt(st, cur)
	}
	return cur
}

func (w *funcLockWalker) recordCallsInNode(node ast.Node, held []string) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit, *ast.GoStmt:
			return false
		case *ast.CallExpr:
			callee := w.resolveCallee(x)
			if callee != "" && callee != w.sym {
				callLine := w.file.fset.Position(x.Pos()).Line
				if callLine <= 0 {
					callLine = w.fnLine
				}
				w.sum.calls = append(w.sum.calls, callUnderLock{
					heldLocks: append([]string(nil), held...),
					callee:    callee, file: w.file.rel, sym: w.sym,
					line: callLine, snippet: w.snippetAt(callLine),
				})
			}
		}
		return true
	})
}

func goFuncReceiverInfo(fn *ast.FuncDecl) (string, string) {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return "", ""
	}
	field := fn.Recv.List[0]
	recvType := protocol.GoExprIdent(field.Type)
	recvVar := ""
	if len(field.Names) > 0 {
		recvVar = field.Names[0].Name
	}
	return recvVar, recvType
}

func recordLocalVarAssign(x *ast.AssignStmt, m map[string]string) {
	if len(x.Lhs) != 1 || len(x.Rhs) != 1 {
		return
	}
	id, ok := x.Lhs[0].(*ast.Ident)
	if !ok {
		return
	}
	if cl := astutil.UnwrapCompositeLit(x.Rhs[0]); cl != nil {
		if tn := protocol.GoExprIdent(cl.Type); tn != "" {
			m[id.Name] = tn
		}
	}
}

func collectLocalVarTypes(fn *ast.FuncDecl) map[string]string {
	m := make(map[string]string)
	if fn.Type != nil && fn.Type.Params != nil {
		for _, p := range fn.Type.Params.List {
			if tn := protocol.GoExprIdent(p.Type); tn != "" {
				for _, nm := range p.Names {
					m[nm.Name] = tn
				}
			}
		}
	}
	if fn.Body == nil {
		return m
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			recordLocalVarAssign(x, m)
		case *ast.ValueSpec:
			if tn := protocol.GoExprIdent(x.Type); tn != "" {
				for _, nm := range x.Names {
					m[nm.Name] = tn
				}
			}
		}
		return true
	})
	return m
}

func blockAlwaysExits(block *ast.BlockStmt) bool {
	if block == nil || len(block.List) == 0 {
		return false
	}
	last := block.List[len(block.List)-1]
	switch st := last.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return st.Tok == token.BREAK || st.Tok == token.CONTINUE || st.Tok == token.GOTO
	case *ast.ExprStmt:
		if call, ok := st.X.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}

func goFuncHasOrderingGuard(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if be, ok := n.(*ast.BinaryExpr); ok {
			switch be.Op {
			case token.LSS, token.GTR, token.LEQ, token.GEQ:
				found = true
				return false
			}
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Compare" || sel.Sel.Name == "Before" || sel.Sel.Name == "Less" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func intersectLocks(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	bSet := make(map[string]bool, len(b))
	for _, x := range b {
		bSet[x] = true
	}
	var out []string
	for _, x := range a {
		if bSet[x] {
			out = append(out, x)
		}
	}
	return out
}

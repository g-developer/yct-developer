package crosslang

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

func collectGoLockBearingTypes(pf *ast.File, imports map[string]string) map[string]bool {
	lockTypes := map[string]bool{"sync.Mutex": true, "sync.RWMutex": true}
	for _, decl := range pf.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if goLockBearingType(ts.Type, imports, lockTypes) {
				lockTypes[ts.Name.Name] = true
			}
			if st, ok := ts.Type.(*ast.StructType); ok && structHasLockField(st, imports, lockTypes) {
				lockTypes[ts.Name.Name] = true
			}
		}
	}
	return lockTypes
}

func structHasLockField(st *ast.StructType, imports map[string]string, lockTypes map[string]bool) bool {
	if st.Fields == nil {
		return false
	}
	for _, field := range st.Fields.List {
		if goLockBearingType(field.Type, imports, lockTypes) {
			return true
		}
	}
	return false
}

func goLockBearingType(expr ast.Expr, imports map[string]string, lockTypes map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.StarExpr:
		return false
	case *ast.SelectorExpr:
		id, ok := ast.Unparen(x.X).(*ast.Ident)
		return ok && imports[id.Name] == "sync" && (x.Sel.Name == "Mutex" || x.Sel.Name == "RWMutex")
	case *ast.Ident:
		return lockTypes[x.Name]
	case *ast.StructType:
		return structHasLockField(x, imports, lockTypes)
	}
	return false
}

type mutexCopyTracker struct {
	env              goInspectEnv
	lockBearingTypes map[string]bool
	lockValues       map[string]string
	pointerValues    map[string]bool
}

func (mt *mutexCopyTracker) declare(id *ast.Ident, typ ast.Expr) {
	if id == nil || typ == nil {
		return
	}
	if _, pointer := ast.Unparen(typ).(*ast.StarExpr); pointer {
		mt.pointerValues[id.Name] = true
		return
	}
	if goLockBearingType(typ, mt.env.imports, mt.lockBearingTypes) {
		mt.lockValues[id.Name] = goNodeText(mt.env.fset, mt.env.src, typ)
	}
}

func (mt *mutexCopyTracker) inspectValueSpec(vs *ast.ValueSpec) {
	for i, id := range vs.Names {
		if vs.Type != nil {
			mt.declare(id, vs.Type)
			continue
		}
		if i < len(vs.Values) {
			if lit, ok := ast.Unparen(vs.Values[i]).(*ast.CompositeLit); ok && goLockBearingType(lit.Type, mt.env.imports, mt.lockBearingTypes) {
				mt.declare(id, lit.Type)
			}
		}
	}
}

func (mt *mutexCopyTracker) inspectVarDecl(x *ast.GenDecl) {
	if x.Tok != token.VAR {
		return
	}
	for _, spec := range x.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			mt.inspectValueSpec(vs)
		}
	}
}

func (mt *mutexCopyTracker) inspectAssignStmt(x *ast.AssignStmt) {
	for i, rhs := range x.Rhs {
		if i >= len(x.Lhs) {
			continue
		}
		lhs, ok := ast.Unparen(x.Lhs[i]).(*ast.Ident)
		if !ok || lhs.Name == "_" {
			continue
		}
		if lit, ok := ast.Unparen(rhs).(*ast.CompositeLit); ok && goLockBearingType(lit.Type, mt.env.imports, mt.lockBearingTypes) {
			mt.declare(lhs, lit.Type)
			continue
		}
		source, ok := ast.Unparen(rhs).(*ast.Ident)
		if !ok || mt.lockValues[source.Name] == "" || mt.pointerValues[source.Name] || mt.pointerValues[lhs.Name] {
			continue
		}
		ln, col := mt.env.fset.Position(x.Pos()).Line, mt.env.fset.Position(x.Pos()).Column
		srcAnchor := archfacts.Anchor{File: mt.env.relPath, Line: mt.env.fset.Position(source.Pos()).Line, Column: mt.env.fset.Position(source.Pos()).Column}
		dstAnchor := archfacts.Anchor{File: mt.env.relPath, Line: mt.env.fset.Position(lhs.Pos()).Line, Column: mt.env.fset.Position(lhs.Pos()).Column}
		srcType := mt.lockValues[source.Name]
		mt.env.add(SigGoMutexCopyOrDeferLeak, DomainConcurrency, mt.env.sym, ln, ln, "audit_required", "high",
			"lock-bearing value is copied after initialization, which can split mutex state",
			"Keep lock-bearing values address-stable and pass pointers instead of copying them.")
		mt.env.mark("go-mutex-value-copy", func(sig *HighLevelSignal) {
			sig.GoMutexValueCopy = &GoMutexValueCopyDeclaration{
				CopyAnchor:        archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				SourceAnchor:      srcAnchor,
				DestinationAnchor: dstAnchor,
				SourceType:        srcType,
			}
		})
		mt.lockValues[lhs.Name] = srcType
	}
}

func inspectMutexValueCopies(env goInspectEnv, lockBearingTypes map[string]bool) {
	mt := &mutexCopyTracker{
		env: env, lockBearingTypes: lockBearingTypes,
		lockValues: map[string]string{}, pointerValues: map[string]bool{},
	}
	if env.fn.Type.Params != nil {
		for _, field := range env.fn.Type.Params.List {
			for _, id := range field.Names {
				mt.declare(id, field.Type)
			}
		}
	}
	ast.Inspect(env.fn.Body, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.GenDecl:
			mt.inspectVarDecl(x)
		case *ast.AssignStmt:
			mt.inspectAssignStmt(x)
		}
		return true
	})
}

func hasImmediateLoopUnlockAfterDefer(env goInspectEnv, block *ast.BlockStmt, d *ast.DeferStmt, lockName string) bool {
	cleanup := false
	deferOff := env.fset.Position(d.Pos()).Offset
	goLoopScopeWalk(block, func(inner ast.Node) bool {
		if inner == d {
			return true
		}
		if expr, ok := inner.(*ast.ExprStmt); ok && env.fset.Position(expr.Pos()).Offset > deferOff {
			if lock, method := goLockCall(env.fset, env.src, expr); lock == lockName && (method == "Unlock" || method == "RUnlock") {
				cleanup = true
			}
		}
		return !cleanup
	})
	return cleanup
}

func inspectBlockLoopDefers(env goInspectEnv, loopNode ast.Node, block *ast.BlockStmt) {
	locks := map[string]bool{}
	var defers []*ast.DeferStmt
	goLoopScopeWalk(block, func(inner ast.Node) bool {
		if x, ok := inner.(*ast.ExprStmt); ok {
			if name, method := goLockCall(env.fset, env.src, x); method == "Lock" || method == "RLock" {
				locks[name] = true
			}
		} else if d, ok := inner.(*ast.DeferStmt); ok {
			defers = append(defers, d)
		}
		return true
	})
	for _, d := range defers {
		sel, ok := ast.Unparen(d.Call.Fun).(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Unlock" && sel.Sel.Name != "RUnlock") {
			continue
		}
		name := goNodeText(env.fset, env.src, ast.Unparen(sel.X))
		if !locks[name] || hasImmediateLoopUnlockAfterDefer(env, block, d, name) {
			continue
		}
		emitLoopDeferUnlockSignal(env, loopNode, d, name)
	}
}

func emitLoopDeferUnlockSignal(env goInspectEnv, loopNode ast.Node, d *ast.DeferStmt, name string) {
	line, col := env.fset.Position(d.Pos()).Line, env.fset.Position(d.Pos()).Column
	lpLine, lpCol := env.fset.Position(loopNode.Pos()).Line, env.fset.Position(loopNode.Pos()).Column
	env.add(SigGoMutexCopyOrDeferLeak, DomainConcurrency, env.sym, line, line, "audit_required", "high",
		"deferred unlock is registered inside a loop and waits until the enclosing function returns",
		"Move one iteration into a helper or unlock explicitly before the next iteration.")
	env.mark("go-defer-unlock-in-loop", func(sig *HighLevelSignal) {
		sig.GoDeferUnlockLoop = &GoDeferUnlockLoopDeclaration{
			LoopAnchor:  archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
			DeferAnchor: archfacts.Anchor{File: sig.File, Line: line, Column: col},
			LockName:    name,
		}
	})
}

func inspectLoopDeferUnlocks(env goInspectEnv) {
	ast.Inspect(env.fn.Body, func(node ast.Node) bool {
		if f, ok := node.(*ast.ForStmt); ok {
			inspectBlockLoopDefers(env, node, f.Body)
			return false
		}
		if r, ok := node.(*ast.RangeStmt); ok {
			inspectBlockLoopDefers(env, node, r.Body)
			return false
		}
		return true
	})
}

type taskLifecycleSummary struct {
	admission       ast.Node
	cancellation    ast.Node
	admissionRecv   string
	hasJoin         bool
	hasMatchingWait bool
}

func (sum *taskLifecycleSummary) observeCall(call *ast.CallExpr) {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && (id.Name == "cancel" || id.Name == "stop") {
			sum.cancellation = call
		}
		return
	}
	recv := goExprIdent(sel.X)
	switch sel.Sel.Name {
	case "Add", "Go":
		if sum.admission == nil {
			sum.admission, sum.admissionRecv = call, recv
		}
	case "Wait":
		sum.hasJoin = true
		if recv == sum.admissionRecv || sum.admissionRecv == "" {
			sum.hasMatchingWait = true
		}
	case "Shutdown", "Stop", "Cancel":
		sum.cancellation = call
	}
}

func scanTaskLifecycleCalls(body *ast.BlockStmt) taskLifecycleSummary {
	var sum taskLifecycleSummary
	ast.Inspect(body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			sum.observeCall(call)
		}
		return true
	})
	return sum
}

func inspectOwnedTaskJoinGap(env goInspectEnv) {
	sum := scanTaskLifecycleCalls(env.fn.Body)
	if sum.admission == nil || sum.cancellation == nil || (sum.hasJoin && sum.hasMatchingWait) {
		return
	}
	var spawn *ast.GoStmt
	ast.Inspect(env.fn.Body, func(node ast.Node) bool {
		if spawn == nil {
			spawn, _ = node.(*ast.GoStmt)
		}
		return spawn == nil
	})
	if spawn == nil {
		return
	}
	line := env.fset.Position(spawn.Pos()).Line
	decl := &GoTaskLifecycleDeclaration{OwnedTask: true, JoinObserved: false}
	env.add(SigConcTaskLeakOrNoCancel, DomainConcurrency, env.sym, line, line, "audit_required", "high",
		"owned goroutine has admission and cancellation evidence but no join or wait before shutdown",
		"Join the owned task with WaitGroup.Wait or errgroup.Wait after cancellation.")
	env.mark("go-owned-task-join-missing", func(sig *HighLevelSignal) {
		decl.GoroutineAnchor = archfacts.Anchor{File: sig.File, Line: line, Column: env.fset.Position(spawn.Pos()).Column}
		decl.AdmissionAnchor = archfacts.Anchor{File: sig.File, Line: env.fset.Position(sum.admission.Pos()).Line, Column: env.fset.Position(sum.admission.Pos()).Column}
		decl.CancellationAnchor = archfacts.Anchor{File: sig.File, Line: env.fset.Position(sum.cancellation.Pos()).Line, Column: env.fset.Position(sum.cancellation.Pos()).Column}
		sig.GoTaskLifecycle = decl
	})
	env.add(SigConcTaskLeakOrNoCancel, DomainConcurrency, env.sym, line, line, "audit_required", "high",
		"shutdown signals cancellation but does not wait for the owned worker to exit",
		"Propagate cancellation and wait for every owned worker before returning or closing resources.")
	env.mark("go-cancellation-shutdown-gap", func(sig *HighLevelSignal) { sig.GoTaskLifecycle = decl })
}

func inspectGoMutexAndLifecycleSignals(env goInspectEnv, lockBearingTypes map[string]bool) {
	inspectMutexValueCopies(env, lockBearingTypes)
	inspectLoopDeferUnlocks(env)
	inspectOwnedTaskJoinGap(env)
}

type goHeavyWorkRule struct {
	label string
	match func(pkg, name string) bool
}

var goHeavyWorkRules = []goHeavyWorkRule{
	{label: "JSON serialization", match: func(pkg, name string) bool {
		return (pkg == "encoding/json" || pkg == "json") && (name == "Marshal" || name == "MarshalIndent" || name == "Unmarshal")
	}},
	{label: "YAML serialization", match: func(pkg, name string) bool {
		return (strings.Contains(pkg, "yaml") || pkg == "yaml") && (name == "Marshal" || name == "Unmarshal")
	}},
	{label: "XML serialization", match: func(pkg, name string) bool {
		return (pkg == "encoding/xml" || pkg == "xml") && (name == "Marshal" || name == "MarshalIndent" || name == "Unmarshal")
	}},
	{label: "Protobuf serialization", match: func(pkg, name string) bool {
		return (strings.HasSuffix(pkg, "/proto") || pkg == "proto") && (name == "Marshal" || name == "Unmarshal")
	}},
	{label: "gob serialization", match: func(pkg, name string) bool {
		return (pkg == "encoding/gob" || pkg == "gob") && (name == "NewEncoder" || name == "NewDecoder")
	}},
	{label: "compression", match: func(pkg, name string) bool {
		return (pkg == "compress/gzip" || pkg == "compress/zlib" || pkg == "compress/flate") && (name == "NewWriter" || name == "NewWriterLevel" || name == "NewReader")
	}},
	{label: "in-lock sorting", match: func(pkg, name string) bool {
		return (pkg == "sort" && (name == "Slice" || name == "SliceStable" || name == "Sort")) ||
			(pkg == "slices" && (name == "Sort" || name == "SortFunc" || name == "SortStableFunc"))
	}},
	{label: "CPU-heavy cryptography", match: func(pkg, name string) bool {
		return (strings.Contains(pkg, "bcrypt") && (name == "GenerateFromPassword" || name == "CompareHashAndPassword")) ||
			(strings.Contains(pkg, "scrypt") && name == "Key") ||
			(strings.Contains(pkg, "argon2") && (name == "IDKey" || name == "Key")) ||
			(strings.Contains(pkg, "pbkdf2") && name == "Key") ||
			(pkg == "crypto/rsa" && (name == "GenerateKey" || strings.HasPrefix(name, "Sign") || strings.HasPrefix(name, "Encrypt")))
	}},
}

// findGoHeavyWorkUnderLock detects obvious non-critical-section slow computation or heavy serialization
// executed while holding a mutex (distinguishing heavy Marshal/Unmarshal/Sort/KDF from lightweight reads).
func findGoHeavyWorkUnderLock(node ast.Node, imports map[string]string) string {
	found := ""
	ast.Inspect(node, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit, *ast.GoStmt:
			return false
		case *ast.CallExpr:
			sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := ast.Unparen(sel.X).(*ast.Ident)
			if !ok {
				return true
			}
			pkg := imports[id.Name]
			if pkg == "" {
				pkg = id.Name
			}
			for _, rule := range goHeavyWorkRules {
				if rule.match(pkg, sel.Sel.Name) {
					found = rule.label + " (" + id.Name + "." + sel.Sel.Name + ")"
					break
				}
			}
		}
		return found == ""
	})
	return found
}

func callHasGoBlocking(x *ast.CallExpr, imports map[string]string, remoteOnly bool) bool {
	if literal, ok := ast.Unparen(x.Fun).(*ast.FuncLit); ok && hasGoBlockingCall(literal.Body, imports, remoteOnly) {
		return true
	}
	sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if analyzer.IsGoSyncOnceDo(sel, imports) && len(x.Args) == 1 {
		if callback, ok := ast.Unparen(x.Args[0]).(*ast.FuncLit); ok {
			return hasGoBlockingCall(callback.Body, imports, remoteOnly)
		}
		return false
	}
	return isGoBlockingSelector(sel, imports, remoteOnly)
}

func hasGoBlockingCall(node ast.Node, imports map[string]string, remoteOnly bool) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.GoStmt:
			for _, arg := range x.Call.Args {
				found = found || hasGoBlockingCall(arg, imports, remoteOnly)
			}
			return false
		case *ast.CallExpr:
			found = callHasGoBlocking(x, imports, remoteOnly)
		}
		return !found
	})
	return found
}

func firstGoBlockingCall(fset *token.FileSet, src string, node ast.Node, imports map[string]string, remoteOnly bool) (int, string) {
	line, name := 0, ""
	ast.Inspect(node, func(n ast.Node) bool {
		if line != 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if ok && isGoBlockingSelector(sel, imports, remoteOnly) {
			line = fset.Position(call.Pos()).Line
			name = goNodeText(fset, src, sel)
		}
		return line == 0
	})
	return line, name
}

var goBlockingRemoteMethods = map[string]map[string]bool{
	"net": {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true},
}

var goBlockingLocalMethods = map[string]map[string]bool{
	"os":        {"Open": true, "OpenFile": true, "Create": true, "CreateTemp": true, "ReadFile": true, "WriteFile": true, "ReadDir": true, "Stat": true, "Lstat": true, "Remove": true, "RemoveAll": true, "Rename": true, "Mkdir": true, "MkdirAll": true},
	"io":        {"ReadAll": true, "Copy": true, "CopyN": true, "ReadFile": true, "WriteFile": true, "ReadDir": true},
	"io/ioutil": {"ReadAll": true, "Copy": true, "CopyN": true, "ReadFile": true, "WriteFile": true, "ReadDir": true},
	"os/exec":   {"Command": true, "CommandContext": true},
	"time":      {"Sleep": true},
}

func isGoBlockingSelector(sel *ast.SelectorExpr, imports map[string]string, remoteOnly bool) bool {
	if analyzer.IsGoSyncOnceDo(sel, imports) {
		return false
	}
	if analyzer.IsGoHTTPBlocking(sel, imports, remoteOnly) {
		return true
	}
	name := sel.Sel.Name
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Obj == nil {
		if pkg, imported := imports[id.Name]; imported {
			if goBlockingRemoteMethods[pkg][name] {
				return true
			}
			if remoteOnly {
				return false
			}
			return goBlockingLocalMethods[pkg][name]
		}
	}
	switch name {
	case "Do", "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Ping", "PingContext":
		return true
	}
	return false
}

func removeStr(sl []string, target string) []string {
	var out []string
	for _, s := range sl {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

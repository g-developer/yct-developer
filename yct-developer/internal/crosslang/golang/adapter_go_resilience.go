package golang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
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
	env              astutil.GoInspectEnv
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
	if goLockBearingType(typ, mt.env.Imports, mt.lockBearingTypes) {
		mt.lockValues[id.Name] = protocol.GoNodeText(mt.env.Fset, mt.env.Src, typ)
	}
}

func (mt *mutexCopyTracker) inspectValueSpec(vs *ast.ValueSpec) {
	for i, id := range vs.Names {
		if vs.Type != nil {
			mt.declare(id, vs.Type)
			continue
		}
		if i < len(vs.Values) {
			if lit, ok := ast.Unparen(vs.Values[i]).(*ast.CompositeLit); ok && goLockBearingType(lit.Type, mt.env.Imports, mt.lockBearingTypes) {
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
		if lit, ok := ast.Unparen(rhs).(*ast.CompositeLit); ok && goLockBearingType(lit.Type, mt.env.Imports, mt.lockBearingTypes) {
			mt.declare(lhs, lit.Type)
			continue
		}
		source, ok := ast.Unparen(rhs).(*ast.Ident)
		if !ok || mt.lockValues[source.Name] == "" || mt.pointerValues[source.Name] || mt.pointerValues[lhs.Name] {
			continue
		}
		ln, col := mt.env.Fset.Position(x.Pos()).Line, mt.env.Fset.Position(x.Pos()).Column
		srcAnchor := archfacts.Anchor{File: mt.env.RelPath, Line: mt.env.Fset.Position(source.Pos()).Line, Column: mt.env.Fset.Position(source.Pos()).Column}
		dstAnchor := archfacts.Anchor{File: mt.env.RelPath, Line: mt.env.Fset.Position(lhs.Pos()).Line, Column: mt.env.Fset.Position(lhs.Pos()).Column}
		srcType := mt.lockValues[source.Name]
		mt.env.Add(protocol.SigGoMutexCopyOrDeferLeak, protocol.DomainConcurrency, mt.env.Sym, ln, ln, "audit_required", "high",
			"lock-bearing value is copied after initialization, which can split mutex state",
			"Keep lock-bearing values address-stable and pass pointers instead of copying them.")
		mt.env.Mark("go-mutex-value-copy", func(sig *protocol.HighLevelSignal) {
			sig.GoMutexValueCopy = &protocol.GoMutexValueCopyDeclaration{
				CopyAnchor:        archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				SourceAnchor:      srcAnchor,
				DestinationAnchor: dstAnchor,
				SourceType:        srcType,
			}
		})
		mt.lockValues[lhs.Name] = srcType
	}
}

func inspectMutexValueCopies(env astutil.GoInspectEnv, lockBearingTypes map[string]bool) {
	mt := &mutexCopyTracker{
		env: env, lockBearingTypes: lockBearingTypes,
		lockValues: map[string]string{}, pointerValues: map[string]bool{},
	}
	if env.Fn.Type.Params != nil {
		for _, field := range env.Fn.Type.Params.List {
			for _, id := range field.Names {
				mt.declare(id, field.Type)
			}
		}
	}
	ast.Inspect(env.Fn.Body, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.GenDecl:
			mt.inspectVarDecl(x)
		case *ast.AssignStmt:
			mt.inspectAssignStmt(x)
		}
		return true
	})
}

func hasImmediateLoopUnlockAfterDefer(env astutil.GoInspectEnv, block *ast.BlockStmt, d *ast.DeferStmt, lockName string) bool {
	cleanup := false
	deferOff := env.Fset.Position(d.Pos()).Offset
	protocol.GoLoopScopeWalk(block, func(inner ast.Node) bool {
		if inner == d {
			return true
		}
		if expr, ok := inner.(*ast.ExprStmt); ok && env.Fset.Position(expr.Pos()).Offset > deferOff {
			if lock, method := astutil.GoLockCall(env.Fset, env.Src, expr); lock == lockName && (method == "Unlock" || method == "RUnlock") {
				cleanup = true
			}
		}
		return !cleanup
	})
	return cleanup
}

func inspectBlockLoopDefers(env astutil.GoInspectEnv, loopNode ast.Node, block *ast.BlockStmt) {
	locks := map[string]bool{}
	var defers []*ast.DeferStmt
	protocol.GoLoopScopeWalk(block, func(inner ast.Node) bool {
		if x, ok := inner.(*ast.ExprStmt); ok {
			if name, method := astutil.GoLockCall(env.Fset, env.Src, x); method == "Lock" || method == "RLock" {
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
		name := protocol.GoNodeText(env.Fset, env.Src, ast.Unparen(sel.X))
		if !locks[name] || hasImmediateLoopUnlockAfterDefer(env, block, d, name) {
			continue
		}
		emitLoopDeferUnlockSignal(env, loopNode, d, name)
	}
}

func emitLoopDeferUnlockSignal(env astutil.GoInspectEnv, loopNode ast.Node, d *ast.DeferStmt, name string) {
	line, col := env.Fset.Position(d.Pos()).Line, env.Fset.Position(d.Pos()).Column
	lpLine, lpCol := env.Fset.Position(loopNode.Pos()).Line, env.Fset.Position(loopNode.Pos()).Column
	env.Add(protocol.SigGoMutexCopyOrDeferLeak, protocol.DomainConcurrency, env.Sym, line, line, "audit_required", "high",
		"deferred unlock is registered inside a loop and waits until the enclosing function returns",
		"Move one iteration into a helper or unlock explicitly before the next iteration.")
	env.Mark("go-defer-unlock-in-loop", func(sig *protocol.HighLevelSignal) {
		sig.GoDeferUnlockLoop = &protocol.GoDeferUnlockLoopDeclaration{
			LoopAnchor:  archfacts.Anchor{File: sig.File, Line: lpLine, Column: lpCol},
			DeferAnchor: archfacts.Anchor{File: sig.File, Line: line, Column: col},
			LockName:    name,
		}
	})
}

func inspectLoopDeferUnlocks(env astutil.GoInspectEnv) {
	ast.Inspect(env.Fn.Body, func(node ast.Node) bool {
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
	recv := protocol.GoExprIdent(sel.X)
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

func inspectOwnedTaskJoinGap(env astutil.GoInspectEnv) {
	sum := scanTaskLifecycleCalls(env.Fn.Body)
	if sum.admission == nil || sum.cancellation == nil || (sum.hasJoin && sum.hasMatchingWait) {
		return
	}
	var spawn *ast.GoStmt
	ast.Inspect(env.Fn.Body, func(node ast.Node) bool {
		if spawn == nil {
			spawn, _ = node.(*ast.GoStmt)
		}
		return spawn == nil
	})
	if spawn == nil {
		return
	}
	line := env.Fset.Position(spawn.Pos()).Line
	decl := &protocol.GoTaskLifecycleDeclaration{OwnedTask: true, JoinObserved: false}
	env.Add(protocol.SigConcTaskLeakOrNoCancel, protocol.DomainConcurrency, env.Sym, line, line, "audit_required", "high",
		"owned goroutine has admission and cancellation evidence but no join or wait before shutdown",
		"Join the owned task with WaitGroup.Wait or errgroup.Wait after cancellation.")
	env.Mark("go-owned-task-join-missing", func(sig *protocol.HighLevelSignal) {
		decl.GoroutineAnchor = archfacts.Anchor{File: sig.File, Line: line, Column: env.Fset.Position(spawn.Pos()).Column}
		decl.AdmissionAnchor = archfacts.Anchor{File: sig.File, Line: env.Fset.Position(sum.admission.Pos()).Line, Column: env.Fset.Position(sum.admission.Pos()).Column}
		decl.CancellationAnchor = archfacts.Anchor{File: sig.File, Line: env.Fset.Position(sum.cancellation.Pos()).Line, Column: env.Fset.Position(sum.cancellation.Pos()).Column}
		sig.GoTaskLifecycle = decl
	})
	env.Add(protocol.SigConcTaskLeakOrNoCancel, protocol.DomainConcurrency, env.Sym, line, line, "audit_required", "high",
		"shutdown signals cancellation but does not wait for the owned worker to exit",
		"Propagate cancellation and wait for every owned worker before returning or closing resources.")
	env.Mark("go-cancellation-shutdown-gap", func(sig *protocol.HighLevelSignal) { sig.GoTaskLifecycle = decl })
}

func InspectGoMutexAndLifecycleSignals(env astutil.GoInspectEnv, lockBearingTypes map[string]bool) {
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
			name = protocol.GoNodeText(fset, src, sel)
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

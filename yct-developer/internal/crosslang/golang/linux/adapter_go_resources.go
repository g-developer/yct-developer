package linux

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

type goPipeUse struct {
	anchor archfacts.Anchor
	name   string
}

type goCommandUse struct {
	name, context string
	anchor        archfacts.Anchor
	pipes         []goPipeUse
	drains        []archfacts.Anchor
	wait          archfacts.Anchor
}

func isGoOSOpenCallSelector(sel *ast.SelectorExpr, imports map[string]string) (isOSOpen, rawOS bool) {
	if sel == nil || (sel.Sel.Name != "Open" && sel.Sel.Name != "OpenFile" && sel.Sel.Name != "Create") {
		return false, false
	}
	isOSOpen = astutil.GoImportedSelector(sel, imports, "os")
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Name == "os" {
		rawOS = true
	}
	return isOSOpen, rawOS
}

func shouldReportGoOSOpenLeak(isOSOpen, structured, closeObserved bool, handleName, bodyText string) bool {
	if isOSOpen && handleName != "" && !structured {
		return true
	}
	if structured {
		return !closeObserved
	}
	return !strings.Contains(bodyText, ".Close()")
}

func inspectGoOSOpenCall(env astutil.GoInspectEnv, call *ast.CallExpr, ln int) {
	openSel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	isOSOpen, rawOS := isGoOSOpenCallSelector(openSel, env.Imports)
	if !isOSOpen && !rawOS {
		return
	}
	handleName, structured := goOpenHandleBinding(env.Fn, call)
	closeObserved := structured && goHandleCloseObserved(env.Fn.Body, handleName)
	if !shouldReportGoOSOpenLeak(isOSOpen, structured, closeObserved, handleName, env.BodyText) {
		return
	}
	env.Add(protocol.SigLinuxFDOrResourceLeak, protocol.DomainLinuxSystem, env.Sym, ln, ln, "audit_required", "high",
		"file descriptor opened without corresponding Close() in function scope",
		"Defer Close() immediately after checking the open error (and check write-close errors).")
	if isOSOpen && structured && !closeObserved {
		col := env.Fset.Position(call.Pos()).Column
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-unclosed-handle"
			sig.GoResource = &protocol.GoResourceDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "os." + openSel.Sel.Name,
			}
		})
	}
}

func inspectGoLinuxCallNode(env astutil.GoInspectEnv, call *ast.CallExpr) {
	ln := env.Fset.Position(call.Pos()).Line
	col := env.Fset.Position(call.Pos()).Column
	inspectGoOSOpenCall(env, call, ln)
	sel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if sel == nil {
		return
	}
	if sel.Sel.Name == "Command" && astutil.GoImportedSelector(sel, env.Imports, "os/exec") {
		env.Add(protocol.SigLinuxUnboundedPipeProcess, protocol.DomainLinuxSystem, env.Sym, ln, ln, "audit_required", "high",
			"os/exec.Command constructs a command without accepting a context. This call alone does not establish whether the process starts, how it is canceled or exits, or whether pipes or callers impose limits.",
			"Review the command's callers for cancellation, process exit handling, and pipe or output limits.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-subprocess-command"
			sig.GoSubprocessDeclaration = &protocol.GoSubprocessDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "os/exec.Command", ContextSource: "none",
			}
		})
	}
	if sel.Sel.Name == "ReadAll" && astutil.GoImportedSelector(sel, env.Imports, "io") && !astutil.GoReadAllHasBoundedReader(call, env.Imports, env.Fn.Body) {
		env.Add(protocol.SigLinuxUnboundedMemoryOrIO, protocol.DomainLinuxSystem, env.Sym, ln, ln, "block", "high",
			"unbounded io.ReadAll can exhaust container memory and trigger Linux OOM killer",
			"Wrap reader with io.LimitReader or http.MaxBytesReader before reading.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-unbounded-payload-read"
			sig.GoPayloadReadDeclaration = &protocol.GoPayloadReadDeclaration{
				CallAnchor: archfacts.Anchor{File: sig.File, Line: ln, Column: col},
				CallKind:   "io.ReadAll",
			}
		})
	}
}

func collectGoSubprocessCommands(env astutil.GoInspectEnv) (map[string]*goCommandUse, map[string]string) {
	commands := make(map[string]*goCommandUse)
	pipeNames := make(map[string]string)
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, rhs := range assign.Rhs {
			call, ok := ast.Unparen(rhs).(*ast.CallExpr)
			if !ok || i >= len(assign.Lhs) {
				continue
			}
			id, ok := ast.Unparen(assign.Lhs[i]).(*ast.Ident)
			sel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr)
			if !ok || id.Name == "_" || sel == nil {
				continue
			}
			recordSubprocessAssign(env, id.Name, call, sel, commands, pipeNames)
		}
		return true
	})
	return commands, pipeNames
}

func recordSubprocessAssign(
	env astutil.GoInspectEnv,
	varName string,
	call *ast.CallExpr,
	sel *ast.SelectorExpr,
	commands map[string]*goCommandUse,
	pipeNames map[string]string,
) {
	ln, col := env.Fset.Position(call.Pos()).Line, env.Fset.Position(call.Pos()).Column
	if (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") && astutil.GoImportedSelector(sel, env.Imports, "os/exec") {
		ctxSrc := "none"
		if sel.Sel.Name == "CommandContext" {
			ctxSrc = "context"
		}
		commands[varName] = &goCommandUse{
			name: varName, context: ctxSrc,
			anchor: archfacts.Anchor{File: env.RelPath, Line: ln, Column: col},
		}
		return
	}
	if sel.Sel.Name == "StdoutPipe" || sel.Sel.Name == "StderrPipe" {
		receiver, ok := ast.Unparen(sel.X).(*ast.Ident)
		if !ok || commands[receiver.Name] == nil {
			return
		}
		pipeNames[varName] = receiver.Name
		commands[receiver.Name].pipes = append(commands[receiver.Name].pipes, goPipeUse{
			name: varName, anchor: archfacts.Anchor{Line: ln, Column: col},
		})
	}
}

func recordPipeDrainForCall(text string, ln, col int, commands map[string]*goCommandUse, pipeNames map[string]string) {
	if strings.Contains(text, ".StdoutPipe(") || strings.Contains(text, ".StderrPipe(") ||
		!protocol.HasAnySubstring(text, []string{"io.Copy(", ".Read(", "io.ReadAll(", "bufio.NewReader("}) {
		return
	}
	for pipeName, commandName := range pipeNames {
		if cmd := commands[commandName]; cmd != nil && strings.Contains(text, pipeName) {
			cmd.drains = append(cmd.drains, archfacts.Anchor{Line: ln, Column: col})
		}
	}
}

func recordSubprocessWaitAndDrains(env astutil.GoInspectEnv, commands map[string]*goCommandUse, pipeNames map[string]string) {
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		ln, col := env.Fset.Position(call.Pos()).Line, env.Fset.Position(call.Pos()).Column
		if sel, _ := ast.Unparen(call.Fun).(*ast.SelectorExpr); sel != nil {
			if receiver, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
				if cmd := commands[receiver.Name]; cmd != nil && sel.Sel.Name == "Wait" {
					cmd.wait = archfacts.Anchor{Line: ln, Column: col}
				}
			}
		}
		recordPipeDrainForCall(protocol.GoNodeText(env.Fset, env.Src, call), ln, col, commands, pipeNames)
		return true
	})
}

func emitSubprocessPipeSignals(env astutil.GoInspectEnv, commands map[string]*goCommandUse) {
	for _, cmd := range commands {
		if len(cmd.pipes) == 0 {
			continue
		}
		missingDrain := len(cmd.drains) == 0
		missingWait := cmd.wait.Line == 0
		if !missingDrain && !missingWait {
			continue
		}
		pipeAnchors := make([]archfacts.Anchor, 0, len(cmd.pipes))
		for _, p := range cmd.pipes {
			p.anchor.File = env.RelPath
			pipeAnchors = append(pipeAnchors, p.anchor)
		}
		for i := range cmd.drains {
			cmd.drains[i].File = env.RelPath
		}
		cmd.anchor.File = env.RelPath
		env.Add(protocol.SigLinuxUnboundedPipeProcess, protocol.DomainLinuxSystem, env.Sym, cmd.anchor.Line, cmd.anchor.Line, "audit_required", "high",
			"command "+strconv.Quote(cmd.name)+" creates subprocess pipes without proven drain/read ownership or process Wait",
			"Drain every stdout/stderr pipe and call Wait on the same command object, with cancellation propagated.")
		env.Decorate(func(sig *protocol.HighLevelSignal) {
			sig.Capability = "go-subprocess-pipe-drain-reap"
			sig.GoSubprocessPipe = &protocol.GoSubprocessPipeDeclaration{
				CommandAnchor: cmd.anchor, PipeAnchors: pipeAnchors, DrainAnchors: cmd.drains,
				WaitAnchor: cmd.wait, ContextSource: cmd.context, MissingDrain: missingDrain, MissingWait: missingWait,
			}
		})
	}
}

func InspectGoLinuxSignals(env astutil.GoInspectEnv) {
	ast.Inspect(env.Fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			inspectGoLinuxCallNode(env, call)
		}
		return true
	})
	observeGoLinuxKernelSyscalls(goLinuxKernelInput{
		fn: env.Fn, pf: env.Pf, fset: env.Fset, relPath: env.RelPath, sym: env.Sym,
		imports: env.Imports, add: env.Add, decorate: env.Decorate,
	})
	commands, pipeNames := collectGoSubprocessCommands(env)
	if len(commands) != 0 {
		recordSubprocessWaitAndDrains(env, commands, pipeNames)
		emitSubprocessPipeSignals(env, commands)
	}
}

func fieldHasIdentName(field *ast.Field, name string) bool {
	for _, id := range field.Names {
		if id.Name == name {
			return true
		}
	}
	return false
}

func fieldListContainsIdent(fields *ast.FieldList, name string) bool {
	if fields == nil {
		return false
	}
	for _, field := range fields.List {
		if fieldHasIdentName(field, name) {
			return true
		}
	}
	return false
}

func countIdentAssignmentsAndDecls(body *ast.BlockStmt, name string) (int, int) {
	assignments, declarations := 0, 0
	ast.Inspect(body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name == name {
					assignments++
				}
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				if id.Name == name {
					declarations++
				}
			}
		}
		return true
	})
	return assignments, declarations
}

func findOpenCallTargetName(body *ast.BlockStmt, target *ast.CallExpr) (string, bool) {
	var name string
	targetUsesShortDecl := false
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, rhs := range assign.Rhs {
			call, ok := ast.Unparen(rhs).(*ast.CallExpr)
			if !ok || call != target || i >= len(assign.Lhs) {
				continue
			}
			if id, ok := ast.Unparen(assign.Lhs[i]).(*ast.Ident); ok && id.Name != "_" {
				name = id.Name
				targetUsesShortDecl = assign.Tok == token.DEFINE
			}
		}
		return true
	})
	return name, targetUsesShortDecl
}

// goOpenHandleBinding returns the identifier assigned by a structured open
// assignment. Unstructured calls intentionally remain raw-only for compatibility.
func goOpenHandleBinding(fn *ast.FuncDecl, target *ast.CallExpr) (string, bool) {
	if fn == nil || fn.Body == nil {
		return "", false
	}
	name, targetUsesShortDecl := findOpenCallTargetName(fn.Body, target)
	if name == "" || !targetUsesShortDecl {
		return "", false
	}
	if fieldListContainsIdent(fn.Recv, name) || (fn.Type != nil && fieldListContainsIdent(fn.Type.Params, name)) {
		return name, false
	}
	assignments, declarations := countIdentAssignmentsAndDecls(fn.Body, name)
	if assignments != 1 || declarations != 0 {
		return name, false
	}
	return name, true
}

func goHandleCloseObserved(body *ast.BlockStmt, handleName string) bool {
	return goCleanupMethodObserved(body, handleName, "Close")
}

func blockCallsDirectCleanup(block *ast.BlockStmt, target string, wanted map[string]bool) bool {
	found := false
	ast.Inspect(block, func(node ast.Node) bool {
		if found {
			return false
		}
		if _, ok := node.(*ast.FuncLit); ok && node != block {
			return false
		}
		if def, ok := node.(*ast.DeferStmt); ok && def.Call != nil {
			if lit, ok := ast.Unparen(def.Call.Fun).(*ast.FuncLit); ok && lit.Body != nil && goBlockCallsCleanupMethod(lit.Body, target, wanted) {
				found = true
				return false
			}
		}
		if call, ok := node.(*ast.CallExpr); ok && callMatchesCleanupTarget(call, target, wanted) {
			found = true
			return false
		}
		return true
	})
	return found
}

func collectLocalCloserParamIndices(body *ast.BlockStmt, wanted map[string]bool) map[string][]int {
	localCleaners := make(map[string][]int)
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, rhs := range assign.Rhs {
			if i >= len(assign.Lhs) {
				continue
			}
			lhsID, ok := ast.Unparen(assign.Lhs[i]).(*ast.Ident)
			lit, litOK := ast.Unparen(rhs).(*ast.FuncLit)
			if !ok || !litOK || lit.Type == nil || lit.Type.Params == nil || lit.Body == nil {
				continue
			}
			recordClosureCloserParams(lhsID.Name, lit, wanted, localCleaners)
		}
		return true
	})
	return localCleaners
}

func recordClosureCloserParams(varName string, lit *ast.FuncLit, wanted map[string]bool, localCleaners map[string][]int) {
	idx := 0
	for _, field := range lit.Type.Params.List {
		if len(field.Names) == 0 {
			idx++
			continue
		}
		for _, pn := range field.Names {
			if pn != nil && pn.Name != "_" && goBlockCallsCleanupMethod(lit.Body, pn.Name, wanted) {
				localCleaners[varName] = append(localCleaners[varName], idx)
			}
			idx++
		}
	}
}

func callsLocalCloserWithHandle(body *ast.BlockStmt, handleName string, localCleaners map[string][]int) bool {
	matched := false
	ast.Inspect(body, func(node ast.Node) bool {
		if matched {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee, ok := ast.Unparen(call.Fun).(*ast.Ident)
		if !ok {
			return true
		}
		for _, argIdx := range localCleaners[callee.Name] {
			if argIdx < len(call.Args) {
				if id, ok := ast.Unparen(call.Args[argIdx]).(*ast.Ident); ok && id.Name == handleName {
					matched = true
					return false
				}
			}
		}
		return true
	})
	return matched
}

// goCleanupMethodObserved detects deterministic resource cleanup on handleName via
// direct method calls (`h.Close()`), immediate `defer func() { h.Close() }()` closures,
// or local helper closures invoked with handleName (`defer closeHelper(h)`).
func goCleanupMethodObserved(body *ast.BlockStmt, handleName string, methods ...string) bool {
	if body == nil || handleName == "" || len(methods) == 0 {
		return false
	}
	wanted := make(map[string]bool, len(methods))
	for _, m := range methods {
		wanted[m] = true
	}
	if blockCallsDirectCleanup(body, handleName, wanted) {
		return true
	}
	localCleaners := collectLocalCloserParamIndices(body, wanted)
	if len(localCleaners) == 0 {
		return false
	}
	return callsLocalCloserWithHandle(body, handleName, localCleaners)
}

func callMatchesCleanupTarget(call *ast.CallExpr, target string, wanted map[string]bool) bool {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok || !wanted[sel.Sel.Name] {
		return false
	}
	if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && id.Name == target {
		return true
	}
	for _, arg := range call.Args {
		if id, ok := ast.Unparen(arg).(*ast.Ident); ok && id.Name == target {
			return true
		}
	}
	return false
}

func goBlockCallsCleanupMethod(body *ast.BlockStmt, target string, wanted map[string]bool) bool {
	if body == nil || target == "" {
		return false
	}
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		if found {
			return false
		}
		if call, ok := node.(*ast.CallExpr); ok && callMatchesCleanupTarget(call, target, wanted) {
			found = true
			return false
		}
		return true
	})
	return found
}

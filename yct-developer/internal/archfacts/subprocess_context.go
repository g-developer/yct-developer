package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

type SubprocessContextFact struct {
	Function, Command           BoundaryEntity
	Constructor, Origin, Reason string
	Anchors                     []Anchor
}

func collectSubprocessContexts(root string, pkgs []*packages.Package, calls []callSource) []SubprocessContextFact {
	stdExec := loadedStandardPackage(pkgs, "os/exec")
	if stdExec == nil {
		return nil
	}
	command, _ := stdExec.Scope().Lookup("Command").(*types.Func)
	commandContext, _ := stdExec.Scope().Lookup("CommandContext").(*types.Func)
	var withTimeout *types.Func
	if stdContext := loadedStandardPackage(pkgs, "context"); stdContext != nil {
		withTimeout, _ = stdContext.Scope().Lookup("WithTimeout").(*types.Func)
	}

	var facts []SubprocessContextFact
	for _, call := range calls {
		if call.fn == nil || (call.fn != command && call.fn != commandContext) {
			continue
		}
		fact := SubprocessContextFact{
			Function:    boundaryFunction(call.source),
			Command:     boundaryObject(root, call.source, call.expr, "Resource", "*os/exec.Cmd"),
			Constructor: call.fn.FullName(),
			Origin:      "no_context_parameter",
			Anchors:     []Anchor{call.At},
		}
		if call.fn == commandContext {
			recordCommandContextOrigin(root, call, withTimeout, &fact)
		}
		facts = append(facts, fact)
	}
	return facts
}

func recordCommandContextOrigin(root string, call callSource, withTimeout *types.Func, fact *SubprocessContextFact) {
	fact.Origin, fact.Reason = "unknown", "unproven_local_context_origin"
	src := call.source
	arg := call.expr.Args[0]
	fact.Anchors = append(fact.Anchors, exprAnchor(root, src, arg))
	variable, _ := identObject(src, arg).(*types.Var)
	if variable == nil || withTimeout == nil || !types.Identical(variable.Type(), call.fn.Signature().Params().At(0).Type()) {
		return
	}
	init, ok := findWithTimeoutInit(src, variable, call.expr.Pos(), withTimeout)
	if !ok {
		return
	}
	fact.Anchors = append(fact.Anchors, exprAnchor(root, src, init))
	if !stableVariable(src, variable) {
		fact.Reason = "unstable_context_binding"
		return
	}
	fact.Origin, fact.Reason = "local_context_with_timeout", ""
}

func findWithTimeoutInit(src functionSource, variable *types.Var, before token.Pos, withTimeout *types.Func) (*ast.CallExpr, bool) {
	for _, stmt := range src.decl.Body.List {
		if stmt.End() > before {
			break
		}
		binding, ok := stmt.(*ast.AssignStmt)
		if !ok || binding.Tok != token.DEFINE || len(binding.Lhs) != 2 || len(binding.Rhs) != 1 {
			continue
		}
		id, ok := binding.Lhs[0].(*ast.Ident)
		if !ok || src.pkg.TypesInfo.Defs[id] != variable {
			continue
		}
		init, ok := ast.Unparen(binding.Rhs[0]).(*ast.CallExpr)
		return init, ok && calledFunction(src.pkg.TypesInfo, init.Fun) == withTimeout
	}
	return nil, false
}

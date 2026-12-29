package runtime

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func CollectSubprocessContexts(root string, pkgs []*packages.Package, calls []model.CallSource) []model.SubprocessContextFact {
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

	var facts []model.SubprocessContextFact
	for _, call := range calls {
		if call.Fn == nil || (call.Fn != command && call.Fn != commandContext) {
			continue
		}
		fact := model.SubprocessContextFact{
			Function:    model.BoundaryFunction(call.Source),
			Command:     model.BoundaryObject(root, call.Source, call.Expr, "Resource", "*os/exec.Cmd"),
			Constructor: call.Fn.FullName(),
			Origin:      "no_context_parameter",
			Anchors:     []model.Anchor{call.At},
		}
		if call.Fn == commandContext {
			recordCommandContextOrigin(root, call, withTimeout, &fact)
		}
		facts = append(facts, fact)
	}
	return facts
}

func recordCommandContextOrigin(root string, call model.CallSource, withTimeout *types.Func, fact *model.SubprocessContextFact) {
	fact.Origin, fact.Reason = "unknown", "unproven_local_context_origin"
	src := call.Source
	arg := call.Expr.Args[0]
	fact.Anchors = append(fact.Anchors, model.ExprAnchor(root, src, arg))
	variable, _ := model.IdentObject(src, arg).(*types.Var)
	if variable == nil || withTimeout == nil || !types.Identical(variable.Type(), call.Fn.Signature().Params().At(0).Type()) {
		return
	}
	init, ok := findWithTimeoutInit(src, variable, call.Expr.Pos(), withTimeout)
	if !ok {
		return
	}
	fact.Anchors = append(fact.Anchors, model.ExprAnchor(root, src, init))
	if !model.StableVariable(src, variable) {
		fact.Reason = "unstable_context_binding"
		return
	}
	fact.Origin, fact.Reason = "local_context_with_timeout", ""
}

func findWithTimeoutInit(src model.FunctionSource, variable *types.Var, before token.Pos, withTimeout *types.Func) (*ast.CallExpr, bool) {
	for _, stmt := range src.Decl.Body.List {
		if stmt.End() > before {
			break
		}
		binding, ok := stmt.(*ast.AssignStmt)
		if !ok || binding.Tok != token.DEFINE || len(binding.Lhs) != 2 || len(binding.Rhs) != 1 {
			continue
		}
		id, ok := binding.Lhs[0].(*ast.Ident)
		if !ok || src.Pkg.TypesInfo.Defs[id] != variable {
			continue
		}
		init, ok := ast.Unparen(binding.Rhs[0]).(*ast.CallExpr)
		return init, ok && model.CalledFunction(src.Pkg.TypesInfo, init.Fun) == withTimeout
	}
	return nil, false
}

package runtime

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type loopCloseContext struct {
	root   string
	src    model.FunctionSource
	open   *types.Func
	direct map[*ast.CallExpr]model.CallSource
}

func resolveFileCloseMethods(pkgs []*packages.Package) (fileCloseMethods, bool) {
	std := loadedStandardPackage(pkgs, "os")
	if std == nil {
		return fileCloseMethods{}, false
	}
	file, _ := std.Scope().Lookup("File").(*types.TypeName)
	open, _ := std.Scope().Lookup("Open").(*types.Func)
	if file == nil || open == nil {
		return fileCloseMethods{}, false
	}
	closeMethod, _, _ := types.LookupFieldOrMethod(types.NewPointer(file.Type()), false, nil, "Close")
	closeFile, _ := closeMethod.(*types.Func)
	if closeFile == nil || closeFile.Pkg() != std {
		return fileCloseMethods{}, false
	}
	create, _ := std.Scope().Lookup("Create").(*types.Func)
	createTemp, _ := std.Scope().Lookup("CreateTemp").(*types.Func)
	var join *types.Func
	if stdErrors := loadedStandardPackage(pkgs, "errors"); stdErrors != nil {
		join, _ = stdErrors.Scope().Lookup("Join").(*types.Func)
	}
	filePointer := types.NewPointer(file.Type())
	fileMethod := func(name string) *types.Func {
		obj, _, _ := types.LookupFieldOrMethod(filePointer, false, nil, name)
		fn, _ := obj.(*types.Func)
		if fn != nil && fn.Pkg() == std {
			return fn
		}
		return nil
	}
	methods := fileCloseMethods{
		open: open, create: create, createTemp: createTemp, close: closeFile, join: join,
		name: fileMethod("Name"), read: fileMethod("Read"), write: fileMethod("Write"),
	}
	if stdJSON := loadedStandardPackage(pkgs, "encoding/json"); stdJSON != nil {
		methods.newEncoder, _ = stdJSON.Scope().Lookup("NewEncoder").(*types.Func)
	}
	return methods, true
}

func CollectLoopFileCloses(root string, pkgs []*packages.Package, calls []model.CallSource) ([]model.LoopFileCloseFact, []model.FileCloseResultFact) {
	methods, ok := resolveFileCloseMethods(pkgs)
	if !ok {
		return nil, nil
	}
	var direct map[*ast.CallExpr]model.CallSource
	seen := make(map[*ast.FuncDecl]bool)
	var facts []model.LoopFileCloseFact
	var results []model.FileCloseResultFact
	for _, call := range calls {
		src := call.Source
		if call.Fn != methods.close || seen[src.Decl] {
			continue
		}
		seen[src.Decl] = true
		if direct == nil {
			direct = model.DirectCallIndex(calls)
		}
		results = appendFileCloseResults(results, root, src, methods, direct)
		ctx := loopCloseContext{root: root, src: src, open: methods.open, direct: direct}
		facts = append(facts, collectFuncLoopFileCloses(ctx, methods.close)...)
	}
	return facts, results
}

func collectFuncLoopFileCloses(ctx loopCloseContext, closeFile *types.Func) []model.LoopFileCloseFact {
	var facts []model.LoopFileCloseFact
	ast.PreorderStack(ctx.src.Decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		switch stmt := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.DeferStmt:
			cleanup := ctx.direct[stmt.Call]
			if cleanup.Fn == closeFile {
				if loop, body := enclosingFileCloseLoop(stack); loop != nil {
					facts = append(facts, loopFileClose(ctx, loop, body, stmt, cleanup))
				}
			}
		}
		return true
	})
	return facts
}

func enclosingFileCloseLoop(stack []ast.Node) (ast.Node, *ast.BlockStmt) {
	for i := len(stack) - 1; i >= 0; i-- {
		switch loop := stack[i].(type) {
		case *ast.ForStmt:
			return loop, loop.Body
		case *ast.RangeStmt:
			return loop, loop.Body
		}
	}
	return nil, nil
}

func loopFileClose(ctx loopCloseContext, loop ast.Node, body *ast.BlockStmt, stmt *ast.DeferStmt, cleanup model.CallSource) model.LoopFileCloseFact {
	at := func(node ast.Node) model.Anchor { return model.ExprAnchor(ctx.root, ctx.src, node) }
	fact := model.LoopFileCloseFact{
		Function: model.BoundaryFunction(ctx.src),
		Reason:   "unproven_loop_entry_open",
		Anchors:  []model.Anchor{at(loop)},
	}
	receiver := model.MethodReceiver(cleanup, "os", "File")
	if acquisition := loopEntryFileOpen(ctx, body.List, stmt, receiver, &fact); acquisition != nil {
		fact.File = model.BoundaryObject(ctx.root, ctx.src, acquisition, "Resource", "*os.File")
		fact.Reason = ""
	}
	closeAt := cleanup.At
	if selector, ok := ast.Unparen(stmt.Call.Fun).(*ast.SelectorExpr); ok {
		closeAt = at(selector.Sel)
		if receiver == nil {
			receiver = deferCloseReceiver(ctx.src, stmt, selector)
		}
	}
	fact.Anchors = append(fact.Anchors, closeAt)
	if receiver != nil {
		fact.Anchors = append(fact.Anchors, at(receiver))
	}
	return fact
}

func deferCloseReceiver(src model.FunctionSource, stmt *ast.DeferStmt, selector *ast.SelectorExpr) ast.Expr {
	selection := src.Pkg.TypesInfo.Selections[selector]
	if selection != nil && selection.Kind() == types.MethodExpr && len(stmt.Call.Args) > 0 {
		return stmt.Call.Args[0]
	}
	return selector.X
}

func loopEntryFileOpen(ctx loopCloseContext, body []ast.Stmt, stmt *ast.DeferStmt, receiver ast.Expr, fact *model.LoopFileCloseFact) *ast.CallExpr {
	at := func(node ast.Node) model.Anchor { return model.ExprAnchor(ctx.root, ctx.src, node) }
	first, acquisition := matchLoopEntryOpenStmt(ctx, body)
	if acquisition == nil {
		return nil
	}
	fact.Anchors = append(fact.Anchors, at(acquisition))
	fact.Reason = "unproven_open_error_guard"
	if len(body) < 2 {
		return nil
	}
	fact.Anchors = append(fact.Anchors, at(body[1]))
	if !matchesLoopEntryErrGuard(ctx.src, body[1], first.Lhs[1]) {
		return nil
	}
	fact.Reason = "defer_outside_loop_entry_sequence"
	if len(body) < 3 || body[2] != stmt {
		return nil
	}
	fact.Reason = "unproven_close_receiver"
	if file := model.IdentObject(ctx.src, first.Lhs[0]); file == nil || file != model.IdentObject(ctx.src, receiver) {
		return nil
	}
	return acquisition
}

func matchLoopEntryOpenStmt(ctx loopCloseContext, body []ast.Stmt) (*ast.AssignStmt, *ast.CallExpr) {
	if len(body) == 0 {
		return nil, nil
	}
	first, ok := body[0].(*ast.AssignStmt)
	if !ok || first.Tok != token.DEFINE || len(first.Lhs) != 2 || len(first.Rhs) != 1 {
		return nil, nil
	}
	acquisition, _ := ast.Unparen(first.Rhs[0]).(*ast.CallExpr)
	if ctx.direct[acquisition].Fn != ctx.open {
		return nil, nil
	}
	return first, acquisition
}

func matchesLoopEntryErrGuard(src model.FunctionSource, stmt ast.Stmt, errLHS ast.Expr) bool {
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Init != nil {
		return false
	}
	errVar := model.ReturningErrorGuard(src, guard)
	return errVar != nil && model.IdentObject(src, errLHS) == errVar
}

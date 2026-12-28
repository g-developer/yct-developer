package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

type FileCloseResultFact struct {
	Function, File BoundaryEntity
	Mode, Result   string
	Reason         string
	Anchors        []Anchor
}

type fileCloseMethods struct {
	open, create, createTemp, close, join *types.Func
	name, read, write, newEncoder         *types.Func
}

type fileCloseContext struct {
	root    string
	src     functionSource
	methods fileCloseMethods
	direct  map[*ast.CallExpr]callSource
}

func appendFileCloseResults(facts []FileCloseResultFact, root string, src functionSource, methods fileCloseMethods, direct map[*ast.CallExpr]callSource) []FileCloseResultFact {
	ctx := fileCloseContext{root: root, src: src, methods: methods, direct: direct}
	body := src.decl.Body.List
	for i, stmt := range body {
		var next ast.Stmt
		if i+1 < len(body) {
			next = body[i+1]
		}
		visit := func(call *ast.CallExpr) {
			if direct[call].fn == methods.close {
				facts = append(facts, fileCloseResult(ctx, stmt, next, call))
			}
		}
		switch s := stmt.(type) {
		case *ast.AssignStmt, *ast.ReturnStmt, *ast.ExprStmt, *ast.DeclStmt:
			visitEvaluatedCalls(stmt, visit)
		case *ast.IfStmt:
			if s.Init != nil {
				visitEvaluatedCalls(s.Init, visit)
			}
			visitEvaluatedCalls(s.Cond, visit)
		}
	}
	return facts
}

func fileCloseResult(ctx fileCloseContext, stmt, next ast.Stmt, call *ast.CallExpr) FileCloseResultFact {
	fact := FileCloseResultFact{
		Function: boundaryFunction(ctx.src),
		Mode:     "unknown",
		Result:   "unknown",
		Anchors:  []Anchor{exprAnchor(ctx.root, ctx.src, call)},
	}
	receiver := methodReceiver(ctx.direct[call], "os", "File")
	if receiver != nil {
		fact.Anchors = append(fact.Anchors, exprAnchor(ctx.root, ctx.src, receiver))
	}
	acquisition, mode, ok := proveOpenedFileEntry(ctx, stmt, receiver, call, &fact)
	if !ok {
		return fact
	}
	fact.File = boundaryObject(ctx.root, ctx.src, acquisition, "Resource", "*os.File")
	fact.Mode = mode
	fact.Reason = ""
	if result, ok := classifyDirectCloseResult(ctx.src, stmt, call); ok {
		fact.Result = result
		return fact
	}
	fact.Reason = "unproven_close_result"
	classifyJoinedCloseResult(ctx, stmt, next, call, &fact)
	return fact
}

func proveOpenedFileEntry(ctx fileCloseContext, stmt ast.Stmt, receiver ast.Expr, call *ast.CallExpr, fact *FileCloseResultFact) (*ast.CallExpr, string, bool) {
	at := func(node ast.Node) Anchor { return exprAnchor(ctx.root, ctx.src, node) }
	fact.Reason = "unproven_file_entry"
	body := ctx.src.decl.Body.List
	if len(body) < 2 || stmt.Pos() <= body[1].Pos() {
		return nil, "", false
	}
	entry, acquisition, mode, ok := matchOpenedFileEntryAssign(ctx, body[0])
	if !ok {
		return nil, "", false
	}
	fact.Anchors = append(fact.Anchors, at(acquisition), at(body[1]))
	if !validateOpenedFileGuard(ctx, entry, body[1], fact) {
		return nil, "", false
	}
	fact.Reason = "unproven_close_receiver"
	file, _ := identObject(ctx.src, entry.Lhs[0]).(*types.Var)
	if file == nil || file != identObject(ctx.src, receiver) || !stableVariable(ctx.src, file) || !linearEntry(ctx.src) {
		return nil, "", false
	}
	if use := unprovenFileObjectUse(ctx.src, file, call, ctx.methods, ctx.direct); use != nil {
		fact.Reason = "unproven_file_object"
		fact.Anchors = append(fact.Anchors, at(use))
		return nil, "", false
	}
	return acquisition, mode, true
}

func matchOpenedFileEntryAssign(ctx fileCloseContext, stmt ast.Stmt) (*ast.AssignStmt, *ast.CallExpr, string, bool) {
	entry, ok := stmt.(*ast.AssignStmt)
	if !ok || entry.Tok != token.DEFINE || len(entry.Lhs) != 2 || len(entry.Rhs) != 1 {
		return nil, nil, "", false
	}
	acquisition, _ := ast.Unparen(entry.Rhs[0]).(*ast.CallExpr)
	mode, ok := openFileMode(ctx.direct[acquisition].fn, ctx.methods)
	return entry, acquisition, mode, ok
}

func validateOpenedFileGuard(ctx fileCloseContext, entry *ast.AssignStmt, stmt ast.Stmt, fact *FileCloseResultFact) bool {
	fact.Reason = "unproven_file_error_guard"
	guard, ok := stmt.(*ast.IfStmt)
	if !ok || guard.Init != nil {
		return false
	}
	errVar := returningErrorGuard(ctx.src, guard)
	if errVar == nil || identObject(ctx.src, entry.Lhs[1]) != errVar {
		return false
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	return ok && returnsFileCloseError(ctx.src, ret, errVar)
}

func openFileMode(open *types.Func, methods fileCloseMethods) (string, bool) {
	if open == nil {
		return "", false
	}
	if open == methods.open {
		return "read_only", true
	}
	if open == methods.create || open == methods.createTemp {
		return "created_writable", true
	}
	return "", false
}

func classifyDirectCloseResult(src functionSource, stmt ast.Stmt, call *ast.CallExpr) (string, bool) {
	switch s := stmt.(type) {
	case *ast.ReturnStmt:
		if len(s.Results) == 1 && returnsSingleError(src) && ast.Unparen(s.Results[0]) == call {
			return "returned_directly", true
		}
	case *ast.ExprStmt:
		if ast.Unparen(s.X) == call {
			return "discarded", true
		}
	case *ast.AssignStmt:
		if isBlankCloseAssign(s, call) {
			return "discarded", true
		}
	}
	return "", false
}

func isBlankCloseAssign(s *ast.AssignStmt, call *ast.CallExpr) bool {
	id, ok := singleCloseAssignment(s)
	return ok && id.Name == "_" && s.Tok == token.ASSIGN && ast.Unparen(s.Rhs[0]) == call
}

func classifyJoinedCloseResult(ctx fileCloseContext, stmt, next ast.Stmt, call *ast.CallExpr, fact *FileCloseResultFact) {
	at := func(node ast.Node) Anchor { return exprAnchor(ctx.root, ctx.src, node) }
	assignment, guard := closeJoinStatements(stmt, next)
	if assignment == nil {
		return
	}
	id, ok := singleCloseAssignment(assignment)
	if !ok || id.Name == "_" {
		return
	}
	join, ok := ast.Unparen(assignment.Rhs[0]).(*ast.CallExpr)
	if !ok {
		return
	}
	for _, arg := range join.Args {
		if ast.Unparen(arg) != call {
			continue
		}
		fact.Anchors = append(fact.Anchors, at(join))
		if guard != nil {
			fact.Anchors = append(fact.Anchors, at(guard.Cond))
		}
		applyJoinErrorGuard(ctx, id, join, guard, fact)
		break
	}
}

func applyJoinErrorGuard(ctx fileCloseContext, id *ast.Ident, join *ast.CallExpr, guard *ast.IfStmt, fact *FileCloseResultFact) {
	if ctx.methods.join == nil || ctx.direct[join].fn != ctx.methods.join || join.Ellipsis.IsValid() || guard == nil {
		return
	}
	errVar := returningErrorGuard(ctx.src, guard)
	if errVar == nil || identObject(ctx.src, id) != errVar {
		return
	}
	ret, ok := guard.Body.List[0].(*ast.ReturnStmt)
	if !ok {
		return
	}
	fact.Anchors = append(fact.Anchors, exprAnchor(ctx.root, ctx.src, ret))
	if returnsFileCloseError(ctx.src, ret, errVar) {
		fact.Reason = ""
		fact.Result = "returned_via_errors_join"
	}
}

type fileObjectIdentCtx struct {
	src      functionSource
	file     *types.Var
	methods  fileCloseMethods
	direct   map[*ast.CallExpr]callSource
	encoders map[types.Object]bool
}

func unprovenFileObjectUse(src functionSource, file *types.Var, close *ast.CallExpr, methods fileCloseMethods, direct map[*ast.CallExpr]callSource) *ast.Ident {
	info := src.pkg.TypesInfo
	identCtx := fileObjectIdentCtx{
		src:      src,
		file:     file,
		methods:  methods,
		direct:   direct,
		encoders: make(map[types.Object]bool),
	}
	var unsupported *ast.Ident
	ast.PreorderStack(src.decl.Body, nil, func(node ast.Node, stack []ast.Node) bool {
		if unsupported != nil || node.Pos() >= close.Pos() {
			return false
		}
		id, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		object := info.Uses[id]
		if object != file && !identCtx.encoders[object] {
			return true
		}
		if allowFileObjectIdent(identCtx, id, object, stack) {
			return true
		}
		unsupported = id
		return false
	})
	return unsupported
}

func allowFileObjectIdent(ctx fileObjectIdentCtx, id *ast.Ident, object types.Object, stack []ast.Node) bool {
	call, selector := fileCloseUseCall(id, stack)
	source := ctx.direct[call]
	if source.fn == nil {
		return false
	}
	if object == ctx.file {
		return allowPrimaryFileIdent(ctx, id, call, selector, source, stack)
	}
	if selector != nil {
		return standardEncoderMethod(source, object.Type(), ctx.methods.newEncoder.Pkg()) && !scheduledEncoderCall(call, stack)
	}
	return false
}

func allowPrimaryFileIdent(ctx fileObjectIdentCtx, id *ast.Ident, call *ast.CallExpr, selector *ast.SelectorExpr, source callSource, stack []ast.Node) bool {
	if selector != nil {
		return preservesFileObject(source, ctx.methods)
	}
	if source.fn == ctx.methods.newEncoder && len(call.Args) == 1 && ast.Unparen(call.Args[0]) == id {
		if local := localFileEncoder(ctx.src, stack, call, ctx.methods.newEncoder.Pkg()); local != nil {
			ctx.encoders[local] = true
			return true
		}
	}
	return false
}

func scheduledEncoderCall(call *ast.CallExpr, stack []ast.Node) bool {
	for _, node := range stack {
		switch stmt := node.(type) {
		case *ast.GoStmt:
			return stmt.Call == call
		case *ast.DeferStmt:
			return stmt.Call == call
		}
	}
	return false
}

func localFileEncoder(src functionSource, stack []ast.Node, call *ast.CallExpr, stdJSON *types.Package) *types.Var {
	if len(stack) < 2 || stack[1].Pos() <= src.decl.Body.List[1].End() {
		return nil
	}
	stmt, ok := stack[1].(*ast.AssignStmt)
	if !ok || stmt.Tok != token.DEFINE {
		return nil
	}
	id, ok := singleCloseAssignment(stmt)
	if !ok || id.Name == "_" || ast.Unparen(stmt.Rhs[0]) != call {
		return nil
	}
	local, _ := src.pkg.TypesInfo.Defs[id].(*types.Var)
	encoder, _ := stdJSON.Scope().Lookup("Encoder").(*types.TypeName)
	if local == nil || encoder == nil || !types.Identical(local.Type(), types.NewPointer(encoder.Type())) {
		return nil
	}
	return local
}

func standardEncoderMethod(source callSource, encoder types.Type, stdJSON *types.Package) bool {
	if source.fn.Pkg() != stdJSON {
		return false
	}
	switch source.fn.Name() {
	case "SetIndent", "SetEscapeHTML", "Encode":
		method, _, _ := types.LookupFieldOrMethod(encoder, false, nil, source.fn.Name())
		return method == source.fn && methodReceiver(source, "encoding/json", "Encoder") != nil
	}
	return false
}

func fileCloseUseCall(id *ast.Ident, stack []ast.Node) (*ast.CallExpr, *ast.SelectorExpr) {
	if slices.ContainsFunc(stack, func(node ast.Node) bool {
		_, captured := node.(*ast.FuncLit)
		return captured
	}) {
		return nil, nil
	}
	var selector *ast.SelectorExpr
	for i := len(stack) - 1; i >= 0; i-- {
		switch node := stack[i].(type) {
		case *ast.ParenExpr:
			continue
		case *ast.SelectorExpr:
			if selector != nil || ast.Unparen(node.X) != id {
				return nil, nil
			}
			selector = node
		case *ast.CallExpr:
			if selector != nil && ast.Unparen(node.Fun) != selector {
				return nil, nil
			}
			return node, selector
		default:
			return nil, nil
		}
	}
	return nil, nil
}

func preservesFileObject(source callSource, methods fileCloseMethods) bool {
	switch source.fn {
	case methods.name, methods.read, methods.write, methods.close:
		return methodReceiver(source, "os", "File") != nil
	}
	return false
}

func returnsSingleError(src functionSource) bool {
	results := src.fn.Signature().Results()
	return results.Len() == 1 && types.Identical(results.At(0).Type(), types.Universe.Lookup("error").Type())
}

func returnsFileCloseError(src functionSource, ret *ast.ReturnStmt, variable *types.Var) bool {
	return returnsSingleError(src) && len(ret.Results) == 1 && identObject(src, ret.Results[0]) == variable
}

func singleCloseAssignment(stmt *ast.AssignStmt) (*ast.Ident, bool) {
	if len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 || (stmt.Tok != token.ASSIGN && stmt.Tok != token.DEFINE) {
		return nil, false
	}
	id, ok := ast.Unparen(stmt.Lhs[0]).(*ast.Ident)
	return id, ok
}

func closeJoinStatements(stmt, next ast.Stmt) (*ast.AssignStmt, *ast.IfStmt) {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		guard, _ := next.(*ast.IfStmt)
		if guard != nil && guard.Init != nil {
			guard = nil
		}
		return s, guard
	case *ast.IfStmt:
		assignment, _ := s.Init.(*ast.AssignStmt)
		return assignment, s
	default:
		return nil, nil
	}
}

package archfacts

import (
	"go/ast"
	"go/token"
	"go/types"
)

const (
	inboundDTO  = "arch.dto.inbound_transport_leak_to_core"
	outboundDTO = "arch.dto.persistence_entity_outbound_leak"
)

type scannedResult struct {
	row, failure int
	anchors      []Anchor
}

func checkedJSONDestinations(src functionSource, calls map[*ast.CallExpr]callSource) map[*ast.UnaryExpr]bool {
	out := make(map[*ast.UnaryExpr]bool)
	for _, stmt := range src.decl.Body.List {
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || checkedErrorObject(src, guard) == nil {
			continue
		}
		init, ok := checkedErrorInitializer(src, guard).(*ast.AssignStmt)
		if !ok {
			continue
		}
		expr, _ := ast.Unparen(init.Rhs[0]).(*ast.CallExpr)
		call := calls[expr]
		if call.To != "encoding/json.Unmarshal" && (call.To != "(*encoding/json.Decoder).Decode" ||
			methodReceiver(call, "encoding/json", "Decoder") == nil) {
			continue
		}
		if dest, ok := ast.Unparen(expr.Args[len(expr.Args)-1]).(*ast.UnaryExpr); ok && dest.Op == token.AND &&
			plainDTO(src.pkg.TypesInfo.TypeOf(dest.X)) {
			out[dest] = true
		}
	}
	return out
}

func plainDTO(t types.Type) bool {
	if t == nil {
		return false
	}
	switch v := t.Underlying().(type) {
	case *types.Basic:
		return v.Kind() != types.UnsafePointer
	case *types.Struct:
		// 自定义解码方法可保留目标地址。只跟踪普通值。
		if types.NewMethodSet(types.NewPointer(t)).Len() != 0 {
			return false
		}
		for field := range v.Fields() {
			if !plainDTO(field.Type()) {
				return false
			}
		}
		return true
	}
	return false
}

func scannedResults(root string, functions map[string]functionSource, calls map[*ast.CallExpr]callSource) map[*types.Func]scannedResult {
	out := make(map[*types.Func]scannedResult)
	for _, src := range orderedFunctions(functions) {
		if proof, ok := matchScannedResultFunc(root, src, calls); ok {
			out[src.fn] = proof
		}
	}
	return out
}

func matchScannedResultFunc(root string, src functionSource, calls map[*ast.CallExpr]callSource) (scannedResult, bool) {
	body := nonEmptyBodyStmts(src.decl.Body.List)
	if len(body) != 2 {
		return scannedResult{}, false
	}
	assign, ok := body[0].(*ast.AssignStmt)
	ret, returned := body[1].(*ast.ReturnStmt)
	if !ok || !returned || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || len(ret.Results) != 2 {
		return scannedResult{}, false
	}
	expr, _ := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	if !isSQLRowScanCall(calls[expr]) {
		return scannedResult{}, false
	}
	failure := identObject(src, assign.Lhs[0])
	if failure == nil || failure.Name() == "_" {
		return scannedResult{}, false
	}
	return extractScannedRowProof(scannedRowProofInput{
		root:    root,
		src:     src,
		assign:  assign,
		expr:    expr,
		ret:     ret,
		failure: failure,
		callAt:  calls[expr].At,
	})
}

func nonEmptyBodyStmts(rawBody []ast.Stmt) []ast.Stmt {
	start := 0
	for start < len(rawBody) && emptyLocalDeclaration(rawBody[start]) {
		start++
	}
	return rawBody[start:]
}

func isSQLRowScanCall(call callSource) bool {
	return call.fn != nil && call.fn.Name() == "Scan" &&
		(methodReceiver(call, "database/sql", "Row") != nil || methodReceiver(call, "database/sql", "Rows") != nil)
}

type scannedRowProofInput struct {
	root    string
	src     functionSource
	assign  *ast.AssignStmt
	expr    *ast.CallExpr
	ret     *ast.ReturnStmt
	failure types.Object
	callAt  Anchor
}

func extractScannedRowProof(in scannedRowProofInput) (scannedResult, bool) {
	for i, result := range in.ret.Results {
		row := validScannedReturnRow(in.src, in.assign, in.ret, i, in.failure)
		if row == nil {
			continue
		}
		anchors, allowed := collectScannedFieldAnchors(in.root, in.src, in.expr.Args, row, in.callAt)
		if len(anchors) > 1 && unescapedLocals(in.src, allowed)(result) == row {
			anchors = append(anchors, exprAnchor(in.root, in.src, result), exprAnchor(in.root, in.src, in.ret.Results[1-i]))
			return scannedResult{i, 1 - i, anchors}, true
		}
	}
	return scannedResult{}, false
}

func validScannedReturnRow(src functionSource, assign *ast.AssignStmt, ret *ast.ReturnStmt, i int, failure types.Object) *types.Var {
	row, _ := identObject(src, ret.Results[i]).(*types.Var)
	if row == nil || namedStruct(row.Type()) == nil || !plainDTO(row.Type()) ||
		identObject(src, ret.Results[1-i]) != failure || failure == row ||
		!types.Identical(src.fn.Signature().Results().At(i).Type(), row.Type()) ||
		!types.Identical(src.fn.Signature().Results().At(1-i).Type(), failure.Type()) ||
		row.Pos() < src.decl.Body.Pos() || row.Pos() >= assign.Pos() {
		return nil
	}
	return row
}

func collectScannedFieldAnchors(root string, src functionSource, args []ast.Expr, row *types.Var, callAt Anchor) ([]Anchor, map[*ast.UnaryExpr]bool) {
	anchors := []Anchor{callAt}
	allowed := make(map[*ast.UnaryExpr]bool)
	for _, arg := range args {
		addr, ok := ast.Unparen(arg).(*ast.UnaryExpr)
		if !ok || addr.Op != token.AND {
			continue
		}
		field, ok := ast.Unparen(addr.X).(*ast.SelectorExpr)
		if !ok || identObject(src, field.X) != row {
			continue
		}
		sel := src.pkg.TypesInfo.Selections[field]
		if sel == nil || sel.Kind() != types.FieldVal || len(sel.Index()) != 1 {
			continue
		}
		if _, ok := types.Unalias(sel.Obj().Type()).(*types.Basic); ok {
			allowed[addr] = true
			anchors = append(anchors, exprAnchor(root, src, field))
		}
	}
	return anchors, allowed
}

type dtoOriginUpdateCtx struct {
	root           string
	src            functionSource
	calls          map[*ast.CallExpr]callSource
	scanned        map[*types.Func]scannedResult
	local          func(ast.Expr) types.Object
	inbound        map[types.Object]dtoOrigin
	outbound       map[types.Object]dtoOrigin
	decoded        func(ast.Expr) dtoOrigin
	crossingResult func(ast.Expr) dtoOrigin
}

func updateDTOOrigins(ctx dtoOriginUpdateCtx, assign *ast.AssignStmt) {
	if assign.Tok != token.DEFINE && assign.Tok != token.ASSIGN {
		clear(ctx.inbound)
		clear(ctx.outbound)
		return
	}
	before, after := computeAssignedDTOOrigins(ctx, assign)
	for _, lhs := range assign.Lhs {
		if identObject(ctx.src, lhs) == nil {
			clear(ctx.inbound)
			clear(ctx.outbound)
		}
	}
	for i, lhs := range assign.Lhs {
		if variable := ctx.local(lhs); variable != nil {
			delete(ctx.inbound, variable)
			delete(ctx.outbound, variable)
			if before[i].typ != nil {
				ctx.inbound[variable] = before[i]
			}
			if after[i].typ != nil {
				ctx.outbound[variable] = after[i]
			}
		}
	}
}

func computeAssignedDTOOrigins(ctx dtoOriginUpdateCtx, assign *ast.AssignStmt) ([]dtoOrigin, []dtoOrigin) {
	before := make([]dtoOrigin, len(assign.Lhs))
	after := make([]dtoOrigin, len(assign.Lhs))
	if len(assign.Rhs) == len(assign.Lhs) {
		for i, rhs := range assign.Rhs {
			before[i], after[i] = ctx.decoded(rhs), ctx.crossingResult(rhs)
			if before[i].typ == nil {
				before[i], before[i].mapping = dtoMapping(ctx.root, ctx.src, rhs, ctx.decoded)
			}
			if after[i].typ == nil {
				after[i], after[i].mapping = dtoMapping(ctx.root, ctx.src, rhs, ctx.crossingResult)
			}
			if lhs := ctx.local(assign.Lhs[i]); lhs == nil || !types.Identical(lhs.Type(), ctx.src.pkg.TypesInfo.TypeOf(rhs)) {
				before[i], after[i] = dtoOrigin{}, dtoOrigin{}
			}
		}
		return before, after
	}
	if len(assign.Rhs) == 1 && len(assign.Lhs) == 2 {
		applyScannedCallOrigin(ctx, assign, after)
	}
	return before, after
}

func applyScannedCallOrigin(ctx dtoOriginUpdateCtx, assign *ast.AssignStmt, after []dtoOrigin) {
	expr, _ := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr)
	call := ctx.calls[expr]
	if call.fn == nil {
		return
	}
	proof, ok := ctx.scanned[call.fn.Origin()]
	if !ok {
		return
	}
	row, failure := ctx.local(assign.Lhs[proof.row]), ctx.local(assign.Lhs[proof.failure])
	if row != nil && failure != nil && failure.Name() != "_" && row != failure &&
		types.Identical(row.Type(), call.fn.Signature().Results().At(proof.row).Type()) {
		after[proof.row] = dtoOrigin{typ: namedStruct(row.Type()), call: call.Call, storage: &proof, pending: failure}
	}
}

func (g *Go) addDTOBoundary(root string, src functionSource, site callSource, arg ast.Expr, origin dtoOrigin, transfer string) {
	fact := BoundaryFact{
		Kind:            "Call",
		FrameworkOrigin: "encoding/json",
		Source:          boundaryFunction(src),
		Target:          BoundaryEntity{functionKind(site.fn), site.To, site.Package},
		Anchors:         []Anchor{site.At, exprAnchor(root, src, arg)},
	}
	switch site.Package {
	case "encoding/json":
		fact.Scope = "go-json-sql-scan-return"
		if origin.storage == nil {
			fact.Rule, fact.Reason = outboundDTO, "storage_return_provenance_unresolved"
		} else {
			fact.Anchors = append(fact.Anchors, origin.call.At)
			fact.Anchors = append(fact.Anchors, origin.storage.anchors...)
			if origin.checked != nil {
				fact.Anchors = append(fact.Anchors, *origin.checked)
			}
			if transfer == "same_type" {
				fact.Rule = outboundDTO
			}
		}
	default:
		fact.Scope = "go-json-decoded-argument"
		fact.Anchors = append(fact.Anchors, origin.call.At)
		if transfer == "" {
			fact.Rule, fact.Reason = inboundDTO, "decoded_argument_provenance_unresolved"
		} else if transfer == "same_type" {
			fact.Rule = inboundDTO
			if g.role(site.Package) != "domain" {
				fact.Reason = "domain_role_unproven"
			}
		}
	}
	if origin.mapping != nil {
		fact.Anchors = append(fact.Anchors, *origin.mapping)
	}
	g.Boundaries = append(g.Boundaries, fact)
}

func (g *Go) role(pkg string) string {
	for _, role := range g.PackageRoles {
		if role.Package == pkg {
			return role.Role
		}
	}
	return ""
}

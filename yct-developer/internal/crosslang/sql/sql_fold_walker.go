package sql

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
)

type SQLFoldWalker struct {
	Fset        *token.FileSet
	Info        *types.Info
	PkgSQL      FileSQLBindings
	OnStatic    func(node ast.Node, raw string, startLine, endLine int)
	OnSQLCall   func(call *ast.CallExpr, sqlArg ast.Expr, val string, ok bool)
	handledArgs map[ast.Node]bool
}

func (w *SQLFoldWalker) line(n ast.Node) (int, int) {
	return w.Fset.PositionFor(n.Pos(), false).Line, w.Fset.PositionFor(n.End(), false).Line
}

func (w *SQLFoldWalker) flushVar(obj types.Object, locals map[types.Object]FoldedSQLVar, anchor ast.Node) {
	if obj == nil || locals == nil {
		return
	}
	if st, ok := locals[obj]; ok && st.valid && !st.emitted {
		if w.OnStatic != nil {
			w.OnStatic(anchor, st.val, st.startLine, st.endLine)
		}
		st.emitted = true
		locals[obj] = st
	}
}

func (w *SQLFoldWalker) WalkFunc(body *ast.BlockStmt) {
	if body == nil {
		return
	}
	if blockContainsGoto(body) {
		w.scanExpr(body, nil)
		return
	}
	w.walkBlock(body, make(map[types.Object]FoldedSQLVar))
}

func (w *SQLFoldWalker) walkBlock(block *ast.BlockStmt, locals map[types.Object]FoldedSQLVar) {
	if block == nil {
		return
	}
	declaredHere := make(map[types.Object]bool)
	for _, stmt := range block.List {
		w.walkStmt(stmt, locals, declaredHere)
	}
	for obj := range declaredHere {
		w.flushVar(obj, locals, nil)
		delete(locals, obj)
	}
}

func (w *SQLFoldWalker) invalidateMutated(mutated map[types.Object]bool, locals map[types.Object]FoldedSQLVar) {
	if locals == nil {
		return
	}
	for obj := range mutated {
		w.flushVar(obj, locals, nil)
		locals[obj] = FoldedSQLVar{valid: false}
	}
}

func (w *SQLFoldWalker) walkBranchStmt(node ast.Stmt, locals map[types.Object]FoldedSQLVar, branches ...ast.Stmt) {
	mutated := make(map[types.Object]bool)
	for _, br := range branches {
		for obj := range collectMutatedObjects(br, w.Info) {
			mutated[obj] = true
		}
	}
	for _, br := range branches {
		if br != nil {
			w.walkStmt(br, cloneFoldedSQLVars(locals), make(map[types.Object]bool))
		}
	}
	w.invalidateMutated(mutated, locals)
	_ = node
}

func (w *SQLFoldWalker) walkStmt(stmt ast.Stmt, locals map[types.Object]FoldedSQLVar, declaredHere map[types.Object]bool) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		w.walkBlock(s, locals)
	case *ast.DeclStmt:
		w.walkDeclStmt(s, locals, declaredHere)
	case *ast.AssignStmt:
		w.walkAssignStmt(s, locals, declaredHere)
	case *ast.ExprStmt:
		w.scanExpr(s.X, locals)
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			w.scanExpr(res, locals)
		}
	case *ast.SendStmt:
		w.scanExpr(s.Chan, locals)
		w.scanExpr(s.Value, locals)
	case *ast.DeferStmt:
		w.scanExpr(s.Call, locals)
	case *ast.GoStmt:
		w.scanExpr(s.Call, locals)
	case *ast.IfStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, locals, declaredHere)
		}
		w.scanExpr(s.Cond, locals)
		w.walkBranchStmt(s, locals, s.Body, s.Else)
	case *ast.SwitchStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, locals, declaredHere)
		}
		w.scanExpr(s.Tag, locals)
		w.walkCaseBlock(s.Body, locals)
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, locals, declaredHere)
		}
		w.walkStmt(s.Assign, locals, declaredHere)
		w.walkCaseBlock(s.Body, locals)
	case *ast.SelectStmt:
		w.walkCaseBlock(s.Body, locals)
	case *ast.ForStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, locals, declaredHere)
		}
		mutated := collectMutatedObjects(s.Body, w.Info)
		for obj := range collectMutatedObjects(s.Post, w.Info) {
			mutated[obj] = true
		}
		w.invalidateMutated(mutated, locals)
		w.scanExpr(s.Cond, locals)
		w.walkBlock(s.Body, cloneFoldedSQLVars(locals))
	case *ast.RangeStmt:
		w.scanExpr(s.X, locals)
		mutated := collectMutatedObjects(s.Body, w.Info)
		for _, e := range []ast.Expr{s.Key, s.Value} {
			if id, ok := ast.Unparen(e).(*ast.Ident); ok && id.Name != "_" {
				if obj := identTypesObject(w.Info, id); obj != nil {
					mutated[obj] = true
				}
			}
		}
		w.invalidateMutated(mutated, locals)
		w.walkBlock(s.Body, cloneFoldedSQLVars(locals))
	case *ast.LabeledStmt:
		w.walkStmt(s.Stmt, locals, declaredHere)
	case *ast.IncDecStmt:
		w.scanExpr(s.X, locals)
	}
}

func (w *SQLFoldWalker) walkCaseBlock(body *ast.BlockStmt, locals map[types.Object]FoldedSQLVar) {
	if body == nil {
		return
	}
	mutated := collectMutatedObjects(body, w.Info)
	for _, st := range body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, e := range cc.List {
			w.scanExpr(e, locals)
		}
		branchLocals := cloneFoldedSQLVars(locals)
		branchDecl := make(map[types.Object]bool)
		for _, sub := range cc.Body {
			w.walkStmt(sub, branchLocals, branchDecl)
		}
		for obj := range branchDecl {
			w.flushVar(obj, branchLocals, nil)
		}
	}
	w.invalidateMutated(mutated, locals)
}

func (w *SQLFoldWalker) walkDeclStmt(s *ast.DeclStmt, locals map[types.Object]FoldedSQLVar, declaredHere map[types.Object]bool) {
	if s == nil {
		return
	}
	gen, ok := s.Decl.(*ast.GenDecl)
	if !ok || (gen.Tok != token.VAR && gen.Tok != token.CONST) {
		return
	}
	for _, spec := range gen.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if name == nil || name.Name == "_" {
				if i < len(vs.Values) {
					w.scanExpr(vs.Values[i], locals)
				}
				continue
			}
			obj := identTypesObject(w.Info, name)
			if obj != nil && declaredHere != nil {
				declaredHere[obj] = true
			}
			sl, el := w.line(vs)
			if i >= len(vs.Values) {
				if locals != nil && isStringTypesObject(obj) {
					locals[obj] = FoldedSQLVar{val: "", startLine: sl, endLine: el, valid: true, emitted: true}
				}
				continue
			}
			raw, okEval := EvalGoSQLStringExpr(vs.Values[i], w.Info, w.PkgSQL, locals)
			if locals != nil && okEval && isStringTypesObject(obj) {
				locals[obj] = FoldedSQLVar{val: raw, startLine: sl, endLine: el, valid: true}
			} else {
				w.scanExpr(vs.Values[i], locals)
				if obj != nil && locals != nil {
					locals[obj] = FoldedSQLVar{valid: false}
				}
			}
		}
	}
}

func (w *SQLFoldWalker) walkAssignStmt(as *ast.AssignStmt, locals map[types.Object]FoldedSQLVar, declaredHere map[types.Object]bool) {
	if as == nil {
		return
	}
	if len(as.Lhs) == 1 && len(as.Rhs) == 1 {
		lhsID, isID := ast.Unparen(as.Lhs[0]).(*ast.Ident)
		obj := identTypesObject(w.Info, lhsID)
		if isID && lhsID.Name != "_" && isStringTypesObject(obj) {
			rhsVal, rhsOK := EvalGoSQLStringExpr(as.Rhs[0], w.Info, w.PkgSQL, locals)
			sl, el := w.line(as)
			if as.Tok == token.ADD_ASSIGN {
				prev, hasPrev := locals[obj]
				if locals != nil && rhsOK && hasPrev && prev.valid {
					if prev.startLine != 0 {
						sl = prev.startLine
					}
					locals[obj] = FoldedSQLVar{val: prev.val + rhsVal, startLine: sl, endLine: el, valid: true}
					return
				}
				if !rhsOK || locals == nil {
					w.scanExpr(as.Rhs[0], locals)
				}
				w.flushVar(obj, locals, lhsID)
				if locals != nil {
					locals[obj] = FoldedSQLVar{valid: false}
				}
				return
			}
			if as.Tok == token.DEFINE && declaredHere != nil && w.Info != nil && w.Info.Defs[lhsID] != nil {
				declaredHere[obj] = true
			}
			if locals != nil && rhsOK {
				if as.Tok == token.ASSIGN {
					w.flushVar(obj, locals, lhsID)
				}
				locals[obj] = FoldedSQLVar{val: rhsVal, startLine: sl, endLine: el, valid: true}
				return
			}
			w.scanExpr(as.Rhs[0], locals)
			w.flushVar(obj, locals, lhsID)
			if locals != nil {
				locals[obj] = FoldedSQLVar{valid: false}
			}
			return
		}
	}
	for _, rhs := range as.Rhs {
		w.scanExpr(rhs, locals)
	}
	for _, lhs := range as.Lhs {
		if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name != "_" {
			if obj := identTypesObject(w.Info, id); obj != nil {
				if as.Tok == token.DEFINE && declaredHere != nil && w.Info != nil && w.Info.Defs[id] != nil {
					declaredHere[obj] = true
				}
				w.flushVar(obj, locals, id)
				if locals != nil {
					locals[obj] = FoldedSQLVar{valid: false}
				}
			}
		}
	}
}

func (w *SQLFoldWalker) scanExpr(expr ast.Node, locals map[types.Object]FoldedSQLVar) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if w.handledArgs != nil && w.handledArgs[n] {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			mutated := collectMutatedObjects(x.Body, w.Info)
			w.invalidateMutated(mutated, locals)
			w.walkBlock(x.Body, cloneFoldedSQLVars(locals))
			return false
		case *ast.CallExpr:
			if w.OnSQLCall != nil && isPipelineSQLCall(x) {
				if sqlArg, ok := SQLCallQueryArg(x, w.Info); ok {
					val, valOK := EvalGoSQLStringExpr(sqlArg, w.Info, w.PkgSQL, locals)
					w.OnSQLCall(x, sqlArg, val, valOK)
					if valOK {
						if w.handledArgs == nil {
							w.handledArgs = make(map[ast.Node]bool)
						}
						w.handledArgs[sqlArg] = true
						if id, okID := ast.Unparen(sqlArg).(*ast.Ident); okID {
							if obj := identTypesObject(w.Info, id); obj != nil && locals != nil {
								if st, okSt := locals[obj]; okSt && st.valid {
									st.emitted = true
									locals[obj] = st
								}
							}
						}
					}
				}
			}
			return true
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				if raw, ok := EvalGoSQLStringExpr(x, w.Info, w.PkgSQL, locals); ok {
					if w.OnStatic != nil {
						sl, el := w.line(x)
						w.OnStatic(x, raw, sl, el)
					}
					return false
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && w.OnStatic != nil {
				if raw, err := strconv.Unquote(x.Value); err == nil {
					sl, el := w.line(x)
					w.OnStatic(x, raw, sl, el)
				}
			}
		case *ast.Ident:
			if obj := identTypesObject(w.Info, x); obj != nil && locals != nil {
				if st, ok := locals[obj]; ok && st.valid {
					if w.OnStatic != nil && !st.emitted {
						w.OnStatic(x, st.val, st.startLine, st.endLine)
					}
					st.emitted = true
					locals[obj] = st
				}
			}
		}
		return true
	})
}

// InspectGoSQLStrings visits each maximal literal/const/linear-var SQL string expression once.
// Dynamic parts leave static children to keep their own evidence spans.
func InspectGoSQLStrings(fset *token.FileSet, node ast.Node, info *types.Info, pkgSQL FileSQLBindings, fn func(raw string, startLine, endLine int)) {
	w := &SQLFoldWalker{
		Fset:   fset,
		Info:   info,
		PkgSQL: pkgSQL,
		OnStatic: func(_ ast.Node, raw string, startLine, endLine int) {
			fn(raw, startLine, endLine)
		},
	}
	inspectDecl := func(d ast.Decl) {
		switch decl := d.(type) {
		case *ast.FuncDecl:
			w.WalkFunc(decl.Body)
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						w.scanExpr(val, nil)
					}
				}
			}
		}
	}
	switch n := node.(type) {
	case nil:
		return
	case *ast.File:
		for _, decl := range n.Decls {
			inspectDecl(decl)
		}
	case ast.Decl:
		inspectDecl(n)
	case ast.Expr:
		w.scanExpr(n, nil)
	}
}

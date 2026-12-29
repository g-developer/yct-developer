package sql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// TableOwnershipIndex contains physical-table writers, not inferred schema owners.
type TableOwnershipIndex struct {
	WritersByTable map[string]map[string]bool
	RepoModules    map[string]bool
	RepoScoped     bool
	// 复用本次扫描已解析的包和接收者，单文件观察不再额外遍历仓库。
	packageReceivers map[string]map[string]bool
	writeIndexInEdit func(start, end int) *TableOwnershipIndex
}

// LimitWritesToEdit resolves repository ownership only for SQL touched by the candidate edit.
func (idx *TableOwnershipIndex) LimitWritesToEdit(touched func(start, end int) bool, repository func() *TableOwnershipIndex) {
	idx.writeIndexInEdit = func(start, end int) *TableOwnershipIndex {
		if !touched(start, end) {
			return nil
		}
		return repository()
	}
}

type SQLTableAccess struct {
	Verb, Schema, Table string
	Write               bool
}

func SQLTableAccesses(raw string) []SQLTableAccess {
	matches := protocol.GoForeignSQLTableRe.FindAllStringSubmatch(raw, -1)
	accesses := make([]SQLTableAccess, 0, len(matches))
	for _, m := range matches {
		verb := strings.ToUpper(strings.Join(strings.Fields(m[1]), " "))
		isWrite := verb == "INSERT INTO" || verb == "UPDATE" || verb == "DELETE FROM"
		accesses = append(accesses, SQLTableAccess{verb, strings.ToLower(m[2]), strings.ToLower(m[3]), isWrite})
	}
	return accesses
}

func ownershipSourceEligible(c *analyzer.RepoFileClassifier, rel string, src []byte) bool {
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return false
	}
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if c.ShouldSkipWalkDirForSource(filepath.ToSlash(dir)) {
			return false
		}
	}
	return c.ClassifyFile(rel, src).Classification == analyzer.FileClassFirstParty
}

type FoldedSQLVar struct {
	val       string
	startLine int
	endLine   int
	valid     bool
	emitted   bool
}

type FileSQLBindings struct {
	ByObj  map[types.Object]FoldedSQLVar
	ByName map[string]FoldedSQLVar
}

func identTypesObject(info *types.Info, id *ast.Ident) types.Object {
	if info == nil || id == nil {
		return nil
	}
	if obj := info.Defs[id]; obj != nil {
		return obj
	}
	return info.Uses[id]
}

func isStringTypesType(t types.Type) bool {
	if t == nil {
		return false
	}
	basic, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

func isStringTypesObject(obj types.Object) bool {
	return obj != nil && isStringTypesType(obj.Type())
}

func isContextTypesType(t types.Type) bool {
	if t == nil {
		return false
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "context" && obj.Name() == "Context"
}

func sqlCallHasContextArg(call *ast.CallExpr, info *types.Info) bool {
	if call == nil || len(call.Args) == 0 {
		return false
	}
	if info != nil {
		if isContextTypesType(info.TypeOf(call.Args[0])) {
			return true
		}
		if funType := info.TypeOf(call.Fun); funType != nil {
			if sig, ok := types.Unalias(funType).(*types.Signature); ok && sig != nil && sig.Params().Len() > 0 {
				if isContextTypesType(sig.Params().At(0).Type()) {
					return true
				}
			}
		}
	}
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		return strings.HasSuffix(sel.Sel.Name, "Context")
	}
	return false
}

func SQLCallQueryArg(call *ast.CallExpr, info *types.Info) (ast.Expr, bool) {
	if call == nil || len(call.Args) == 0 {
		return nil, false
	}
	if sqlCallHasContextArg(call, info) {
		if len(call.Args) < 2 {
			return nil, false
		}
		return call.Args[1], true
	}
	return call.Args[0], true
}

func isPipelineSQLMethodName(name string) bool {
	switch name {
	case "Exec", "ExecContext", "Query", "QueryContext", "QueryRow", "QueryRowContext":
		return true
	}
	return false
}

func isPipelineSQLCall(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && isPipelineSQLMethodName(sel.Sel.Name)
}

func CollectGoFileSQLBindings(pf *ast.File, info *types.Info, fset *token.FileSet) FileSQLBindings {
	bindings := FileSQLBindings{
		ByObj:  make(map[types.Object]FoldedSQLVar),
		ByName: make(map[string]FoldedSQLVar),
	}
	if pf == nil {
		return bindings
	}
	for _, decl := range pf.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name == nil || name.Name == "_" || i >= len(vs.Values) {
					continue
				}
				raw, okEval := EvalGoSQLStringExpr(vs.Values[i], info, bindings, nil)
				if !okEval {
					continue
				}
				entry := FoldedSQLVar{
					val:       raw,
					startLine: fset.PositionFor(vs.Pos(), false).Line,
					endLine:   fset.PositionFor(vs.End(), false).Line,
					valid:     true,
				}
				if obj := identTypesObject(info, name); obj != nil {
					bindings.ByObj[obj] = entry
				} else if info == nil {
					bindings.ByName[name.Name] = entry
				}
			}
		}
	}
	return bindings
}

func EvalGoSQLStringExpr(expr ast.Expr, info *types.Info, pkg FileSQLBindings, locals map[types.Object]FoldedSQLVar) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch x := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		raw, err := strconv.Unquote(x.Value)
		return raw, err == nil
	case *ast.Ident:
		if info != nil {
			obj := identTypesObject(info, x)
			if obj == nil {
				return "", false
			}
			if locals != nil {
				if st, ok := locals[obj]; ok {
					return st.val, st.valid
				}
			}
			if st, ok := pkg.ByObj[obj]; ok {
				return st.val, st.valid
			}
			return "", false
		}
		if x.Obj == nil || x.Obj.Kind == ast.Con {
			st, ok := pkg.ByName[x.Name]
			return st.val, ok && st.valid
		}
		return "", false
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		left, okL := EvalGoSQLStringExpr(x.X, info, pkg, locals)
		right, okR := EvalGoSQLStringExpr(x.Y, info, pkg, locals)
		if okL && okR {
			return left + right, true
		}
	}
	return "", false
}

func cloneFoldedSQLVars(src map[types.Object]FoldedSQLVar) map[types.Object]FoldedSQLVar {
	dst := make(map[types.Object]FoldedSQLVar, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func collectMutatedObjects(node ast.Node, info *types.Info) map[types.Object]bool {
	mutated := make(map[types.Object]bool)
	if node == nil || info == nil {
		return mutated
	}
	ast.Inspect(node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				id, ok := ast.Unparen(lhs).(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				if x.Tok == token.DEFINE {
					if obj := info.Uses[id]; obj != nil {
						mutated[obj] = true
					}
					continue
				}
				if obj := identTypesObject(info, id); obj != nil {
					mutated[obj] = true
				}
			}
		case *ast.IncDecStmt:
			if id, ok := ast.Unparen(x.X).(*ast.Ident); ok && id.Name != "_" {
				if obj := identTypesObject(info, id); obj != nil {
					mutated[obj] = true
				}
			}
		}
		return true
	})
	return mutated
}

func blockContainsGoto(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if br, ok := n.(*ast.BranchStmt); ok && br.Tok == token.GOTO {
			found = true
			return false
		}
		return true
	})
	return found
}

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

// inspectGoSQLStrings visits each maximal literal/const/linear-var SQL string expression once.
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

func recordFileTableWriters(idx *TableOwnershipIndex, pf *ast.File, mod string, fset *token.FileSet, info *types.Info) {
	pkgSQL := CollectGoFileSQLBindings(pf, info, fset)
	InspectGoSQLStrings(fset, pf, info, pkgSQL, func(raw string, _, _ int) {
		for _, access := range SQLTableAccesses(raw) {
			if !access.Write {
				continue
			}
			key := access.Schema + "." + access.Table
			if idx.WritersByTable[key] == nil {
				idx.WritersByTable[key] = map[string]bool{}
			}
			idx.WritersByTable[key][mod] = true
		}
	})
}

func indexGoFileOwnership(idx *TableOwnershipIndex, c *analyzer.RepoFileClassifier, file protocol.WorkspaceSourceFile) {
	rel := filepath.ToSlash(filepath.Clean(file.RelPath))
	if !ownershipSourceEligible(c, rel, file.Content) {
		return
	}
	mod := protocol.ExtractFeatureDomainName(rel)
	if mod != "" {
		idx.RepoModules[mod] = true
		idx.RepoModules[protocol.NormalizeSQLSchemaDomain(mod)] = true
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, rel, file.Content, 0)
	if err != nil {
		idx.RepoScoped = false
		return
	}
	dir := filepath.ToSlash(filepath.Dir(rel))
	if idx.packageReceivers[dir] == nil {
		idx.packageReceivers[dir] = map[string]bool{}
	}
	for _, decl := range pf.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv != nil && len(fn.Recv.List) > 0 {
			idx.packageReceivers[dir][protocol.GoExprIdent(fn.Recv.List[0].Type)] = true
		}
	}
	// 无归属源码仍校验语法，但不参与业务模块写者统计。
	if mod != "" {
		info := protocol.CheckGoFileTypes(fset, pf)
		recordFileTableWriters(idx, pf, mod, fset, info)
	}
}

// BuildTableOwnershipIndexFromFiles uses only the supplied complete source inventory.
// Callers must clear RepoScoped when discovery or byte coverage was incomplete.
func BuildTableOwnershipIndexFromFiles(files []protocol.WorkspaceSourceFile) *TableOwnershipIndex {
	idx := &TableOwnershipIndex{
		WritersByTable:   map[string]map[string]bool{},
		RepoModules:      map[string]bool{},
		RepoScoped:       true,
		packageReceivers: make(map[string]map[string]bool),
	}
	c := analyzer.NewRepoFileClassifier("", policy.RuntimeConfig{})
	for _, file := range files {
		indexGoFileOwnership(idx, c, file)
	}
	return idx
}

func resolveOwnershipRootDir(root string) (string, *analyzer.RepoFileClassifier, bool) {
	if root == "" {
		return "", nil, false
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", nil, false
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", nil, false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", nil, false
	}
	pol, _, err := policy.LoadEffective(abs)
	if err != nil {
		return "", nil, false
	}
	return abs, analyzer.NewRepoFileClassifier(abs, pol.Runtime), true
}

type ownershipWalkState struct {
	abs      string
	c        *analyzer.RepoFileClassifier
	overlay  map[string][]byte
	deletes  map[string]bool
	files    []protocol.WorkspaceSourceFile
	complete bool
}

func (st *ownershipWalkState) visitEntry(full string, d fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		st.complete = false
		return nil
	}
	rel, err := filepath.Rel(st.abs, full)
	if err != nil {
		st.complete = false
		return nil
	}
	rel = filepath.ToSlash(rel)
	if d.IsDir() {
		if st.c.ShouldSkipWalkDirForSource(rel) {
			return filepath.SkipDir
		}
		return nil
	}
	// Symlinks and special files provide no ownership evidence.
	if !d.Type().IsRegular() || st.deletes[rel] || !ownershipSourceEligible(st.c, rel, nil) {
		return nil
	}
	if _, replaced := st.overlay[rel]; replaced {
		return nil
	}
	_, raw, err := protocol.ReadWorkspaceFile(st.abs, rel)
	if err != nil {
		st.complete = false
		return nil
	}
	if ownershipSourceEligible(st.c, rel, raw) {
		st.files = append(st.files, protocol.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: raw})
	}
	return nil
}

// BuildTableOwnershipIndexFromRoot reads regular first-party production sources inside root.
func BuildTableOwnershipIndexFromRoot(root string) *TableOwnershipIndex {
	return BuildTableOwnershipIndexFromOverlay(root, nil, nil)
}

// BuildTableOwnershipIndexFromOverlay indexes the final candidate, without reading
// superseded disk files or treating paths deleted by the patch as writers.
func BuildTableOwnershipIndexFromOverlay(root string, overlay map[string][]byte, deletes map[string]bool) *TableOwnershipIndex {
	abs, c, ok := resolveOwnershipRootDir(root)
	if !ok {
		idx := BuildTableOwnershipIndexFromFiles(nil)
		idx.RepoScoped = false
		return idx
	}
	st := &ownershipWalkState{abs: abs, c: c, overlay: overlay, deletes: deletes, complete: true}
	err := filepath.WalkDir(abs, st.visitEntry)
	for rel, raw := range overlay {
		if !deletes[rel] && ownershipSourceEligible(c, rel, raw) {
			st.files = append(st.files, protocol.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: raw})
		}
	}
	idx := BuildTableOwnershipIndexFromFiles(st.files)
	idx.RepoScoped = idx.RepoScoped && st.complete && err == nil
	return idx
}

func IsSharedOutboxTable(table string) bool {
	for _, name := range []string{"outbox", "outbox_events", "outbox_messages"} {
		if table == name || strings.HasSuffix(table, "_"+name) {
			return true
		}
	}
	return false
}

func sqlNameRoot(name string) string {
	name = protocol.NormalizeSQLSchemaDomain(name)
	if i := strings.IndexByte(name, '_'); i >= 0 {
		name = name[:i]
	}
	for _, suffix := range []string{"gateway", "service", "worker", "module", "gw"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

func defaultSQLDecision(write bool) (string, string, string) {
	if write {
		return "audit_required", "high", ""
	}
	return "advisory", "medium", ""
}

func sortedOtherWriters(writers map[string]bool, mod string) []string {
	var others []string
	for writer := range writers {
		if writer != mod {
			others = append(others, writer)
		}
	}
	sort.Strings(others)
	return others
}

func formatOtherWritersSuffix(write bool, others []string) string {
	if write {
		return "; other writing modules: " + strings.Join(others, ", ")
	}
	return "; writing modules: " + strings.Join(others, ", ")
}

func (idx *TableOwnershipIndex) SQLDecision(mod string, a SQLTableAccess) (string, string, string) {
	if idx == nil {
		return defaultSQLDecision(a.Write)
	}
	writers := idx.WritersByTable[a.Schema+"."+a.Table]
	if others := sortedOtherWriters(writers, mod); len(others) > 0 {
		sev, conf, _ := defaultSQLDecision(a.Write)
		return sev, conf, formatOtherWritersSuffix(a.Write, others)
	}
	if !idx.RepoScoped {
		return defaultSQLDecision(a.Write)
	}
	if !a.Write && writers[mod] {
		return "", "", ""
	}
	schemaMod := protocol.NormalizeSQLSchemaDomain(a.Schema)
	if idx.RepoModules[schemaMod] && (!a.Write || sqlNameRoot(mod) != sqlNameRoot(a.Table)) {
		return "advisory", "medium", "; physical schema matches repository module " + strconv.Quote(schemaMod) + "; verify logical ownership"
	}
	return "", "", ""
}

// HasPackageReceiver reports whether dir declared receiver name during repo indexing.
func (idx *TableOwnershipIndex) HasPackageReceiver(dir, name string) bool {
	if idx == nil {
		return false
	}
	return idx.packageReceivers[dir][name]
}

// PackageReceiversMap exposes indexed per-directory receiver sets.
func (idx *TableOwnershipIndex) PackageReceiversMap() map[string]map[string]bool {
	if idx == nil {
		return nil
	}
	return idx.packageReceivers
}

// ResolveWriteIndexInEdit runs the scoped edit-boundary resolver when configured.
func (idx *TableOwnershipIndex) ResolveWriteIndexInEdit(start, end int) *TableOwnershipIndex {
	if idx != nil && idx.writeIndexInEdit != nil {
		return idx.writeIndexInEdit(start, end)
	}
	return idx
}

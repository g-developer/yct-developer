package analyzer

import (
	"go/ast"
	"go/token"
	"reflect"
	"sort"
	"strings"
	"sync"
)

func isSmallConstSliceLit(e ast.Expr) bool {
	if e == nil {
		return false
	}
	if p, ok := e.(*ast.ParenExpr); ok {
		e = p.X
	}
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	_, isArr := cl.Type.(*ast.ArrayType)
	return isArr && len(cl.Elts) <= 4
}

func collectPackageSmallConstSlices(files []*ast.File) map[string]bool {
	out := make(map[string]bool)
	for _, f := range files {
		collectFileSmallConstSlices(f, out)
	}
	return out
}

func collectFileSmallConstSlices(f *ast.File, out map[string]bool) {
	if f == nil {
		return
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		collectVarSpecSmallConstSlices(gd, out)
	}
}

func collectVarSpecSmallConstSlices(gd *ast.GenDecl, out map[string]bool) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, rhs := range vs.Values {
			if i < len(vs.Names) && vs.Names[i] != nil && vs.Names[i].Name != "_" && isSmallConstSliceLit(rhs) {
				out[vs.Names[i].Name] = true
			}
		}
	}
}

func isSmallConstRangeExpr(e ast.Expr, smallConstSlices map[string]bool) bool {
	if e == nil {
		return false
	}
	if isSmallConstSliceLit(e) {
		return true
	}
	id, ok := e.(*ast.Ident)
	return ok && smallConstSlices != nil && smallConstSlices[id.Name]
}

func isBatchResultsCall(callee string, argCount int, batchResultVars map[string]bool) bool {
	if argCount != 0 {
		return false
	}
	dot := strings.LastIndex(callee, ".")
	if dot <= 0 {
		return false
	}
	method := callee[dot+1:]
	if method != "Exec" && method != "Query" && method != "QueryRow" {
		return false
	}
	recv := callee[:dot]
	if batchResultVars != nil && batchResultVars[recv] {
		return true
	}
	lowRecv := strings.ToLower(recv)
	return lowRecv == "br" || strings.Contains(lowRecv, "batch") || strings.Contains(lowRecv, "sendbatch")
}

func sqlCallLooksLikeWrite(callee string, args []ast.Expr) bool {
	if strings.HasSuffix(callee, ".Exec") || strings.HasSuffix(callee, ".ExecContext") {
		return true
	}
	for _, a := range args {
		if bl, ok := a.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			norm := normalizeSQLText(unquoteGoStringLit(bl.Value))
			if containsAnySub(norm, "insert ", "update ", "delete ", "create ", "alter ", "drop ", "truncate ", "merge ") {
				return true
			}
		}
	}
	return false
}

func isErrorIdentName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return low == "err" || strings.HasSuffix(low, "err") || strings.HasPrefix(low, "err_")
}

func resourceArgIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return resourceArgIdentName(x.X)
	case *ast.Ident:
		if x.Name != "" && x.Name != "_" && x.Name != "nil" {
			return x.Name
		}
	case *ast.SelectorExpr:
		return bodySelectorBaseIdent(x)
	}
	return ""
}

func bodySelectorBaseIdent(x *ast.SelectorExpr) string {
	if x.Sel == nil || x.Sel.Name != "Body" {
		return ""
	}
	cur := ast.Unparen(x.X)
	for {
		sel, ok := cur.(*ast.SelectorExpr)
		if !ok {
			break
		}
		cur = ast.Unparen(sel.X)
	}
	if id, ok := cur.(*ast.Ident); ok && id.Name != "" && id.Name != "_" {
		return id.Name
	}
	return ""
}

var wrapperConstructorExactCallees = map[string]bool{
	"io.NopCloser": true, "io.LimitReader": true, "io.TeeReader": true, "io.MultiReader": true,
	"bufio.NewReader": true, "bufio.NewReaderSize": true, "bufio.NewScanner": true,
	"gzip.NewReader": true, "zlib.NewReader": true, "json.NewDecoder": true, "csv.NewReader": true,
}

func isWrapperConstructorCallee(callee string) bool {
	if callee == "" {
		return false
	}
	if wrapperConstructorExactCallees[callee] {
		return true
	}
	base := callee
	if dot := strings.LastIndex(callee, "."); dot >= 0 {
		base = callee[dot+1:]
	}
	return strings.HasPrefix(base, "New") || strings.HasPrefix(base, "Wrap") || strings.HasPrefix(base, "wrap")
}

type ownershipTransferCtx struct {
	helpers *pkgHelperFacts
	add     func(string)
	walk    func(ast.Expr)
}

var getOwnershipTransferHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Expr, *ownershipTransferCtx) {
	return map[reflect.Type]func(ast.Expr, *ownershipTransferCtx){
		reflect.TypeOf((*ast.Ident)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.add(cur.(*ast.Ident).Name)
		},
		reflect.TypeOf((*ast.ParenExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.ParenExpr).X)
		},
		reflect.TypeOf((*ast.UnaryExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			if x := cur.(*ast.UnaryExpr); x.Op == token.AND {
				ctx.walk(x.X)
			}
		},
		reflect.TypeOf((*ast.StarExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.StarExpr).X)
		},
		reflect.TypeOf((*ast.SelectorExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			if id, ok := cur.(*ast.SelectorExpr).X.(*ast.Ident); ok {
				ctx.add(id.Name)
			}
		},
		reflect.TypeOf((*ast.TypeAssertExpr)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ctx.walk(cur.(*ast.TypeAssertExpr).X)
		},
		reflect.TypeOf((*ast.CompositeLit)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			for _, elt := range cur.(*ast.CompositeLit).Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					ctx.walk(kv.Value)
				} else {
					ctx.walk(elt)
				}
			}
		},
		reflect.TypeOf((*ast.FuncLit)(nil)): func(cur ast.Expr, ctx *ownershipTransferCtx) {
			ast.Inspect(cur.(*ast.FuncLit).Body, func(sub ast.Node) bool {
				if id, ok := sub.(*ast.Ident); ok {
					ctx.add(id.Name)
				}
				return true
			})
		},
		reflect.TypeOf((*ast.CallExpr)(nil)): walkCallOwnershipTransfer,
	}
})

func walkCallOwnershipTransfer(cur ast.Expr, ctx *ownershipTransferCtx) {
	x, ok := cur.(*ast.CallExpr)
	if !ok {
		return
	}
	callee := exprName(x.Fun)
	if isWrapperConstructorCallee(callee) {
		for _, arg := range x.Args {
			ctx.walk(arg)
		}
		return
	}
	if ctx.helpers != nil && len(ctx.helpers.transfersParam) > 0 {
		for idx, arg := range x.Args {
			if calleeMatchesHelperParam(callee, idx, ctx.helpers.transfersParam) {
				ctx.walk(arg)
			}
		}
	}
}

// collectOwnershipTransferIdents extracts resource variable names whose ownership is genuinely
// aliased or transferred by expression e (direct ref, composite wrapper, closure, or transfer helper),
// avoiding false propagation through arbitrary non-wrapping function calls or error variables.
func collectOwnershipTransferIdents(e ast.Expr, helpers *pkgHelperFacts) []string {
	if e == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	handlers := getOwnershipTransferHandlers()
	ctx := &ownershipTransferCtx{
		helpers: helpers,
		add: func(nm string) {
			if nm == "" || nm == "_" || nm == "nil" || seen[nm] {
				return
			}
			seen[nm] = true
			out = append(out, nm)
		},
	}
	ctx.walk = func(cur ast.Expr) {
		if cur == nil {
			return
		}
		if h := handlers[reflect.TypeOf(cur)]; h != nil {
			h(cur, ctx)
		}
	}
	ctx.walk(e)
	return out
}

type refSymbolWalker struct {
	seen         map[string]bool
	exprHandlers map[reflect.Type]func(ast.Expr, *refSymbolWalker)
	stmtHandlers map[reflect.Type]func(ast.Stmt, *refSymbolWalker)
}

func (w *refSymbolWalker) add(sym string) {
	sym = strings.TrimSpace(strings.TrimPrefix(sym, "*"))
	if sym == "" || sym == "_" || sym == "nil" || sym == "true" || sym == "false" {
		return
	}
	w.seen[sym] = true
}

func (w *refSymbolWalker) walkExpr(e ast.Expr) {
	if e != nil {
		if h := w.exprHandlers[reflect.TypeOf(e)]; h != nil {
			h(e, w)
		}
	}
}

func (w *refSymbolWalker) walkStmt(st ast.Stmt) {
	if st != nil {
		if h := w.stmtHandlers[reflect.TypeOf(st)]; h != nil {
			h(st, w)
		}
	}
}

func (w *refSymbolWalker) walkFieldListTypes(fl *ast.FieldList) {
	if fl == nil {
		return
	}
	for _, fld := range fl.List {
		w.walkExpr(fld.Type)
	}
}

var getRefSymbolExprHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Expr, *refSymbolWalker) {
	return map[reflect.Type]func(ast.Expr, *refSymbolWalker){
		reflect.TypeOf((*ast.Ident)(nil)): func(e ast.Expr, w *refSymbolWalker) { w.add(e.(*ast.Ident).Name) },
		reflect.TypeOf((*ast.SelectorExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.SelectorExpr)
			if full := exprName(x); full != "" {
				w.add(full)
			}
			if x.Sel != nil && x.Sel.Name != "" {
				w.add(x.Sel.Name)
			}
			w.walkExpr(x.X)
		},
		reflect.TypeOf((*ast.CallExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.CallExpr)
			w.walkExpr(x.Fun)
			for _, a := range x.Args {
				w.walkExpr(a)
			}
		},
		reflect.TypeOf((*ast.CompositeLit)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.CompositeLit)
			w.walkExpr(x.Type)
			for _, elt := range x.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					w.walkExpr(kv.Value)
				} else {
					w.walkExpr(elt)
				}
			}
		},
		reflect.TypeOf((*ast.FuncLit)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.FuncLit)
			if x.Type != nil {
				w.walkFieldListTypes(x.Type.Params)
				w.walkFieldListTypes(x.Type.Results)
			}
			w.walkStmt(x.Body)
		},
		reflect.TypeOf((*ast.FuncType)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.FuncType)
			w.walkFieldListTypes(x.TypeParams)
			w.walkFieldListTypes(x.Params)
			w.walkFieldListTypes(x.Results)
		},
		reflect.TypeOf((*ast.StructType)(nil)):    func(e ast.Expr, w *refSymbolWalker) { w.walkFieldListTypes(e.(*ast.StructType).Fields) },
		reflect.TypeOf((*ast.InterfaceType)(nil)): func(e ast.Expr, w *refSymbolWalker) { w.walkFieldListTypes(e.(*ast.InterfaceType).Methods) },
		reflect.TypeOf((*ast.ArrayType)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.ArrayType)
			w.walkExpr(x.Len)
			w.walkExpr(x.Elt)
		},
		reflect.TypeOf((*ast.MapType)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.MapType)
			w.walkExpr(x.Key)
			w.walkExpr(x.Value)
		},
		reflect.TypeOf((*ast.ChanType)(nil)):  func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.ChanType).Value) },
		reflect.TypeOf((*ast.StarExpr)(nil)):  func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.StarExpr).X) },
		reflect.TypeOf((*ast.UnaryExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.UnaryExpr).X) },
		reflect.TypeOf((*ast.BinaryExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.BinaryExpr)
			w.walkExpr(x.X)
			w.walkExpr(x.Y)
		},
		reflect.TypeOf((*ast.ParenExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.ParenExpr).X) },
		reflect.TypeOf((*ast.IndexExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.IndexExpr)
			w.walkExpr(x.X)
			w.walkExpr(x.Index)
		},
		reflect.TypeOf((*ast.IndexListExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.IndexListExpr)
			w.walkExpr(x.X)
			for _, idx := range x.Indices {
				w.walkExpr(idx)
			}
		},
		reflect.TypeOf((*ast.SliceExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.SliceExpr)
			w.walkExpr(x.X)
			w.walkExpr(x.Low)
			w.walkExpr(x.High)
			w.walkExpr(x.Max)
		},
		reflect.TypeOf((*ast.TypeAssertExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) {
			x := e.(*ast.TypeAssertExpr)
			w.walkExpr(x.X)
			w.walkExpr(x.Type)
		},
		reflect.TypeOf((*ast.Ellipsis)(nil)):     func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.Ellipsis).Elt) },
		reflect.TypeOf((*ast.KeyValueExpr)(nil)): func(e ast.Expr, w *refSymbolWalker) { w.walkExpr(e.(*ast.KeyValueExpr).Value) },
	}
})

func walkRefSymbolSpec(spec ast.Spec, w *refSymbolWalker) {
	switch sp := spec.(type) {
	case *ast.ValueSpec:
		w.walkExpr(sp.Type)
		for _, val := range sp.Values {
			w.walkExpr(val)
		}
	case *ast.TypeSpec:
		w.walkFieldListTypes(sp.TypeParams)
		w.walkExpr(sp.Type)
	}
}

var getRefSymbolStmtHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Stmt, *refSymbolWalker) {
	return map[reflect.Type]func(ast.Stmt, *refSymbolWalker){
		reflect.TypeOf((*ast.BlockStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			for _, item := range st.(*ast.BlockStmt).List {
				w.walkStmt(item)
			}
		},
		reflect.TypeOf((*ast.ExprStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) { w.walkExpr(st.(*ast.ExprStmt).X) },
		reflect.TypeOf((*ast.AssignStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.AssignStmt)
			for _, lhs := range s.Lhs {
				if _, isBare := lhs.(*ast.Ident); !isBare {
					w.walkExpr(lhs)
				}
			}
			for _, rhs := range s.Rhs {
				w.walkExpr(rhs)
			}
		},
		reflect.TypeOf((*ast.DeclStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			if gd, ok := st.(*ast.DeclStmt).Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					walkRefSymbolSpec(spec, w)
				}
			}
		},
		reflect.TypeOf((*ast.ReturnStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			for _, r := range st.(*ast.ReturnStmt).Results {
				w.walkExpr(r)
			}
		},
		reflect.TypeOf((*ast.DeferStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) { w.walkExpr(st.(*ast.DeferStmt).Call) },
		reflect.TypeOf((*ast.GoStmt)(nil)):    func(st ast.Stmt, w *refSymbolWalker) { w.walkExpr(st.(*ast.GoStmt).Call) },
		reflect.TypeOf((*ast.SendStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.SendStmt)
			w.walkExpr(s.Chan)
			w.walkExpr(s.Value)
		},
		reflect.TypeOf((*ast.IncDecStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) { w.walkExpr(st.(*ast.IncDecStmt).X) },
		reflect.TypeOf((*ast.IfStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.IfStmt)
			w.walkStmt(s.Init)
			w.walkExpr(s.Cond)
			w.walkStmt(s.Body)
			w.walkStmt(s.Else)
		},
		reflect.TypeOf((*ast.ForStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.ForStmt)
			w.walkStmt(s.Init)
			w.walkExpr(s.Cond)
			w.walkStmt(s.Post)
			w.walkStmt(s.Body)
		},
		reflect.TypeOf((*ast.RangeStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.RangeStmt)
			w.walkExpr(s.X)
			w.walkStmt(s.Body)
		},
		reflect.TypeOf((*ast.SwitchStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.SwitchStmt)
			w.walkStmt(s.Init)
			w.walkExpr(s.Tag)
			w.walkStmt(s.Body)
		},
		reflect.TypeOf((*ast.TypeSwitchStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.TypeSwitchStmt)
			w.walkStmt(s.Init)
			w.walkStmt(s.Assign)
			w.walkStmt(s.Body)
		},
		reflect.TypeOf((*ast.CaseClause)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.CaseClause)
			for _, e := range s.List {
				w.walkExpr(e)
			}
			for _, b := range s.Body {
				w.walkStmt(b)
			}
		},
		reflect.TypeOf((*ast.SelectStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) { w.walkStmt(st.(*ast.SelectStmt).Body) },
		reflect.TypeOf((*ast.CommClause)(nil)): func(st ast.Stmt, w *refSymbolWalker) {
			s := st.(*ast.CommClause)
			w.walkStmt(s.Comm)
			for _, b := range s.Body {
				w.walkStmt(b)
			}
		},
		reflect.TypeOf((*ast.LabeledStmt)(nil)): func(st ast.Stmt, w *refSymbolWalker) { w.walkStmt(st.(*ast.LabeledStmt).Stmt) },
	}
})

// collectReferencedSymbols extracts symbols actually referenced in Go AST expressions,
// calls, callbacks/function values, and type references, excluding comments and declaration LHS names.
func collectReferencedSymbols(f *ast.File) []string {
	if f == nil {
		return nil
	}
	w := &refSymbolWalker{
		seen:         make(map[string]bool),
		exprHandlers: getRefSymbolExprHandlers(),
		stmtHandlers: getRefSymbolStmtHandlers(),
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				walkRefSymbolSpec(spec, w)
			}
		case *ast.FuncDecl:
			w.walkFieldListTypes(d.Recv)
			if d.Type != nil {
				w.walkFieldListTypes(d.Type.TypeParams)
				w.walkFieldListTypes(d.Type.Params)
				w.walkFieldListTypes(d.Type.Results)
			}
			w.walkStmt(d.Body)
		}
	}
	out := make([]string, 0, len(w.seen))
	for k := range w.seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

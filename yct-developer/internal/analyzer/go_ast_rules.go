package analyzer

import (
	"go/ast"
	"go/token"
	"reflect"
	"sync"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func isMutableCollectionGlobal(typ, rhs ast.Expr, consts map[string]bool) bool {
	if astcore.IsStaticStringMapExprWithConsts(rhs, consts) || isFixedLengthArrayType(typ, rhs) {
		return false
	}
	if isSliceOrMapTypeExpr(typ) {
		return true
	}
	if cl, ok := rhs.(*ast.CompositeLit); ok {
		return isSliceOrMapTypeExpr(cl.Type)
	}
	return false
}

func isSliceOrMapTypeExpr(typ ast.Expr) bool {
	switch t := typ.(type) {
	case *ast.MapType:
		return true
	case *ast.ArrayType:
		return t.Len == nil
	}
	return false
}

func isNonEmptyCollectionLiteral(typ, rhs ast.Expr) bool {
	cl, ok := rhs.(*ast.CompositeLit)
	if !ok || len(cl.Elts) == 0 {
		return false
	}
	return isSliceOrMapTypeExpr(typ) || isSliceOrMapTypeExpr(cl.Type)
}

func collectUnexportedCollectionLiteralNames(files []*ast.File) map[string]bool {
	out := make(map[string]bool)
	for _, af := range files {
		collectFileUnexportedCollectionLiterals(af, out)
	}
	return out
}

func collectFileUnexportedCollectionLiterals(af *ast.File, out map[string]bool) {
	if af == nil {
		return
	}
	for _, decl := range af.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && gd.Tok == token.VAR {
			collectGenDeclUnexportedCollectionLiterals(gd, out)
		}
	}
}

func collectGenDeclUnexportedCollectionLiterals(gd *ast.GenDecl, out map[string]bool) {
	for _, spec := range gd.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			collectValueSpecUnexportedCollectionLiterals(vs, out)
		}
	}
}

func collectValueSpecUnexportedCollectionLiterals(vs *ast.ValueSpec, out map[string]bool) {
	for i, ident := range vs.Names {
		if ident.Name == "_" || ident.IsExported() {
			continue
		}
		var rhs ast.Expr
		if i < len(vs.Values) {
			rhs = vs.Values[i]
		}
		if isNonEmptyCollectionLiteral(vs.Type, rhs) {
			out[ident.Name] = true
		}
	}
}

var readOnlyBuiltinHelpers = map[string]bool{
	"len": true, "cap": true, "slices.Contains": true, "slices.Index": true,
	"slices.Clone": true, "maps.Clone": true, "maps.Keys": true, "maps.Values": true,
	"fmt.Sprint": true, "fmt.Sprintf": true, "fmt.Sprintln": true, "strings.Join": true,
}

func unwrapRootTargetExpr(e ast.Expr) ast.Expr {
	for cur := astcore.UnwrapParens(e); cur != nil; {
		next := stepRootTargetExpr(cur)
		if next == nil {
			return cur
		}
		cur = astcore.UnwrapParens(next)
	}
	return nil
}

func stepRootTargetExpr(cur ast.Expr) ast.Expr {
	if sel, ok := cur.(*ast.SelectorExpr); ok {
		return sel.X
	}
	if st, ok := cur.(*ast.StarExpr); ok {
		return st.X
	}
	switch x := cur.(type) {
	case *ast.IndexExpr:
		return x.X
	case *ast.IndexListExpr:
		return x.X
	case *ast.SliceExpr:
		return x.X
	}
	return nil
}

type mutationScanCtx struct {
	candidates map[string]bool
	mutated    map[string]bool
}

func unwrapIdentOrSliceExpr(e ast.Expr) *ast.Ident {
	for cur := astcore.UnwrapParens(e); cur != nil; {
		switch x := cur.(type) {
		case *ast.Ident:
			return x
		case *ast.SliceExpr:
			cur = astcore.UnwrapParens(x.X)
		default:
			return nil
		}
	}
	return nil
}

func (m *mutationScanCtx) markIdent(e ast.Expr) {
	if id := unwrapIdentOrSliceExpr(e); id != nil && m.candidates[id.Name] {
		m.mutated[id.Name] = true
	}
}

func (m *mutationScanCtx) markRoot(e ast.Expr) {
	if id, ok := unwrapRootTargetExpr(e).(*ast.Ident); ok && m.candidates[id.Name] {
		m.mutated[id.Name] = true
	}
}

var getMutationNodeHandlers = sync.OnceValue(func() map[reflect.Type]func(ast.Node, *mutationScanCtx) {
	return map[reflect.Type]func(ast.Node, *mutationScanCtx){
		reflect.TypeOf((*ast.AssignStmt)(nil)): func(n ast.Node, m *mutationScanCtx) {
			x := n.(*ast.AssignStmt)
			for _, lhs := range x.Lhs {
				m.markRoot(lhs)
			}
			for _, rhs := range x.Rhs {
				m.markIdent(rhs)
			}
		},
		reflect.TypeOf((*ast.IncDecStmt)(nil)): func(n ast.Node, m *mutationScanCtx) {
			m.markRoot(n.(*ast.IncDecStmt).X)
		},
		reflect.TypeOf((*ast.UnaryExpr)(nil)): func(n ast.Node, m *mutationScanCtx) {
			if x := n.(*ast.UnaryExpr); x.Op == token.AND {
				m.markRoot(x.X)
			}
		},
		reflect.TypeOf((*ast.ReturnStmt)(nil)): func(n ast.Node, m *mutationScanCtx) {
			for _, r := range n.(*ast.ReturnStmt).Results {
				m.markIdent(r)
			}
		},
		reflect.TypeOf((*ast.CompositeLit)(nil)): func(n ast.Node, m *mutationScanCtx) {
			for _, elt := range n.(*ast.CompositeLit).Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					m.markIdent(kv.Value)
				} else {
					m.markIdent(elt)
				}
			}
		},
		reflect.TypeOf((*ast.CallExpr)(nil)): func(n ast.Node, m *mutationScanCtx) {
			x := n.(*ast.CallExpr)
			m.markRoot(x.Fun)
			if !readOnlyBuiltinHelpers[astcore.ExprName(x.Fun)] {
				for _, arg := range x.Args {
					m.markRoot(arg)
				}
			}
		},
	}
})

func collectMutatedOrEscapedPackageIdents(files []*ast.File, current *ast.File, candidates map[string]bool) map[string]bool {
	mutated := make(map[string]bool)
	if len(candidates) == 0 {
		return mutated
	}
	ctx := &mutationScanCtx{candidates: candidates, mutated: mutated}
	handlers := getMutationNodeHandlers()
	scanNode := func(root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			if h := handlers[reflect.TypeOf(n)]; h != nil {
				h(n, ctx)
			}
			return true
		})
	}
	for _, af := range dedupASTFiles(current, files) {
		scanFileMutatedOrEscaped(af, candidates, mutated, scanNode)
	}
	return mutated
}

func dedupASTFiles(current *ast.File, files []*ast.File) []*ast.File {
	seen := make(map[*ast.File]bool, len(files)+1)
	all := make([]*ast.File, 0, len(files)+1)
	if current != nil {
		seen[current] = true
		all = append(all, current)
	}
	for _, af := range files {
		if af != nil && !seen[af] {
			seen[af] = true
			all = append(all, af)
		}
	}
	return all
}

func scanFileMutatedOrEscaped(af *ast.File, candidates, mutated map[string]bool, scanNode func(ast.Node)) {
	for _, decl := range af.Decls {
		scanDeclMutatedOrEscaped(decl, candidates, mutated, scanNode)
	}
}

func scanDeclMutatedOrEscaped(decl ast.Decl, candidates, mutated map[string]bool, scanNode func(ast.Node)) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Body != nil {
			scanNode(d.Body)
		}
	case *ast.GenDecl:
		if d.Tok == token.VAR {
			scanVarGenDeclMutatedOrEscaped(d, candidates, mutated, scanNode)
		}
	}
}

func scanVarGenDeclMutatedOrEscaped(d *ast.GenDecl, candidates, mutated map[string]bool, scanNode func(ast.Node)) {
	for _, spec := range d.Specs {
		if vs, ok := spec.(*ast.ValueSpec); ok {
			scanValueSpecMutatedOrEscaped(vs, candidates, mutated, scanNode)
		}
	}
}

func scanValueSpecMutatedOrEscaped(vs *ast.ValueSpec, candidates, mutated map[string]bool, scanNode func(ast.Node)) {
	for i, val := range vs.Values {
		var selfName string
		if i < len(vs.Names) {
			selfName = vs.Names[i].Name
		}
		if id := unwrapIdentOrSliceExpr(val); id != nil && candidates[id.Name] && id.Name != selfName {
			mutated[id.Name] = true
		}
		scanNode(val)
	}
}

func isSyncPrimitiveTypeExpr(typ ast.Expr) bool {
	sel, ok := typ.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	nm := astcore.ExprName(sel)
	return nm == "sync.Mutex" || nm == "sync.RWMutex" || nm == "sync.Once"
}

func isMutableGlobalExpr(typ, rhs ast.Expr, consts map[string]bool) bool {
	if astcore.IsStaticStringMapExprWithConsts(rhs, consts) || isFixedLengthArrayType(typ, rhs) || isSyncPrimitiveTypeExpr(typ) {
		return false
	}
	if isSliceOrMapTypeExpr(typ) {
		return true
	}
	if rhs == nil {
		return false
	}
	if cl, ok := rhs.(*ast.CompositeLit); ok {
		return isSliceOrMapTypeExpr(cl.Type)
	}
	if call, ok := rhs.(*ast.CallExpr); ok && astcore.ExprName(call.Fun) == "make" && len(call.Args) > 0 {
		return isSliceOrMapTypeExpr(call.Args[0])
	}
	return false
}

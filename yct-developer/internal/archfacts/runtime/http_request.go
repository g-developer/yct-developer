package runtime

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"net/url"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func collectHTTPRequests(root string, client *types.TypeName, calls []model.CallSource, constructions map[ast.Expr]model.HTTPTransportFact, files []model.GoSourceFile) ([]model.HTTPRequestFact, []model.CallSource) {
	pointer := types.NewPointer(client.Type())
	get, _, _ := types.LookupFieldOrMethod(pointer, false, nil, "Get")
	head, _, _ := types.LookupFieldOrMethod(pointer, false, nil, "Head")
	var facts []model.HTTPRequestFact
	var requestCalls []model.CallSource
	constRefs := make(map[*types.Const][]int)
	for _, call := range calls {
		if call.Fn == nil || (call.Fn != get && call.Fn != head) || len(call.Expr.Args) != 1 {
			continue
		}
		fact, ok := buildHTTPRequestFact(root, call, constructions, constRefs, len(facts))
		if !ok {
			continue
		}
		facts = append(facts, fact)
		requestCalls = append(requestCalls, call)
	}
	appendHTTPConstAnchors(root, facts, constRefs, files)
	return facts, requestCalls
}

func buildHTTPRequestFact(root string, call model.CallSource, constructions map[ast.Expr]model.HTTPTransportFact, constRefs map[*types.Const][]int, idx int) (model.HTTPRequestFact, bool) {
	pkg := call.Source.Pkg
	info := pkg.TypesInfo
	selector, ok := ast.Unparen(call.Expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return model.HTTPRequestFact{}, false
	}
	selection := info.Selections[selector]
	if selection == nil || selection.Kind() != types.MethodVal || selection.Obj() != call.Fn {
		return model.HTTPRequestFact{}, false
	}
	kind := "Function"
	if call.Source.Fn.Signature().Recv() != nil {
		kind = "Method"
	}
	arg := call.Expr.Args[0]
	fact := model.HTTPRequestFact{
		Caller:  model.BoundaryEntity{Kind: kind, Name: call.From, Package: pkg.PkgPath},
		Detail:  model.HTTPRequestEvidence{Method: call.Fn.FullName()},
		Anchors: []model.Anchor{call.At, model.AnchorAt(root, pkg.Fset, arg.Pos())},
		Reason:  "unproven_http_client_receiver",
	}
	if node := httpEntryConstruction(call, selector.X); node != nil {
		if construction, ok := constructions[node]; ok {
			fact.Client, fact.Reason = construction.Client, ""
			fact.Anchors = append(fact.Anchors, construction.Anchors[0])
		}
	}
	fact.Detail.InitialOrigin, fact.Detail.OriginGap = httpInitialOrigin(info.Types[arg].Value)
	if obj, ok := info.Uses[model.CallableIdent(arg)].(*types.Const); ok {
		constRefs[obj] = append(constRefs[obj], idx)
	}
	return fact, true
}

func httpEntryConstruction(call model.CallSource, receiver ast.Expr) ast.Expr {
	body := call.Source.Decl.Body.List
	if len(body) == 0 {
		return nil
	}
	if httpDirectCall(body[0], call.Expr, false) {
		return httpConstructionExpr(receiver)
	}
	if len(body) < 2 || !httpDirectCall(body[1], call.Expr, true) {
		return nil
	}
	init, ok := body[0].(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return nil
	}
	info := call.Source.Pkg.TypesInfo
	obj := sameEntryIdentObject(info, init.Lhs[0], receiver)
	if obj == nil || argsReferenceObject(info, call.Expr.Args, obj) {
		return nil
	}
	return httpConstructionExpr(init.Rhs[0])
}

func sameEntryIdentObject(info *types.Info, declExpr, useExpr ast.Expr) types.Object {
	decl, ok := declExpr.(*ast.Ident)
	use, isIdent := ast.Unparen(useExpr).(*ast.Ident)
	if !ok || !isIdent {
		return nil
	}
	obj := info.Defs[decl]
	if obj == nil || obj != info.Uses[use] {
		return nil
	}
	return obj
}

// 实参内对接收者的引用（含闭包捕获）使入口构造证明失效。
func argsReferenceObject(info *types.Info, args []ast.Expr, obj types.Object) bool {
	for _, arg := range args {
		if exprReferencesObject(info, arg, obj) {
			return true
		}
	}
	return false
}

func exprReferencesObject(info *types.Info, arg ast.Expr, obj types.Object) bool {
	for node := range ast.Preorder(arg) {
		if id, ok := node.(*ast.Ident); ok && info.Uses[id] == obj {
			return true
		}
	}
	return false
}

func httpConstructionExpr(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if address, ok := expr.(*ast.UnaryExpr); ok && address.Op == token.AND {
		return ast.Unparen(address.X)
	}
	return expr
}

func httpDirectCall(stmt ast.Stmt, call *ast.CallExpr, simpleTargets bool) bool {
	switch stmt := stmt.(type) {
	case *ast.ReturnStmt:
		return len(stmt.Results) == 1 && ast.Unparen(stmt.Results[0]) == call
	case *ast.ExprStmt:
		return ast.Unparen(stmt.X) == call
	case *ast.AssignStmt:
		// 赋值左侧的索引或解引用可以在调用前产生副作用。
		if simpleTargets {
			for _, lhs := range stmt.Lhs {
				if _, ok := ast.Unparen(lhs).(*ast.Ident); !ok {
					return false
				}
			}
		}
		return len(stmt.Rhs) == 1 && ast.Unparen(stmt.Rhs[0]) == call
	}
	return false
}

func httpInitialOrigin(value constant.Value) (*model.HTTPInitialOrigin, string) {
	if value == nil || value.Kind() != constant.String {
		return nil, "non_constant_http_url"
	}
	u, err := url.Parse(constant.StringVal(value))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, "missing_absolute_http_origin"
	}
	return &model.HTTPInitialOrigin{Scheme: u.Scheme, Hostname: u.Hostname(), Port: u.Port()}, ""
}

func appendHTTPConstAnchors(root string, facts []model.HTTPRequestFact, refs map[*types.Const][]int, files []model.GoSourceFile) {
	if len(refs) == 0 {
		return
	}
	referenced := make(map[*types.Package]bool, len(refs))
	for obj := range refs {
		referenced[obj.Pkg()] = true
	}
	workspace := indexReferencedFiles(referenced, files)
	for pkg, allowedFiles := range workspace {
		appendPackageConstAnchors(root, pkg, allowedFiles, refs, facts)
	}
}

func indexReferencedFiles(referenced map[*types.Package]bool, files []model.GoSourceFile) map[*packages.Package]map[*token.File]bool {
	workspace := make(map[*packages.Package]map[*token.File]bool)
	for _, source := range files {
		pkg := source.Pkg
		if !referenced[pkg.Types] || pkg.TypesInfo == nil {
			continue
		}
		if workspace[pkg] == nil {
			workspace[pkg] = make(map[*token.File]bool)
		}
		workspace[pkg][pkg.Fset.File(source.File.Pos())] = true
	}
	return workspace
}

func appendPackageConstAnchors(root string, pkg *packages.Package, allowedFiles map[*token.File]bool, refs map[*types.Const][]int, facts []model.HTTPRequestFact) {
	for id, obj := range pkg.TypesInfo.Defs {
		c, ok := obj.(*types.Const)
		if !ok || len(refs[c]) == 0 || !allowedFiles[pkg.Fset.File(id.Pos())] {
			continue
		}
		addFactConstAnchor(facts, refs[c], model.AnchorAt(root, pkg.Fset, id.Pos()))
	}
}

func addFactConstAnchor(facts []model.HTTPRequestFact, indices []int, at model.Anchor) {
	for _, i := range indices {
		facts[i].Anchors = append(facts[i].Anchors, at)
	}
}

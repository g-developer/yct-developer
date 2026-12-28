package archfacts

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"net/url"

	"golang.org/x/tools/go/packages"
)

type HTTPInitialOrigin struct {
	Scheme   string `json:"scheme"`
	Hostname string `json:"hostname"`
	Port     string `json:"port,omitempty"`
}

type HTTPRequestEvidence struct {
	Method        string             `json:"method"`
	InitialOrigin *HTTPInitialOrigin `json:"initial_origin,omitempty"`
	OriginGap     string             `json:"origin_gap,omitempty"`
}

type HTTPRequestFact struct {
	Caller, Client BoundaryEntity
	Detail         HTTPRequestEvidence
	Anchors        []Anchor
	Reason         string
}

func collectHTTPRequests(root string, client *types.TypeName, calls []callSource, constructions map[ast.Expr]HTTPTransportFact, files []goSourceFile) ([]HTTPRequestFact, []callSource) {
	pointer := types.NewPointer(client.Type())
	get, _, _ := types.LookupFieldOrMethod(pointer, false, nil, "Get")
	head, _, _ := types.LookupFieldOrMethod(pointer, false, nil, "Head")
	var facts []HTTPRequestFact
	var requestCalls []callSource
	constRefs := make(map[*types.Const][]int)
	for _, call := range calls {
		if call.fn == nil || (call.fn != get && call.fn != head) || len(call.expr.Args) != 1 {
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

func buildHTTPRequestFact(root string, call callSource, constructions map[ast.Expr]HTTPTransportFact, constRefs map[*types.Const][]int, idx int) (HTTPRequestFact, bool) {
	pkg := call.source.pkg
	info := pkg.TypesInfo
	selector, ok := ast.Unparen(call.expr.Fun).(*ast.SelectorExpr)
	if !ok {
		return HTTPRequestFact{}, false
	}
	selection := info.Selections[selector]
	if selection == nil || selection.Kind() != types.MethodVal || selection.Obj() != call.fn {
		return HTTPRequestFact{}, false
	}
	kind := "Function"
	if call.source.fn.Signature().Recv() != nil {
		kind = "Method"
	}
	arg := call.expr.Args[0]
	fact := HTTPRequestFact{
		Caller:  BoundaryEntity{kind, call.From, pkg.PkgPath},
		Detail:  HTTPRequestEvidence{Method: call.fn.FullName()},
		Anchors: []Anchor{call.At, anchor(root, pkg.Fset, arg.Pos())},
		Reason:  "unproven_http_client_receiver",
	}
	if node := httpEntryConstruction(call, selector.X); node != nil {
		if construction, ok := constructions[node]; ok {
			fact.Client, fact.Reason = construction.Client, ""
			fact.Anchors = append(fact.Anchors, construction.Anchors[0])
		}
	}
	fact.Detail.InitialOrigin, fact.Detail.OriginGap = httpInitialOrigin(info.Types[arg].Value)
	if obj, ok := info.Uses[callableIdent(arg)].(*types.Const); ok {
		constRefs[obj] = append(constRefs[obj], idx)
	}
	return fact, true
}

func httpEntryConstruction(call callSource, receiver ast.Expr) ast.Expr {
	body := call.source.decl.Body.List
	if len(body) == 0 {
		return nil
	}
	if httpDirectCall(body[0], call.expr, false) {
		return httpConstructionExpr(receiver)
	}
	if len(body) < 2 || !httpDirectCall(body[1], call.expr, true) {
		return nil
	}
	init, ok := body[0].(*ast.AssignStmt)
	if !ok || init.Tok != token.DEFINE || len(init.Lhs) != 1 || len(init.Rhs) != 1 {
		return nil
	}
	info := call.source.pkg.TypesInfo
	obj := sameEntryIdentObject(info, init.Lhs[0], receiver)
	if obj == nil || argsReferenceObject(info, call.expr.Args, obj) {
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

func httpInitialOrigin(value constant.Value) (*HTTPInitialOrigin, string) {
	if value == nil || value.Kind() != constant.String {
		return nil, "non_constant_http_url"
	}
	u, err := url.Parse(constant.StringVal(value))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, "missing_absolute_http_origin"
	}
	return &HTTPInitialOrigin{Scheme: u.Scheme, Hostname: u.Hostname(), Port: u.Port()}, ""
}

func appendHTTPConstAnchors(root string, facts []HTTPRequestFact, refs map[*types.Const][]int, files []goSourceFile) {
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

func indexReferencedFiles(referenced map[*types.Package]bool, files []goSourceFile) map[*packages.Package]map[*token.File]bool {
	workspace := make(map[*packages.Package]map[*token.File]bool)
	for _, source := range files {
		pkg := source.pkg
		if !referenced[pkg.Types] || pkg.TypesInfo == nil {
			continue
		}
		if workspace[pkg] == nil {
			workspace[pkg] = make(map[*token.File]bool)
		}
		workspace[pkg][pkg.Fset.File(source.file.Pos())] = true
	}
	return workspace
}

func appendPackageConstAnchors(root string, pkg *packages.Package, allowedFiles map[*token.File]bool, refs map[*types.Const][]int, facts []HTTPRequestFact) {
	for id, obj := range pkg.TypesInfo.Defs {
		c, ok := obj.(*types.Const)
		if !ok || len(refs[c]) == 0 || !allowedFiles[pkg.Fset.File(id.Pos())] {
			continue
		}
		addFactConstAnchor(facts, refs[c], anchor(root, pkg.Fset, id.Pos()))
	}
}

func addFactConstAnchor(facts []HTTPRequestFact, indices []int, at Anchor) {
	for _, i := range indices {
		facts[i].Anchors = append(facts[i].Anchors, at)
	}
}

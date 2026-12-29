package runtime

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func loadedStandardPackage(pkgs []*packages.Package, path string) *types.Package {
	var std *types.Package
	packages.Visit(pkgs, func(pkg *packages.Package) bool {
		if pkg.PkgPath == path && pkg.Module == nil && len(pkg.Errors) == 0 && pkg.Types != nil && pkg.Types.Complete() {
			std = pkg.Types
		}
		return std == nil
	}, nil)
	return std
}

type httpTransportSymbols struct {
	client           *types.TypeName
	transport        *types.TypeName
	transportField   *types.Var
	idleField        *types.Var
	defaultTransport *types.Var
	standardIdle     *model.HTTPConstant
}

func resolveHTTPTransportSymbols(pkgs []*packages.Package) (httpTransportSymbols, bool) {
	std := loadedStandardPackage(pkgs, "net/http")
	if std == nil {
		return httpTransportSymbols{}, false
	}
	client, _ := std.Scope().Lookup("Client").(*types.TypeName)
	transport, _ := std.Scope().Lookup("Transport").(*types.TypeName)
	defaultTransport, _ := std.Scope().Lookup("DefaultTransport").(*types.Var)
	if client == nil || transport == nil || defaultTransport == nil {
		return httpTransportSymbols{}, false
	}
	transportField := httpStructField(client.Type(), "Transport")
	idleField := httpStructField(transport.Type(), "MaxIdleConnsPerHost")
	if transportField == nil || !types.Identical(transportField.Type(), defaultTransport.Type()) || idleField == nil {
		return httpTransportSymbols{}, false
	}
	var standardIdle *model.HTTPConstant
	if c, ok := std.Scope().Lookup("DefaultMaxIdleConnsPerHost").(*types.Const); ok {
		if value, ok := constant.Int64Val(c.Val()); ok {
			standardIdle = &model.HTTPConstant{Symbol: c.Pkg().Path() + "." + c.Name(), Value: value}
		}
	}
	return httpTransportSymbols{
		client:           client,
		transport:        transport,
		transportField:   transportField,
		idleField:        idleField,
		defaultTransport: defaultTransport,
		standardIdle:     standardIdle,
	}, true
}

func CollectHTTPTransports(root string, pkgs []*packages.Package, files []model.GoSourceFile, calls []model.CallSource) ([]model.HTTPTransportFact, []model.HTTPRequestFact, []model.CallSource) {
	sym, ok := resolveHTTPTransportSymbols(pkgs)
	if !ok {
		return nil, nil, nil
	}
	var facts []model.HTTPTransportFact
	constructions := make(map[ast.Expr]model.HTTPTransportFact)
	for _, source := range files {
		collectFileHTTPTransports(root, source, sym, &facts, constructions)
	}
	requests, requestCalls := collectHTTPRequests(root, sym.client, calls, constructions, files)
	return facts, requests, requestCalls
}

func collectFileHTTPTransports(root string, source model.GoSourceFile, sym httpTransportSymbols, facts *[]model.HTTPTransportFact, constructions map[ast.Expr]model.HTTPTransportFact) {
	pkg := source.Pkg
	info := pkg.TypesInfo
	if info == nil {
		return
	}
	at := func(node ast.Node) model.Anchor { return model.AnchorAt(root, pkg.Fset, node.Pos()) }
	ast.Inspect(source.File, func(node ast.Node) bool {
		value, keyed, matched := matchHTTPClientConstruction(info, node, sym.client, sym.transportField)
		if !matched {
			return true
		}
		site := at(node)
		fact := model.HTTPTransportFact{Client: httpConstruction(sym.client, pkg.PkgPath, site), Anchors: []model.Anchor{site}}
		switch {
		case !keyed:
			fact.Detail.Selection, fact.Reason = "unknown", "unsupported_http_client_literal_fields"
		case len(pkg.Errors) != 0:
			fact.Detail.Selection, fact.Reason = "unknown", "incomplete_http_client_type_view"
		default:
			resolveHTTPTransport(&fact, info, value, at, sym)
			if exprNode, ok := node.(ast.Expr); ok {
				constructions[exprNode] = fact
			}
		}
		*facts = append(*facts, fact)
		return true
	})
}

func matchHTTPClientConstruction(info *types.Info, node ast.Node, client *types.TypeName, transportField *types.Var) (ast.Expr, bool, bool) {
	switch expr := node.(type) {
	case *ast.CompositeLit:
		if !types.Identical(info.TypeOf(expr), client.Type()) {
			return nil, false, false
		}
		value, keyed := httpKeyedField(info, expr, transportField)
		return value, keyed, true
	case *ast.CallExpr:
		if len(expr.Args) != 1 || info.Uses[model.CallableIdent(expr.Fun)] != types.Universe.Lookup("new") ||
			!info.Types[expr.Args[0]].IsType() || !types.Identical(info.TypeOf(expr.Args[0]), client.Type()) {
			return nil, false, false
		}
		return nil, true, true
	default:
		return nil, false, false
	}
}

func resolveHTTPTransport(fact *model.HTTPTransportFact, info *types.Info, value ast.Expr, at func(ast.Node) model.Anchor, sym httpTransportSymbols) {
	if value != nil {
		fact.Anchors = append(fact.Anchors, at(value))
	}
	nilType := typedNilExpr(info, value)
	switch {
	case value == nil:
		fact.Detail.Selection = "omitted_field_fallback"
	case info.Uses[model.CallableIdent(value)] == types.Universe.Lookup("nil") || (nilType != nil && types.IsInterface(nilType)):
		fact.Detail.Selection = "nil_interface_fallback"
	case info.Uses[model.CallableIdent(value)] == sym.defaultTransport:
		fact.Detail.Selection = "explicit_default_variable"
	default:
		if nilType != nil {
			if _, pointer := nilType.Underlying().(*types.Pointer); pointer {
				fact.Detail.Selection, fact.Reason = "typed_nil_pointer", "typed_nil_http_transport_has_no_instance"
				return
			}
		}
		resolveLocalHTTPTransport(fact, info, value, at, sym.transport, sym.idleField)
		return
	}
	pkg := sym.defaultTransport.Pkg().Path()
	fact.Source = model.BoundaryEntity{Kind: "Resource", Name: pkg + "." + sym.defaultTransport.Name(), Package: pkg}
	fact.Detail.StandardIdleDefault = sym.standardIdle
}

func typedNilExpr(info *types.Info, value ast.Expr) types.Type {
	call, ok := value.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !info.Types[call.Fun].IsType() ||
		info.Uses[model.CallableIdent(call.Args[0])] != types.Universe.Lookup("nil") {
		return nil
	}
	t := types.Unalias(info.TypeOf(call))
	if _, typeParam := t.(*types.TypeParam); typeParam {
		return nil
	}
	return t
}

func resolveLocalHTTPTransport(fact *model.HTTPTransportFact, info *types.Info, value ast.Expr, at func(ast.Node) model.Anchor,
	transport *types.TypeName, idleField *types.Var,
) {
	if address, ok := value.(*ast.UnaryExpr); ok && address.Op == token.AND {
		literal, ok := ast.Unparen(address.X).(*ast.CompositeLit)
		if ok && types.Identical(info.TypeOf(literal), transport.Type()) {
			fact.Detail.Selection = "local_transport_literal"
			fact.Source = httpConstruction(transport, fact.Client.Package, at(literal))
			fact.Anchors = append(fact.Anchors, at(literal))
			if expr, keyed := httpKeyedField(info, literal, idleField); keyed && expr != nil {
				fact.Anchors = append(fact.Anchors, at(expr))
				if c := info.Types[expr].Value; c != nil && c.Kind() == constant.Int {
					if n, ok := constant.Int64Val(c); ok {
						fact.Detail.DeclaredMaxIdleConnsPerHost = &n
					}
				}
			}
			return
		}
	}
	fact.Detail.Selection, fact.Reason = "unknown", "dynamic_http_transport_source"
}

func httpStructField(t types.Type, name string) *types.Var {
	field, index, _ := types.LookupFieldOrMethod(t, false, nil, name)
	variable, _ := field.(*types.Var)
	if len(index) != 1 {
		return nil
	}
	return variable
}

func httpKeyedField(info *types.Info, literal *ast.CompositeLit, field *types.Var) (ast.Expr, bool) {
	var value ast.Expr
	for _, elt := range literal.Elts {
		pair, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			return nil, false
		}
		key, _ := pair.Key.(*ast.Ident)
		obj, _ := info.Uses[key].(*types.Var)
		if obj == nil {
			return nil, false
		}
		if obj == field {
			value = ast.Unparen(pair.Value)
		}
	}
	return value, true
}

func httpConstruction(t *types.TypeName, pkg string, at model.Anchor) model.BoundaryEntity {
	name := fmt.Sprintf("%s.%s@%s:%d:%d", t.Pkg().Path(), t.Name(), at.File, at.Line, at.Column)
	return model.BoundaryEntity{Kind: "Resource", Name: name, Package: pkg}
}

package arch

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/packages"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type concreteDepCollector struct {
	root         string
	functions    map[string]model.FunctionSource
	declarations map[*types.TypeName]model.Anchor
	facts        model.Go
	assembly     map[string]bool
	out          []model.ConcreteDependencyFact
	seen         map[model.ConcreteDependencyFact]bool
}

func (c *concreteDepCollector) add(dep model.ConcreteDependencyFact) {
	dep.AssemblyContext = c.assembly[dep.Source]
	if !c.seen[dep] {
		c.out = append(c.out, dep)
		c.seen[dep] = true
	}
}

func (c *concreteDepCollector) record(dep model.ConcreteDependencyFact, t *types.Named) {
	if t == nil || t.Obj().Pkg() == nil || types.IsInterface(t) {
		return
	}
	obj := t.Origin().Obj()
	if obj.Pkg().Path() == dep.SourcePackage {
		return
	}
	dep.TargetPackage = obj.Pkg().Path()
	dep.Type = model.TypeID(t.Origin())
	dep.Declaration = c.declarations[obj]
	if c.facts.TypeCoverage[dep.TargetPackage] != "" && c.facts.TypeCoverage[dep.TargetPackage] != model.Complete {
		dep.Reason = "incomplete_target_package"
	} else if dep.Declaration.File == "" {
		dep.Reason = "target_declaration_outside_first_party_scope"
	}
	c.add(dep)
}

func ConcreteDependencies(root string, files []model.GoSourceFile, calls []model.CallSource, functions map[string]model.FunctionSource, declarations map[*types.TypeName]model.Anchor, facts model.Go) []model.ConcreteDependencyFact {
	c := &concreteDepCollector{
		root:         root,
		functions:    functions,
		declarations: declarations,
		facts:        facts,
		assembly:     collectAssemblyCallers(calls, facts),
		seen:         make(map[model.ConcreteDependencyFact]bool),
	}
	for _, source := range files {
		c.collectFileDeps(source)
	}
	for _, call := range calls {
		c.collectCallDep(call)
	}
	c.collectBindingDeps()
	return c.out
}

func collectAssemblyCallers(calls []model.CallSource, facts model.Go) map[string]bool {
	assembly := make(map[string]bool, len(facts.Bindings)+len(facts.FieldInjections))
	for _, port := range facts.Bindings {
		assembly[port.Assembly.From] = true
	}
	fieldSites := make(map[model.Anchor]bool, len(facts.FieldInjections))
	for _, binding := range facts.FieldInjections {
		if binding.Reason == "" && binding.AssemblyAt != nil {
			fieldSites[*binding.AssemblyAt] = true
		}
	}
	for _, call := range calls {
		if fieldSites[call.At] {
			assembly[call.From] = true
		}
	}
	return assembly
}

func (c *concreteDepCollector) collectFileDeps(source model.GoSourceFile) {
	pkg, file := source.Pkg, source.File
	if c.facts.TypeCoverage[pkg.PkgPath] != model.Complete {
		c.add(model.ConcreteDependencyFact{
			SourcePackage: pkg.PkgPath, SourceKind: "Module", Source: pkg.PkgPath,
			UseKind: "package_scope", Use: model.AnchorAt(c.root, pkg.Fset, file.Name.Pos()), Reason: "incomplete_source_package",
		})
		return
	}
	for _, node := range file.Decls {
		switch decl := node.(type) {
		case *ast.GenDecl:
			c.collectGenDeclDeps(pkg, decl)
		case *ast.FuncDecl:
			c.collectFuncDeclDeps(pkg, decl)
		}
	}
}

func (c *concreteDepCollector) collectExprTypeRefs(pkg *packages.Package, dep model.ConcreteDependencyFact, expr ast.Expr) {
	ast.Inspect(expr, func(node ast.Node) bool {
		id, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		if obj, ok := pkg.TypesInfo.Uses[id].(*types.TypeName); ok {
			dep.Use = model.AnchorAt(c.root, pkg.Fset, id.Pos())
			c.record(dep, model.ObjectType(obj.Type()))
		}
		return true
	})
}

func (c *concreteDepCollector) collectGenDeclDeps(pkg *packages.Package, decl *ast.GenDecl) {
	for _, spec := range decl.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		kind := "type_definition"
		if _, structType := ts.Type.(*ast.StructType); structType {
			kind = "field_type"
		}
		obj, ok := pkg.TypesInfo.Defs[ts.Name].(*types.TypeName)
		if !ok {
			continue
		}
		sourceKind := "Type"
		if types.IsInterface(obj.Type()) {
			sourceKind = "Interface"
		}
		c.collectExprTypeRefs(pkg, model.ConcreteDependencyFact{
			SourcePackage: pkg.PkgPath, SourceKind: sourceKind,
			Source: model.SemanticTypeID(c.root, pkg.Fset, obj.Type()), UseKind: kind,
		}, ts.Type)
	}
}

func (c *concreteDepCollector) collectFuncDeclDeps(pkg *packages.Package, decl *ast.FuncDecl) {
	fn, ok := pkg.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok {
		return
	}
	dep := model.ConcreteDependencyFact{
		SourcePackage: pkg.PkgPath, SourceKind: model.FunctionKind(fn),
		Source: fn.FullName(), UseKind: "signature_type",
	}
	c.collectExprTypeRefs(pkg, dep, decl.Type)
	src := c.functions[dep.Source]
	if src.Fn != fn {
		return
	}
	results := fn.Signature().Results()
	for index := 0; index < results.Len(); index++ {
		result := results.At(index)
		owner := model.ObjectType(result.Type())
		if owner == nil {
			continue
		}
		literal := returnedStructLiteral(src, index, result.Type(), owner)
		if literal != nil {
			c.collectReturnedLiteralFieldDeps(pkg, dep, literal)
		}
	}
}

func (c *concreteDepCollector) collectReturnedLiteralFieldDeps(pkg *packages.Package, dep model.ConcreteDependencyFact, literal *ast.CompositeLit) {
	dep.UseKind = "constructor_field"
	for _, element := range literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, _ := pair.Key.(*ast.Ident)
		if field, ok := pkg.TypesInfo.Uses[key].(*types.Var); ok && field.IsField() {
			dep.Use = model.AnchorAt(c.root, pkg.Fset, pair.Pos())
			c.record(dep, model.ObjectType(field.Type()))
		}
	}
}

func (c *concreteDepCollector) collectCallDep(call model.CallSource) {
	pkg := call.Source.Pkg
	dep := model.ConcreteDependencyFact{
		SourcePackage: pkg.PkgPath, SourceKind: model.FunctionKind(call.Source.Fn),
		Source: call.From, UseKind: "direct_call", Use: call.At,
	}
	switch call.Kind {
	case "direct", "concrete_io":
		if recv := call.Fn.Signature().Recv(); recv != nil {
			c.record(dep, model.ObjectType(recv.Type()))
		}
		ctor := c.functions[call.To]
		for index, result := range expressionResults(pkg.TypesInfo.TypeOf(call.Expr)) {
			owner := model.ObjectType(result)
			if owner == nil {
				continue
			}
			dep.UseKind = "call_result"
			if ctor.Fn == call.Fn.Origin() && returnedStructLiteral(ctor, index, result, owner) != nil {
				dep.UseKind = "constructor_call"
			}
			c.record(dep, owner)
		}
	case "unresolved":
		dep.TargetPackage = call.Package
		dep.UseKind, dep.Reason = "call_scope", "unresolved_concrete_call_target"
		c.add(dep)
	case "reflective":
		dep.UseKind, dep.Reason = "call_scope", "unresolved_concrete_call_target"
		c.add(dep)
	}
}

func (c *concreteDepCollector) collectBindingDeps() {
	// 组装依赖归实际提供者调用方，消费接口的包不承担提供者的依赖。
	for _, port := range c.facts.Bindings {
		source, adapter := c.functions[port.Assembly.From], c.functions[port.Adapter]
		c.record(model.ConcreteDependencyFact{
			SourcePackage: source.Pkg.PkgPath, SourceKind: model.FunctionKind(source.Fn),
			Source: port.Assembly.From, UseKind: "port_assembly", Use: port.Assembly.At,
		}, model.ObjectType(adapter.Fn.Signature().Recv().Type()))
	}
	for _, binding := range c.facts.FieldInjections {
		if binding.AssemblyAt == nil {
			continue
		}
		pkg := c.facts.FilePackages[binding.AssemblyAt.File]
		if pkg == "" || pkg == binding.Module {
			continue
		}
		// B1a 保留实际装配的类型身份与未知来源。定义锚点只从已选择的声明取。
		dep := model.ConcreteDependencyFact{
			SourcePackage: pkg, SourceKind: "Module", Source: pkg, UseKind: "field_assembly",
			Use: *binding.AssemblyAt, TargetPackage: binding.Module, Reason: binding.Reason,
		}
		if binding.Reason != "" {
			c.add(dep)
			continue
		}
		c.record(dep, binding.ConcreteType())
	}
}

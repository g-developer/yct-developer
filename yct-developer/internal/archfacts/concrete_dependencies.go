package archfacts

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/packages"
)

type goSourceFile struct {
	pkg  *packages.Package
	file *ast.File
}

type ConcreteDependencyFact struct {
	SourcePackage   string
	SourceKind      string
	Source          string
	TargetPackage   string
	Type            string
	UseKind         string
	Use             Anchor
	Declaration     Anchor
	Reason          string
	AssemblyContext bool
}

type concreteDepCollector struct {
	root         string
	functions    map[string]functionSource
	declarations map[*types.TypeName]Anchor
	facts        Go
	assembly     map[string]bool
	out          []ConcreteDependencyFact
	seen         map[ConcreteDependencyFact]bool
}

func (c *concreteDepCollector) add(dep ConcreteDependencyFact) {
	dep.AssemblyContext = c.assembly[dep.Source]
	if !c.seen[dep] {
		c.out = append(c.out, dep)
		c.seen[dep] = true
	}
}

func (c *concreteDepCollector) record(dep ConcreteDependencyFact, t *types.Named) {
	if t == nil || t.Obj().Pkg() == nil || types.IsInterface(t) {
		return
	}
	obj := t.Origin().Obj()
	if obj.Pkg().Path() == dep.SourcePackage {
		return
	}
	dep.TargetPackage = obj.Pkg().Path()
	dep.Type = typeID(t.Origin())
	dep.Declaration = c.declarations[obj]
	if c.facts.TypeCoverage[dep.TargetPackage] != "" && c.facts.TypeCoverage[dep.TargetPackage] != Complete {
		dep.Reason = "incomplete_target_package"
	} else if dep.Declaration.File == "" {
		dep.Reason = "target_declaration_outside_first_party_scope"
	}
	c.add(dep)
}

func concreteDependencies(root string, files []goSourceFile, calls []callSource, functions map[string]functionSource, declarations map[*types.TypeName]Anchor, facts Go) []ConcreteDependencyFact {
	c := &concreteDepCollector{
		root:         root,
		functions:    functions,
		declarations: declarations,
		facts:        facts,
		assembly:     collectAssemblyCallers(calls, facts),
		seen:         make(map[ConcreteDependencyFact]bool),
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

func collectAssemblyCallers(calls []callSource, facts Go) map[string]bool {
	assembly := make(map[string]bool, len(facts.Bindings)+len(facts.FieldInjections))
	for _, port := range facts.Bindings {
		assembly[port.Assembly.From] = true
	}
	fieldSites := make(map[Anchor]bool, len(facts.FieldInjections))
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

func (c *concreteDepCollector) collectFileDeps(source goSourceFile) {
	pkg, file := source.pkg, source.file
	if c.facts.TypeCoverage[pkg.PkgPath] != Complete {
		c.add(ConcreteDependencyFact{
			SourcePackage: pkg.PkgPath, SourceKind: "Module", Source: pkg.PkgPath,
			UseKind: "package_scope", Use: anchor(c.root, pkg.Fset, file.Name.Pos()), Reason: "incomplete_source_package",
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

func (c *concreteDepCollector) collectExprTypeRefs(pkg *packages.Package, dep ConcreteDependencyFact, expr ast.Expr) {
	ast.Inspect(expr, func(node ast.Node) bool {
		id, ok := node.(*ast.Ident)
		if !ok {
			return true
		}
		if obj, ok := pkg.TypesInfo.Uses[id].(*types.TypeName); ok {
			dep.Use = anchor(c.root, pkg.Fset, id.Pos())
			c.record(dep, objectType(obj.Type()))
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
		c.collectExprTypeRefs(pkg, ConcreteDependencyFact{
			SourcePackage: pkg.PkgPath, SourceKind: sourceKind,
			Source: semanticTypeID(c.root, pkg.Fset, obj.Type()), UseKind: kind,
		}, ts.Type)
	}
}

func (c *concreteDepCollector) collectFuncDeclDeps(pkg *packages.Package, decl *ast.FuncDecl) {
	fn, ok := pkg.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok {
		return
	}
	dep := ConcreteDependencyFact{
		SourcePackage: pkg.PkgPath, SourceKind: functionKind(fn),
		Source: fn.FullName(), UseKind: "signature_type",
	}
	c.collectExprTypeRefs(pkg, dep, decl.Type)
	src := c.functions[dep.Source]
	if src.fn != fn {
		return
	}
	results := fn.Signature().Results()
	for index := 0; index < results.Len(); index++ {
		result := results.At(index)
		owner := objectType(result.Type())
		if owner == nil {
			continue
		}
		literal := returnedStructLiteral(src, index, result.Type(), owner)
		if literal != nil {
			c.collectReturnedLiteralFieldDeps(pkg, dep, literal)
		}
	}
}

func (c *concreteDepCollector) collectReturnedLiteralFieldDeps(pkg *packages.Package, dep ConcreteDependencyFact, literal *ast.CompositeLit) {
	dep.UseKind = "constructor_field"
	for _, element := range literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, _ := pair.Key.(*ast.Ident)
		if field, ok := pkg.TypesInfo.Uses[key].(*types.Var); ok && field.IsField() {
			dep.Use = anchor(c.root, pkg.Fset, pair.Pos())
			c.record(dep, objectType(field.Type()))
		}
	}
}

func (c *concreteDepCollector) collectCallDep(call callSource) {
	pkg := call.source.pkg
	dep := ConcreteDependencyFact{
		SourcePackage: pkg.PkgPath, SourceKind: functionKind(call.source.fn),
		Source: call.From, UseKind: "direct_call", Use: call.At,
	}
	switch call.Kind {
	case "direct", "concrete_io":
		if recv := call.fn.Signature().Recv(); recv != nil {
			c.record(dep, objectType(recv.Type()))
		}
		ctor := c.functions[call.To]
		for index, result := range expressionResults(pkg.TypesInfo.TypeOf(call.expr)) {
			owner := objectType(result)
			if owner == nil {
				continue
			}
			dep.UseKind = "call_result"
			if ctor.fn == call.fn.Origin() && returnedStructLiteral(ctor, index, result, owner) != nil {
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
		c.record(ConcreteDependencyFact{
			SourcePackage: source.pkg.PkgPath, SourceKind: functionKind(source.fn),
			Source: port.Assembly.From, UseKind: "port_assembly", Use: port.Assembly.At,
		}, objectType(adapter.fn.Signature().Recv().Type()))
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
		dep := ConcreteDependencyFact{
			SourcePackage: pkg, SourceKind: "Module", Source: pkg, UseKind: "field_assembly",
			Use: *binding.AssemblyAt, TargetPackage: binding.Module, Reason: binding.Reason,
		}
		if binding.Reason != "" {
			c.add(dep)
			continue
		}
		c.record(dep, binding.concreteType)
	}
}

func functionKind(fn *types.Func) string {
	if fn.Signature().Recv() != nil {
		return "Method"
	}
	return "Function"
}

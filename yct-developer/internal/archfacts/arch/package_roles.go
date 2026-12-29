package arch

import (
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

func PackageRoles(root string, files []model.GoSourceFile, calls []model.CallSource, functions map[string]model.FunctionSource, declarations map[*types.TypeName]model.Anchor, facts model.Go) []model.PackageRoleInference {
	roles := initPackageRoles(files)
	add := func(pkg, kind, typeName string, at model.Anchor) {
		addRoleSignal(roles[pkg], kind, typeName, at)
	}
	localTypes := indexLocalTypeDecls(declarations)
	decisions := collectDecisionRoleSignals(root, functions, localTypes, facts, add)
	statefulDecisions := statefulEnumPackages(root, functions, facts.Transitions, decisions)
	collectTransitionAndConsumerSignals(localTypes, facts, add)
	assembly, boundAdapters, constructors := indexAssemblyEvidence(facts)
	entries := collectCallAndEntrypointSignals(calls, declarations, boundAdapters, add)
	for _, entry := range entries {
		recordEntrypointAssemblySignals(entry, assembly, constructors, add)
	}
	return finalizePackageRoles(roles, facts.TypeCoverage, statefulDecisions)
}

func initPackageRoles(files []model.GoSourceFile) map[string]*model.PackageRoleInference {
	roles := make(map[string]*model.PackageRoleInference)
	for _, source := range files {
		pkg := source.Pkg.PkgPath
		if roles[pkg] == nil {
			roles[pkg] = &model.PackageRoleInference{Package: pkg, Evidence: []model.RoleSignal{}}
		}
	}
	return roles
}

func addRoleSignal(role *model.PackageRoleInference, kind, typeName string, at model.Anchor) {
	if role == nil || at.File == "" {
		return
	}
	signal := model.RoleSignal{Kind: kind, Type: typeName, At: at}
	if !slices.Contains(role.Evidence, signal) {
		role.Evidence = append(role.Evidence, signal)
	}
}

func indexLocalTypeDecls(declarations map[*types.TypeName]model.Anchor) map[string]model.Anchor {
	localTypes := make(map[string]model.Anchor)
	for obj, at := range declarations {
		if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() && !obj.IsAlias() {
			localTypes[model.TypeID(obj.Type())] = at
		}
	}
	return localTypes
}

func collectDecisionRoleSignals(root string, functions map[string]model.FunctionSource, localTypes map[string]model.Anchor, facts model.Go, add func(string, string, string, model.Anchor)) map[string]*types.TypeName {
	decisions := make(map[string]*types.TypeName)
	for _, site := range facts.Dispatch {
		fn := facts.Functions[site.Function]
		decl := localTypes[site.Type]
		if site.Form != "constant_value_mapping" || len(site.Cases) < 2 || facts.FilePackages[decl.File] != fn.Package {
			continue
		}
		decision := enumDecision(root, functions[site.Function], site.At)
		if decision == nil {
			continue
		}
		add(fn.Package, "decision_type_declaration", site.Type, decl)
		add(fn.Package, "enum_decision", site.Type, site.At)
		for _, item := range site.Cases {
			add(fn.Package, "decision_case", site.Type, item.At)
		}
		if declarationsMatch(localTypes, decision, site.Type, decl) {
			decisions[site.Type] = decision
		}
	}
	return decisions
}

func declarationsMatch(localTypes map[string]model.Anchor, decision *types.TypeName, siteType string, decl model.Anchor) bool {
	return decl.File != "" && localTypes[siteType] == decl && decision != nil
}

func collectTransitionAndConsumerSignals(localTypes map[string]model.Anchor, facts model.Go, add func(string, string, string, model.Anchor)) {
	for _, write := range facts.Transitions {
		if write.WriteAt != nil {
			add(facts.Functions[write.Function].Package, "state_write", write.StateType, *write.WriteAt)
		}
	}
	for _, write := range facts.StateWrites {
		if write.Write.WriteAt != nil {
			add(facts.Functions[write.Write.Function].Package, "state_write", write.Write.StateType, *write.Write.WriteAt)
		}
	}
	for _, use := range facts.ConsumerCalls {
		if use.UnknownReason == "" && !use.UnknownReceiver && use.InterfaceModule == use.ConsumerModule {
			if decl := localTypes[use.Interface]; decl.File != "" {
				add(use.ConsumerModule, "port_declaration", use.Interface, decl)
				add(use.ConsumerModule, "port_consumer", use.Interface, use.At)
			}
		}
	}
}

func indexAssemblyEvidence(facts model.Go) (map[model.Anchor]bool, map[string]bool, map[model.Anchor]bool) {
	assembly := make(map[model.Anchor]bool, len(facts.Bindings)+len(facts.FieldInjections))
	boundAdapters := make(map[string]bool, len(facts.Bindings))
	for _, port := range facts.Bindings {
		assembly[port.Assembly.At] = true
		boundAdapters[port.Adapter] = true
	}
	for _, field := range facts.FieldInjections {
		if field.Reason == "" && field.AssemblyAt != nil {
			assembly[*field.AssemblyAt] = true
		}
	}
	constructors := make(map[model.Anchor]bool)
	for _, dep := range facts.ConcreteDependencies {
		if dep.UseKind == "constructor_call" && dep.Reason == "" {
			constructors[dep.Use] = true
		}
	}
	return assembly, boundAdapters, constructors
}

func collectCallAndEntrypointSignals(calls []model.CallSource, declarations map[*types.TypeName]model.Anchor, boundAdapters map[string]bool, add func(string, string, string, model.Anchor)) map[string][]model.CallSource {
	entries := make(map[string][]model.CallSource)
	for _, call := range calls {
		src := call.Source
		pkg := src.Pkg.PkgPath
		if call.Kind == "concrete_io" {
			recordConcreteIOCallSignal(call, pkg, declarations, boundAdapters, add)
		}
		if src.Pkg.Name == "main" && src.Fn.Name() == "main" && src.Fn.Signature().Recv() == nil {
			entries[call.From] = append(entries[call.From], call)
		}
	}
	return entries
}

func recordConcreteIOCallSignal(call model.CallSource, pkg string, declarations map[*types.TypeName]model.Anchor, boundAdapters map[string]bool, add func(string, string, string, model.Anchor)) {
	add(pkg, "concrete_io", "", call.At)
	recv := call.Source.Fn.Signature().Recv()
	if recv == nil {
		return
	}
	owner := model.ObjectType(recv.Type())
	if owner == nil {
		return
	}
	decl := declarations[owner.Obj()]
	if decl.File != "" && (boundAdapters[call.From] || usesReceiverField(call, recv)) {
		name := model.TypeID(owner.Origin())
		add(pkg, "adapter_type_declaration", name, decl)
		add(pkg, "adapter_io", name, call.At)
	}
}

func recordEntrypointAssemblySignals(entry []model.CallSource, assembly, constructors map[model.Anchor]bool, add func(string, string, string, model.Anchor)) {
	src := entry[0].Source
	pkg := src.Pkg.PkgPath
	if !straightLineAssembly(src.Decl.Body) ||
		slices.ContainsFunc(entry, func(call model.CallSource) bool {
			return call.Kind != "direct" || (!assembly[call.At] && !constructors[call.At])
		}) ||
		!slices.ContainsFunc(entry, func(call model.CallSource) bool { return assembly[call.At] }) ||
		!slices.ContainsFunc(entry, func(call model.CallSource) bool { return constructors[call.At] }) {
		return
	}
	add(pkg, "entrypoint", "", src.At)
	for _, call := range entry {
		if assembly[call.At] {
			add(pkg, "port_assembly", "", call.At)
		}
		if constructors[call.At] {
			add(pkg, "constructor_assembly", "", call.At)
		}
	}
}

func finalizePackageRoles(roles map[string]*model.PackageRoleInference, coverage map[string]model.CoverageState, statefulDecisions map[string]bool) []model.PackageRoleInference {
	out := make([]model.PackageRoleInference, 0, len(roles))
	for _, pkg := range slices.Sorted(maps.Keys(roles)) {
		role := roles[pkg]
		finalizeSinglePackageRole(role, coverage[pkg] == model.Complete, statefulDecisions[pkg])
		out = append(out, *role)
	}
	return out
}

func finalizeSinglePackageRole(role *model.PackageRoleInference, complete, domain bool) {
	role.Role = "unknown"
	if !complete {
		role.Gaps = []string{"incomplete_package_view"}
		return
	}
	classifyRole(role, domain)
}

func statefulEnumPackages(root string, functions map[string]model.FunctionSource, transitions []model.Transition, decisions map[string]*types.TypeName) map[string]bool {
	candidates := make(map[string][]model.Transition)
	for _, write := range transitions {
		src := functions[write.Function]
		decision := decisions[write.StateType]
		if decision != nil && decision.Pkg() == src.Pkg.Types && write.WriteAt != nil && write.WriteAt.File != "" &&
			write.From != nil && write.To != nil {
			candidates[src.Pkg.PkgPath] = append(candidates[src.Pkg.PkgPath], write)
		}
	}
	proven := make(map[string]bool)
	for pkg, writes := range candidates {
		if isStatefulEnumPackage(root, functions, writes, decisions) {
			proven[pkg] = true
		}
	}
	return proven
}

func isStatefulEnumPackage(root string, functions map[string]model.FunctionSource, writes []model.Transition, decisions map[string]*types.TypeName) bool {
	source := functions[writes[0].Function].Pkg
	caseTypes := make(map[model.Anchor]*types.TypeName, len(writes)*2)
	for _, write := range writes {
		caseTypes[write.From.At] = decisions[write.StateType]
		caseTypes[write.To.At] = decisions[write.StateType]
	}
	// 从既有迁移锚点取回类型对象和常量值，避免同名局部类型或等值常量误作证据。
	values := collectDecisionCaseValues(root, source.TypesInfo, source.Fset, source.Types, caseTypes)
	for _, write := range writes {
		from, fromKnown := values[write.From.At]
		to, toKnown := values[write.To.At]
		if fromKnown && toKnown && from != to {
			return true
		}
	}
	return false
}

func collectDecisionCaseValues(root string, info *types.Info, fset *token.FileSet, pkgTypes *types.Package, caseTypes map[model.Anchor]*types.TypeName) map[model.Anchor]string {
	values := make(map[model.Anchor]string)
	for expr, value := range info.Types {
		if value.Value == nil {
			continue
		}
		named := model.EnumType(value.Type)
		if named == nil || named.Obj().Parent() != pkgTypes.Scope() {
			continue
		}
		at := model.AnchorAt(root, fset, expr.Pos())
		if caseTypes[at] == named.Obj() {
			values[at] = value.Value.ExactString()
		}
	}
	return values
}

func classifyRole(role *model.PackageRoleInference, domain bool) {
	has := func(kind string) bool {
		return slices.ContainsFunc(role.Evidence, func(signal model.RoleSignal) bool { return signal.Kind == kind })
	}
	application := has("port_consumer")
	infra, assembly, io := has("adapter_io"), has("port_assembly"), has("concrete_io")
	if ((domain || application) && io) || (assembly && (domain || application || io)) {
		role.Role = "mixed"
		role.Gaps = []string{"conflicting_boundary_signals"}
		return
	}
	roleCandidates := []struct {
		matched bool
		name    string
	}{
		{assembly, "composition_root"},
		{domain, "domain"},
		{application, "application"},
		{infra, "infrastructure"},
	}
	for _, candidate := range roleCandidates {
		if candidate.matched {
			role.Role = candidate.name
			return
		}
	}
	role.Gaps = []string{"insufficient_role_signals"}
}

func usesReceiverField(call model.CallSource, recv *types.Var) bool {
	info := call.Source.Pkg.TypesInfo
	for _, arg := range call.Expr.Args {
		selector, ok := ast.Unparen(arg).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		selection := info.Selections[selector]
		if selection != nil && selection.Kind() == types.FieldVal && len(selection.Index()) == 1 &&
			model.IdentObject(call.Source, selector.X) == recv {
			return true
		}
	}
	return false
}

func straightLineAssembly(body *ast.BlockStmt) bool {
	for _, stmt := range body.List {
		switch stmt := stmt.(type) {
		case *ast.AssignStmt:
			if stmt.Tok == token.DEFINE {
				continue
			}
			for _, lhs := range stmt.Lhs {
				if id, ok := lhs.(*ast.Ident); !ok || id.Name != "_" {
					return false
				}
			}
		case *ast.ExprStmt:
			if _, ok := stmt.X.(*ast.CallExpr); !ok {
				return false
			}
		default:
			return false
		}
	}
	simple := true
	ast.Inspect(body, func(node ast.Node) bool {
		if _, ok := node.(*ast.FuncLit); ok {
			simple = false
		}
		return simple
	})
	return simple
}

func enumDecision(root string, src model.FunctionSource, at model.Anchor) *types.TypeName {
	var decision *types.TypeName
	ast.Inspect(src.Decl.Body, func(node ast.Node) bool {
		if _, closure := node.(*ast.FuncLit); closure {
			return false
		}
		sw, ok := node.(*ast.SwitchStmt)
		if decision != nil || !ok || model.AnchorAt(root, src.Pkg.Fset, sw.Switch) != at {
			return decision == nil
		}
		input := inputParameter(src, sw.Tag)
		if input == nil || !model.StableVariable(src, input) {
			return false
		}
		results := make(map[string]bool)
		for _, stmt := range sw.Body.List {
			ret := stmt.(*ast.CaseClause).Body[0].(*ast.ReturnStmt)
			results[src.Pkg.TypesInfo.Types[ret.Results[0]].Value.ExactString()] = true
		}
		if len(results) > 1 {
			if named := model.EnumType(input.Type()); named != nil {
				decision = named.Obj()
			}
		}
		return false
	})
	return decision
}

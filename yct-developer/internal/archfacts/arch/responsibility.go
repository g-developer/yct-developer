package arch

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/model"
)

type responsibilityGroup struct {
	members []model.ResponsibilityMember
	sets    componentSets
	fields  map[*types.Var]int
	uses    []indexedFieldUse
	calls   []indexedResponsibilityCall
	gaps    []model.ResponsibilityGap
}

type indexedFieldUse struct {
	member int
	use    model.ResponsibilityFieldUse
}

type indexedResponsibilityCall struct {
	from, to int
	call     model.Call
}

type responsibilityVertex struct {
	group *responsibilityGroup
	index int
}

type componentSets struct {
	parent []int
	rank   []uint8
}

func (s *componentSets) root(i int) int {
	for i != s.parent[i] {
		s.parent[i] = s.parent[s.parent[i]]
		i = s.parent[i]
	}
	return i
}

func (s *componentSets) join(i, j int) {
	i, j = s.root(i), s.root(j)
	if i == j {
		return
	}
	if s.rank[i] < s.rank[j] {
		i, j = j, i
	}
	s.parent[j] = i
	if s.rank[i] == s.rank[j] {
		s.rank[i]++
	}
}

func (g *responsibilityGroup) add(src model.FunctionSource) responsibilityVertex {
	i := len(g.members)
	g.members = append(g.members, model.ResponsibilityMember{Entity: model.BoundaryFunction(src), At: src.At})
	g.sets.parent = append(g.sets.parent, i)
	g.sets.rank = append(g.sets.rank, 0)
	return responsibilityVertex{g, i}
}

func (g *responsibilityGroup) components() []model.ResponsibilityComponent {
	var components []model.ResponsibilityComponent
	byRoot := make(map[int]int)
	for i, member := range g.members {
		root := g.sets.root(i)
		index, found := byRoot[root]
		if !found {
			index = len(components)
			byRoot[root] = index
			components = append(components, model.ResponsibilityComponent{})
		}
		components[index].Members = append(components[index].Members, member)
	}
	for _, item := range g.uses {
		component := &components[byRoot[g.sets.root(item.member)]]
		component.Fields = append(component.Fields, item.use)
	}
	incoming := make([]bool, len(g.members))
	for _, item := range g.calls {
		component := &components[byRoot[g.sets.root(item.from)]]
		component.Calls = append(component.Calls, item.call)
		if item.from != item.to {
			incoming[item.to] = true
		}
	}
	for i, member := range g.members {
		if member.Entity.Kind == "Function" && !incoming[i] {
			component := &components[byRoot[g.sets.root(i)]]
			component.Roots = append(component.Roots, member.Entity.Name)
		}
	}
	return components
}

func CollectResponsibilities(root string, calls []model.CallSource, functions map[string]model.FunctionSource, declarations map[*types.TypeName]model.Anchor, facts *model.Go) {
	ordered := model.OrderedFunctions(functions)
	receivers, packages, vertices := groupResponsibilityVertices(ordered, declarations)
	methodCalls, functionCalls := indexResponsibilityCalls(calls, vertices)
	walkResponsibilityUses(root, ordered, vertices, methodCalls, functionCalls)
	appendReceiverCohesionFacts(receivers, vertices, declarations, facts)
	appendPackageClusters(packages, facts)
}

func groupResponsibilityVertices(ordered []model.FunctionSource, declarations map[*types.TypeName]model.Anchor) (map[*types.Named]*responsibilityGroup, map[string]*responsibilityGroup, map[*types.Func]responsibilityVertex) {
	receivers := make(map[*types.Named]*responsibilityGroup)
	packages := make(map[string]*responsibilityGroup)
	vertices := make(map[*types.Func]responsibilityVertex)
	for _, src := range ordered {
		recv := src.Fn.Signature().Recv()
		if recv == nil {
			// init 没有可调用的 Go 标识，已有函数身份也不区分同包多个 init。
			if src.Fn.Name() == "init" {
				continue
			}
			pkg := src.Pkg.PkgPath
			if packages[pkg] == nil {
				packages[pkg] = &responsibilityGroup{}
			}
			vertices[src.Fn] = packages[pkg].add(src)
			continue
		}
		owner := model.ObjectType(recv.Type())
		if owner == nil {
			continue
		}
		owner = owner.Origin()
		if _, ok := owner.Underlying().(*types.Struct); !ok || declarations[owner.Obj()].File == "" {
			continue
		}
		if receivers[owner] == nil {
			receivers[owner] = &responsibilityGroup{fields: make(map[*types.Var]int)}
		}
		vertices[src.Fn] = receivers[owner].add(src)
	}
	return receivers, packages, vertices
}

func indexResponsibilityCalls(calls []model.CallSource, vertices map[*types.Func]responsibilityVertex) (map[*ast.CallExpr]model.CallSource, map[*ast.FuncDecl]map[*ast.CallExpr]model.CallSource) {
	methodCalls := make(map[*ast.CallExpr]model.CallSource)
	functionCalls := make(map[*ast.FuncDecl]map[*ast.CallExpr]model.CallSource)
	for _, call := range calls {
		source := vertices[call.Source.Fn]
		if source.group == nil {
			continue
		}
		if call.Source.Fn.Signature().Recv() != nil {
			methodCalls[call.Expr] = call
		} else if call.Kind == "direct" && vertices[call.Fn.Origin()].group == source.group {
			index := functionCalls[call.Source.Decl]
			if index == nil {
				index = make(map[*ast.CallExpr]model.CallSource)
				functionCalls[call.Source.Decl] = index
			}
			index[call.Expr] = call
		}
	}
	return methodCalls, functionCalls
}

func walkResponsibilityUses(root string, ordered []model.FunctionSource, vertices map[*types.Func]responsibilityVertex, methodCalls map[*ast.CallExpr]model.CallSource, functionCalls map[*ast.FuncDecl]map[*ast.CallExpr]model.CallSource) {
	for _, src := range ordered {
		v, found := vertices[src.Fn]
		if !found {
			continue
		}
		if recv := src.Fn.Signature().Recv(); recv != nil {
			collectReceiverUses(root, src, recv, v, vertices, methodCalls)
		} else if index := functionCalls[src.Decl]; len(index) > 0 {
			visitResponsibilityBody(src, func(node ast.Node) bool {
				if expr, ok := node.(*ast.CallExpr); ok {
					if call, found := index[expr]; found {
						v.link(vertices[call.Fn.Origin()], call.Call)
					}
				}
				return true
			})
		}
	}
}

func appendReceiverCohesionFacts(receivers map[*types.Named]*responsibilityGroup, vertices map[*types.Func]responsibilityVertex, declarations map[*types.TypeName]model.Anchor, facts *model.Go) {
	for owner, group := range receivers {
		at := declarations[owner.Obj()]
		for method := range owner.Methods() {
			if _, found := vertices[method]; !found {
				group.gaps = append(group.gaps, model.ResponsibilityGap{Method: method.FullName(), Reason: "method_body_outside_view", At: at})
			}
		}
		name := model.TypeID(owner)
		facts.ReceiverCohesion = append(facts.ReceiverCohesion, model.ReceiverCohesion{
			Receiver: model.BoundaryEntity{Kind: "Type", Name: name, Package: owner.Obj().Pkg().Path()},
			At:       at, Components: group.components(), Gaps: group.gaps,
		})
	}
	slices.SortFunc(facts.ReceiverCohesion, func(a, b model.ReceiverCohesion) int {
		return strings.Compare(a.Receiver.Name, b.Receiver.Name)
	})
}

func appendPackageClusters(packages map[string]*responsibilityGroup, facts *model.Go) {
	for pkg, group := range packages {
		for _, component := range group.components() {
			if len(component.Members) > 1 {
				facts.PackageFunctionClusters = append(facts.PackageFunctionClusters, model.PackageFunctionCluster{Package: pkg, ResponsibilityComponent: component})
			}
		}
	}
	slices.SortFunc(facts.PackageFunctionClusters, func(a, b model.PackageFunctionCluster) int {
		return strings.Compare(a.Members[0].Entity.Name, b.Members[0].Entity.Name)
	})
}

func (v responsibilityVertex) link(target responsibilityVertex, call model.Call) {
	v.group.sets.join(v.index, target.index)
	v.group.calls = append(v.group.calls, indexedResponsibilityCall{v.index, target.index, call})
}

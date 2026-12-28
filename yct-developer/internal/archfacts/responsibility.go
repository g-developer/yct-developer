package archfacts

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"
)

type ResponsibilityMember struct {
	Entity BoundaryEntity
	At     Anchor
}

type ResponsibilityFieldUse struct {
	Method string
	Field  InterfaceField
	At     Anchor
	Access string
	Guard  *Anchor
}

type ResponsibilityGap struct {
	Method string `json:"method,omitempty"`
	Reason string `json:"reason"`
	At     Anchor `json:"at"`
}

type ResponsibilityComponent struct {
	Members []ResponsibilityMember
	Fields  []ResponsibilityFieldUse
	Calls   []Call
	Roots   []string
}

type ReceiverCohesion struct {
	Receiver   BoundaryEntity
	At         Anchor
	Components []ResponsibilityComponent
	Gaps       []ResponsibilityGap
}

type PackageFunctionCluster struct {
	Package string
	ResponsibilityComponent
}

type responsibilityGroup struct {
	members []ResponsibilityMember
	sets    componentSets
	fields  map[*types.Var]int
	uses    []indexedFieldUse
	calls   []indexedResponsibilityCall
	gaps    []ResponsibilityGap
}

type indexedFieldUse struct {
	member int
	use    ResponsibilityFieldUse
}

type indexedResponsibilityCall struct {
	from, to int
	call     Call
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

func (g *responsibilityGroup) add(src functionSource) responsibilityVertex {
	i := len(g.members)
	g.members = append(g.members, ResponsibilityMember{boundaryFunction(src), src.at})
	g.sets.parent = append(g.sets.parent, i)
	g.sets.rank = append(g.sets.rank, 0)
	return responsibilityVertex{g, i}
}

func (g *responsibilityGroup) components() []ResponsibilityComponent {
	var components []ResponsibilityComponent
	byRoot := make(map[int]int)
	for i, member := range g.members {
		root := g.sets.root(i)
		index, found := byRoot[root]
		if !found {
			index = len(components)
			byRoot[root] = index
			components = append(components, ResponsibilityComponent{})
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

func collectResponsibilities(root string, calls []callSource, functions map[string]functionSource, declarations map[*types.TypeName]Anchor, facts *Go) {
	ordered := orderedFunctions(functions)
	receivers, packages, vertices := groupResponsibilityVertices(ordered, declarations)
	methodCalls, functionCalls := indexResponsibilityCalls(calls, vertices)
	walkResponsibilityUses(root, ordered, vertices, methodCalls, functionCalls)
	appendReceiverCohesionFacts(receivers, vertices, declarations, facts)
	appendPackageClusters(packages, facts)
}

func groupResponsibilityVertices(ordered []functionSource, declarations map[*types.TypeName]Anchor) (map[*types.Named]*responsibilityGroup, map[string]*responsibilityGroup, map[*types.Func]responsibilityVertex) {
	receivers := make(map[*types.Named]*responsibilityGroup)
	packages := make(map[string]*responsibilityGroup)
	vertices := make(map[*types.Func]responsibilityVertex)
	for _, src := range ordered {
		recv := src.fn.Signature().Recv()
		if recv == nil {
			// init 没有可调用的 Go 标识，已有函数身份也不区分同包多个 init。
			if src.fn.Name() == "init" {
				continue
			}
			pkg := src.pkg.PkgPath
			if packages[pkg] == nil {
				packages[pkg] = &responsibilityGroup{}
			}
			vertices[src.fn] = packages[pkg].add(src)
			continue
		}
		owner := objectType(recv.Type())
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
		vertices[src.fn] = receivers[owner].add(src)
	}
	return receivers, packages, vertices
}

func indexResponsibilityCalls(calls []callSource, vertices map[*types.Func]responsibilityVertex) (map[*ast.CallExpr]callSource, map[*ast.FuncDecl]map[*ast.CallExpr]callSource) {
	methodCalls := make(map[*ast.CallExpr]callSource)
	functionCalls := make(map[*ast.FuncDecl]map[*ast.CallExpr]callSource)
	for _, call := range calls {
		source := vertices[call.source.fn]
		if source.group == nil {
			continue
		}
		if call.source.fn.Signature().Recv() != nil {
			methodCalls[call.expr] = call
		} else if call.Kind == "direct" && vertices[call.fn.Origin()].group == source.group {
			index := functionCalls[call.source.decl]
			if index == nil {
				index = make(map[*ast.CallExpr]callSource)
				functionCalls[call.source.decl] = index
			}
			index[call.expr] = call
		}
	}
	return methodCalls, functionCalls
}

func walkResponsibilityUses(root string, ordered []functionSource, vertices map[*types.Func]responsibilityVertex, methodCalls map[*ast.CallExpr]callSource, functionCalls map[*ast.FuncDecl]map[*ast.CallExpr]callSource) {
	for _, src := range ordered {
		v, found := vertices[src.fn]
		if !found {
			continue
		}
		if recv := src.fn.Signature().Recv(); recv != nil {
			collectReceiverUses(root, src, recv, v, vertices, methodCalls)
		} else if index := functionCalls[src.decl]; len(index) > 0 {
			visitResponsibilityBody(src, func(node ast.Node) bool {
				if expr, ok := node.(*ast.CallExpr); ok {
					if call, found := index[expr]; found {
						v.link(vertices[call.fn.Origin()], call.Call)
					}
				}
				return true
			})
		}
	}
}

func appendReceiverCohesionFacts(receivers map[*types.Named]*responsibilityGroup, vertices map[*types.Func]responsibilityVertex, declarations map[*types.TypeName]Anchor, facts *Go) {
	for owner, group := range receivers {
		at := declarations[owner.Obj()]
		for method := range owner.Methods() {
			if _, found := vertices[method]; !found {
				group.gaps = append(group.gaps, ResponsibilityGap{method.FullName(), "method_body_outside_view", at})
			}
		}
		name := typeID(owner)
		facts.ReceiverCohesion = append(facts.ReceiverCohesion, ReceiverCohesion{
			Receiver: BoundaryEntity{"Type", name, owner.Obj().Pkg().Path()},
			At:       at, Components: group.components(), Gaps: group.gaps,
		})
	}
	slices.SortFunc(facts.ReceiverCohesion, func(a, b ReceiverCohesion) int {
		return strings.Compare(a.Receiver.Name, b.Receiver.Name)
	})
}

func appendPackageClusters(packages map[string]*responsibilityGroup, facts *Go) {
	for pkg, group := range packages {
		for _, component := range group.components() {
			if len(component.Members) > 1 {
				facts.PackageFunctionClusters = append(facts.PackageFunctionClusters, PackageFunctionCluster{pkg, component})
			}
		}
	}
	slices.SortFunc(facts.PackageFunctionClusters, func(a, b PackageFunctionCluster) int {
		return strings.Compare(a.Members[0].Entity.Name, b.Members[0].Entity.Name)
	})
}

func (v responsibilityVertex) link(target responsibilityVertex, call Call) {
	v.group.sets.join(v.index, target.index)
	v.group.calls = append(v.group.calls, indexedResponsibilityCall{v.index, target.index, call})
}

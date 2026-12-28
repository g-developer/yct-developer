package archgraph

import (
	"cmp"
	"slices"
	"sort"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

type RoleEvidence struct {
	Package string           `json:"package"`
	Role    string           `json:"role"`
	At      archfacts.Anchor `json:"at"`
}

type ImportSCC struct {
	Packages []string           `json:"packages"`
	Edges    []archfacts.Import `json:"edges"`
}

type EnumDispatch struct {
	Type  string               `json:"type"`
	Sites []archfacts.Dispatch `json:"sites"`
}

type ProtocolInterpretation struct {
	Field string               `json:"field"`
	Sites []archfacts.Protocol `json:"sites"`
}

type ConcreteDependency struct {
	Type        string           `json:"type"`
	Declaration archfacts.Anchor `json:"declaration"`
	Use         archfacts.Anchor `json:"use"`
	Path        IOPath           `json:"path"`
}

type Topology struct {
	Imports              []archfacts.Import       `json:"resolved_imports"`
	ImportSCCs           []ImportSCC              `json:"import_sccs"`
	Roles                []RoleEvidence           `json:"package_roles"`
	IO                   []IOPath                 `json:"conditional_io"`
	ConcreteDependencies []ConcreteDependency     `json:"conditional_concrete_dependencies,omitempty"`
	Ports                []archfacts.Binding      `json:"assembled_ports"`
	Interfaces           []archfacts.InterfaceUse `json:"consumer_interfaces"`
	Dispatch             []EnumDispatch           `json:"enum_dispatch"`
	Matrix               []archfacts.Transition   `json:"observed_state_matrix"`
	StateWrites          []archfacts.StateWrite   `json:"cross_package_state_writes"`
	DTO                  []archfacts.DTOFlow      `json:"dto_flows"`
	Protocols            []ProtocolInterpretation `json:"protocol_interpretations"`
	UnresolvedCalls      []archfacts.Call         `json:"unresolved_call_targets"`
}

func Build(facts archfacts.Go) Topology {
	out := Topology{
		Imports: facts.Imports, ImportSCCs: importSCCs(facts.Imports), IO: ConditionalIO(facts),
		Ports: facts.Bindings, Interfaces: facts.Interfaces, StateWrites: facts.StateWrites,
		Matrix: facts.Transitions, DTO: facts.DTOFlows,
	}
	out.ConcreteDependencies = concreteDependencies(out.IO, facts.ConcreteUses)
	collectTopologyRolesAndCalls(facts, &out)
	appendStateWriteRolesAndMatrix(facts, &out)
	out.Dispatch = groupEnumDispatch(facts.Dispatch)
	groupProtocolInterpretations(facts, &out)
	return out
}

func (t *Topology) addRole(pkg, role string, at archfacts.Anchor) {
	t.Roles = append(t.Roles, RoleEvidence{pkg, role, at})
}

func collectTopologyRolesAndCalls(facts archfacts.Go, out *Topology) {
	for _, route := range out.IO {
		out.addRole(route.Entry.Package, "conditional_control", *route.Edges[0].Guard)
	}
	for _, call := range facts.Calls {
		switch call.Kind {
		case "concrete_io":
			out.addRole(facts.Functions[call.From].Package, "concrete_io", call.At)
		case "interface", "unresolved", "reflective":
			out.UnresolvedCalls = append(out.UnresolvedCalls, call)
		}
	}
	for _, port := range out.Ports {
		out.addRole(facts.Functions[port.Dispatch.From].Package, "port_consumer", port.Dispatch.At)
		out.addRole(facts.Functions[port.Adapter].Package, "bound_adapter", port.Implementation)
		out.addRole(facts.Functions[port.Assembly.From].Package, "assembly", port.Assembly.At)
	}
	for _, flow := range out.DTO {
		out.addRole(facts.Functions[flow.Boundary.From].Package, "json_boundary", flow.Boundary.At)
	}
}

func appendStateWriteRolesAndMatrix(facts archfacts.Go, out *Topology) {
	for _, write := range out.StateWrites {
		out.addRole(facts.Functions[write.Edge.From].Package, "state_routing", write.Routing.From.At)
		out.addRole(facts.Functions[write.Edge.To].Package, "state_write", *write.Write.WriteAt)
		row := write.Write
		if row.From == nil {
			row.From = write.Routing.From
		}
		if row.Event == nil {
			row.Event = write.Routing.Event
		}
		row.Guards = append(slices.Clone(write.Routing.Guards), row.Guards...)
		out.Matrix = append(out.Matrix, row)
	}
}

func groupEnumDispatch(sites []archfacts.Dispatch) []EnumDispatch {
	dispatch := make(map[string][]archfacts.Dispatch, len(sites))
	for _, site := range sites {
		dispatch[site.Type] = append(dispatch[site.Type], site)
	}
	out := make([]EnumDispatch, 0, len(dispatch))
	for named, grouped := range dispatch {
		out = append(out, EnumDispatch{named, grouped})
	}
	slices.SortFunc(out, func(a, b EnumDispatch) int { return cmp.Compare(a.Type, b.Type) })
	return out
}

func groupProtocolInterpretations(facts archfacts.Go, out *Topology) {
	protocol := make(map[string][]archfacts.Protocol, len(facts.Protocols))
	for _, site := range facts.Protocols {
		protocol[site.Field] = append(protocol[site.Field], site)
		out.addRole(facts.Functions[site.Function].Package, "protocol_interpreter", site.At)
	}
	out.Protocols = make([]ProtocolInterpretation, 0, len(protocol))
	for field, sites := range protocol {
		out.Protocols = append(out.Protocols, ProtocolInterpretation{field, sites})
	}
	slices.SortFunc(out.Protocols, func(a, b ProtocolInterpretation) int { return cmp.Compare(a.Field, b.Field) })
}

func concreteDependencies(paths []IOPath, uses []archfacts.ConcreteUse) []ConcreteDependency {
	byCall := make(map[archfacts.Call]archfacts.ConcreteUse, len(uses))
	for _, use := range uses {
		byCall[use.Call] = use
	}
	var out []ConcreteDependency
	for _, path := range paths {
		first := path.Edges[0]
		use, ok := byCall[first]
		if !ok || slices.ContainsFunc(path.Edges[1:len(path.Edges)-1], func(edge archfacts.Call) bool {
			return edge.Package != first.Package
		}) {
			continue
		}
		out = append(out, ConcreteDependency{use.Type, use.Declaration, use.Use, path})
	}
	return out
}

// importSCCs computes strongly connected components over import edges only.
func importSCCs(edges []archfacts.Import) []ImportSCC {
	input, reverse, nodes := buildImportAdjacency(edges)
	finish := kosarajuFinishOrder(nodes, input)
	out, components := collectSCCGroups(finish, input, reverse)
	for _, edge := range edges {
		if i := components[edge.From]; i > 0 && components[edge.To] == i {
			out[i-1].Edges = append(out[i-1].Edges, edge)
		}
	}
	return out
}

func buildImportAdjacency(edges []archfacts.Import) (map[string][]string, map[string][]string, []string) {
	input := make(map[string][]string, len(edges))
	reverse := make(map[string][]string, len(edges))
	for _, edge := range edges {
		input[edge.From] = append(input[edge.From], edge.To)
		reverse[edge.To] = append(reverse[edge.To], edge.From)
	}
	nodes := make([]string, 0, len(input))
	for name := range input {
		nodes = append(nodes, name)
	}
	sort.Strings(nodes)
	return input, reverse, nodes
}

func kosarajuFinishOrder(nodes []string, input map[string][]string) []string {
	seen := make(map[string]bool, len(nodes))
	finish := make([]string, 0, len(nodes))
	var visit func(string)
	visit = func(node string) {
		if seen[node] {
			return
		}
		seen[node] = true
		for _, next := range input[node] {
			visit(next)
		}
		finish = append(finish, node)
	}
	for _, node := range nodes {
		visit(node)
	}
	return finish
}

func collectSCCGroups(finish []string, input, reverse map[string][]string) ([]ImportSCC, map[string]int) {
	seen := make(map[string]bool, len(finish))
	components := make(map[string]int)
	var out []ImportSCC
	var gather func(string, *[]string)
	gather = func(node string, group *[]string) {
		if seen[node] {
			return
		}
		seen[node] = true
		*group = append(*group, node)
		for _, next := range reverse[node] {
			gather(next, group)
		}
	}
	for _, node := range slices.Backward(finish) {
		var group []string
		gather(node, &group)
		if len(group) < 2 && !(len(group) == 1 && slices.Contains(input[node], node)) {
			continue
		}
		sort.Strings(group)
		for _, pkg := range group {
			components[pkg] = len(out) + 1
		}
		out = append(out, ImportSCC{Packages: group})
	}
	return out, components
}

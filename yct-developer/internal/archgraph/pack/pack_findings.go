package pack

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

type findingCollector struct {
	viewID string
	out    []Finding
	seen   map[string]bool
}

func (c *findingCollector) add(kind, subject string, anchors ...archfacts.Anchor) {
	unique := make([]archfacts.Anchor, 0, len(anchors))
	for _, at := range anchors {
		if !slices.Contains(unique, at) {
			unique = append(unique, at)
		}
	}
	key, err := json.Marshal([]any{c.viewID, kind, subject, unique})
	if err != nil {
		return
	}
	id := "topology_" + view.Digest(key)
	if !c.seen[id] {
		c.seen[id] = true
		c.out = append(c.out, Finding{id, kind, subject, unique})
	}
}

func (p *TopologyEvidencePack) deriveFindings() []Finding {
	c := &findingCollector{viewID: p.Identity, seen: make(map[string]bool)}
	appendIOFindings(c, p.Topology.IO, p.Topology.ConcreteDependencies)
	appendPortAndInterfaceFindings(c, p.Topology.Ports, p.Topology.Interfaces)
	appendDispatchAndStateFindings(c, p.Topology.Dispatch, p.Topology.StateWrites, p.Topology.Matrix)
	appendDTOProtocolAndSCCFindings(c, p.Topology.DTO, p.Topology.Protocols, p.Topology.ImportSCCs)
	return c.out
}

func appendIOFindings(c *findingCollector, ioPaths []IOPath, deps []ConcreteDependency) {
	for _, path := range ioPaths {
		c.add("conditional_concrete_io", path.Entry.ID, ioPathAnchors(path.Entry.At, path.Edges)...)
	}
	for _, dep := range deps {
		anchors := append([]archfacts.Anchor{dep.Path.Entry.At, dep.Use, dep.Declaration}, callListAnchors(dep.Path.Edges)...)
		c.add("conditional_concrete_dependency", dep.Path.Entry.ID+" → "+dep.Type, anchors...)
	}
}

func ioPathAnchors(entryAt archfacts.Anchor, edges []archfacts.Call) []archfacts.Anchor {
	return append([]archfacts.Anchor{entryAt}, callListAnchors(edges)...)
}

func callListAnchors(edges []archfacts.Call) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, 2*len(edges))
	for _, edge := range edges {
		anchors = append(anchors, CallAnchors(edge)...)
	}
	return anchors
}

func appendPortAndInterfaceFindings(c *findingCollector, ports []archfacts.Binding, ifaces []archfacts.InterfaceUse) {
	for _, port := range ports {
		anchors := append(CallAnchors(port.Dispatch), CallAnchors(port.Assembly)...)
		c.add("assembled_port", port.Dispatch.From, append(anchors, port.Implementation)...)
	}
	for _, use := range ifaces {
		c.add("consumer_interface_usage", use.Consumer+" → "+use.Interface, interfaceUseAnchors(use)...)
	}
}

func interfaceUseAnchors(use archfacts.InterfaceUse) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, 1+len(use.Used))
	anchors = append(anchors, use.Declaration)
	for _, method := range use.Used {
		anchors = append(anchors, method.At)
	}
	return anchors
}

func appendDispatchAndStateFindings(c *findingCollector, dispatches []EnumDispatch, writes []archfacts.StateWrite, matrix []archfacts.Transition) {
	for _, dispatch := range dispatches {
		c.add("named_enum_dispatch", dispatch.Type, enumDispatchAnchors(dispatch.Sites)...)
	}
	for _, write := range writes {
		anchors := append(TransitionAnchors(write.Routing), CallAnchors(write.Edge)...)
		c.add("cross_package_state_write", write.Edge.From+" → "+write.Edge.To, append(anchors, TransitionAnchors(write.Write)...)...)
	}
	for _, row := range matrix {
		c.add("observed_state_transition", row.Function, TransitionAnchors(row)...)
	}
}

func enumDispatchAnchors(sites []archfacts.Dispatch) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, len(sites)*2)
	for _, site := range sites {
		anchors = append(anchors, site.At)
		for _, declaredCase := range site.Cases {
			anchors = append(anchors, declaredCase.At)
		}
	}
	return anchors
}

func appendDTOProtocolAndSCCFindings(c *findingCollector, dtos []archfacts.DTOFlow, protocols []ProtocolInterpretation, sccs []ImportSCC) {
	for _, flow := range dtos {
		anchors := append(CallAnchors(flow.Boundary), CallAnchors(flow.Crossing)...)
		if flow.Mapping != nil {
			anchors = append(anchors, *flow.Mapping)
		}
		from, to := flow.WireType, flow.ConsumerType
		if flow.Direction == "outbound" {
			from, to = to, from
		}
		c.add("dto_"+flow.Direction+"_"+flow.Transfer, from+" → "+to, anchors...)
	}
	for _, interpretation := range protocols {
		c.add("external_protocol_interpretation", interpretation.Field, protocolSiteAnchors(interpretation.Sites)...)
	}
	for _, group := range sccs {
		c.add("import_scc", strings.Join(group.Packages, ", "), sccEdgeAnchors(group.Edges)...)
	}
}

func protocolSiteAnchors(sites []archfacts.Protocol) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, 2*len(sites))
	for _, site := range sites {
		anchors = append(anchors, site.FieldAt, site.At)
	}
	return anchors
}

func sccEdgeAnchors(edges []archfacts.Import) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, len(edges))
	for _, edge := range edges {
		anchors = append(anchors, edge.At)
	}
	return anchors
}

func TransitionAnchors(transition archfacts.Transition) []archfacts.Anchor {
	out := make([]archfacts.Anchor, 0, 4+len(transition.Guards))
	for _, value := range []*archfacts.EnumCase{transition.From, transition.Event, transition.To} {
		if value != nil {
			out = append(out, value.At)
		}
	}
	for _, guard := range transition.Guards {
		out = append(out, guard.At)
	}
	if transition.WriteAt != nil {
		out = append(out, *transition.WriteAt)
	}
	return out
}

func CallAnchors(call archfacts.Call) []archfacts.Anchor {
	out := []archfacts.Anchor{call.At}
	if call.Guard != nil {
		out = append(out, *call.Guard)
	}
	return out
}

func (t Topology) otherAnchors() []archfacts.Anchor {
	out := make([]archfacts.Anchor, 0, len(t.UnresolvedCalls)+len(t.Imports)+len(t.Roles))
	for _, call := range t.UnresolvedCalls {
		out = append(out, CallAnchors(call)...)
	}
	for _, edge := range t.Imports {
		out = append(out, edge.At)
	}
	for _, role := range t.Roles {
		out = append(out, role.At)
	}
	return out
}

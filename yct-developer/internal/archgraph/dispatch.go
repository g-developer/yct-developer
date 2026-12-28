package archgraph

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

type DispatchSite struct {
	Source string           `json:"source"`
	At     archfacts.Anchor `json:"at"`
}

type DispatchEvidence struct {
	Discriminator string              `json:"discriminator"`
	Form          string              `json:"form"`
	Site          DispatchSite        `json:"site"`
	Case          *archfacts.EnumCase `json:"case,omitempty"`
	Value         string              `json:"value,omitempty"`
}

type SemanticAuditCandidate struct {
	Rule          string         `json:"rule"`
	Outcome       string         `json:"outcome"`
	Discriminator string         `json:"discriminator,omitempty"`
	Sites         []DispatchSite `json:"sites"`
	Packages      []string       `json:"packages,omitempty"`
	Methods       []string       `json:"methods,omitempty"`
	Consumers     []string       `json:"consumers,omitempty"`
	Evidence      []string       `json:"evidence,omitempty"`
}

type dispatchGroup struct {
	discriminator string
	packages      map[string]bool
	sites         []DispatchSite
}

type dispatchRouteKey struct {
	Value  string
	Target string
}

type dispatchProjector struct {
	graph  *SemanticGraph
	entity func(kind, name, module string) string
	groups map[string]*dispatchGroup
	keyBuf bytes.Buffer
	keyEnc *json.Encoder
}

func projectDispatches(g *SemanticGraph, facts []archfacts.BehavioralDispatch, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = dispatchEvidenceVersion
	projector := &dispatchProjector{
		graph:  g,
		entity: entity,
		groups: make(map[string]*dispatchGroup),
	}
	projector.keyEnc = json.NewEncoder(&projector.keyBuf)
	projector.keyEnc.SetEscapeHTML(false)
	for _, fact := range facts {
		projector.projectFact(fact)
	}
	appendScatteredDispatchCandidates(g, projector.groups)
}

func (p *dispatchProjector) projectFact(fact archfacts.BehavioralDispatch) {
	source := p.entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package)
	discriminator := p.entity(fact.Discriminator.Kind, fact.Discriminator.Name, fact.Discriminator.Package)
	site := DispatchSite{source, fact.At}
	evidence := DispatchEvidence{Discriminator: discriminator, Form: fact.Form, Site: site}
	if fact.Reason != "" {
		p.appendUnknownEdge(fact, source, evidence)
		return
	}
	routes, targetCount := p.projectRoutes(fact, source, evidence)
	if targetCount < 2 || len(routes) != len(fact.Routes) {
		return
	}
	slices.SortFunc(routes, func(a, b dispatchRouteKey) int { return strings.Compare(a.Value, b.Value) })
	// 声明位置区分同包内的同名局部类型。常量按实际值归并。
	p.keyBuf.Reset()
	err := p.keyEnc.Encode(struct {
		Type  string
		Decl  archfacts.Anchor
		Route []dispatchRouteKey
	}{discriminator, fact.TypeAt, routes})
	if err != nil {
		return
	}
	key := strings.TrimSuffix(p.keyBuf.String(), "\n")
	group := p.groups[key]
	if group == nil {
		group = &dispatchGroup{discriminator: discriminator, packages: make(map[string]bool)}
		p.groups[key] = group
	}
	group.packages[fact.Source.Package] = true
	group.sites = append(group.sites, site)
}

func (p *dispatchProjector) appendUnknownEdge(fact archfacts.BehavioralDispatch, source string, evidence DispatchEvidence) {
	anchors := []archfacts.Anchor{fact.TypeAt}
	if fact.LookupAt.File != "" {
		anchors = append(anchors, fact.LookupAt, fact.CallAt)
	} else {
		anchors = append(anchors, fact.At)
	}
	if fact.PrefixAt.File != "" {
		anchors = append(anchors, fact.PrefixAt)
	}
	edge := semanticEdge("Dispatches", source, "", "go-enum-"+fact.Form, anchors).withUnknown(fact.Reason)
	edge.Dispatch, edge.EvidenceVersion = &evidence, dispatchEvidenceVersion
	p.graph.Edges = append(p.graph.Edges, edge)
}

func (p *dispatchProjector) projectRoutes(fact archfacts.BehavioralDispatch, source string, evidence DispatchEvidence) ([]dispatchRouteKey, int) {
	routes := make([]dispatchRouteKey, 0, len(fact.Routes))
	targets := make(map[string]bool, len(fact.Routes))
	for _, route := range fact.Routes {
		target := ""
		if route.Reason == "" {
			target = p.entity(route.Target.Kind, route.Target.Name, route.Target.Package)
			routes = append(routes, dispatchRouteKey{route.Value, target})
			targets[target] = true
		}
		anchors := []archfacts.Anchor{fact.TypeAt, fact.At, route.Case.At, route.CallAt, route.TargetAt}
		edge := semanticEdge("Dispatches", source, target, "go-enum-"+fact.Form, anchors).withUnknown(route.Reason)
		detail := evidence
		detail.Case, detail.Value = &route.Case, route.Value
		edge.Dispatch, edge.EvidenceVersion = &detail, dispatchEvidenceVersion
		p.graph.Edges = append(p.graph.Edges, edge)
	}
	return routes, len(targets)
}

func appendScatteredDispatchCandidates(g *SemanticGraph, groups map[string]*dispatchGroup) {
	keys := make([]string, 0, len(groups))
	for key, group := range groups {
		if len(group.packages) > 1 || dispatchSiteFileCount(group.sites) >= 2 {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		group := groups[key]
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.scattered_behavioral_dispatch", Outcome: "probable_violation",
			Discriminator: group.discriminator, Sites: group.sites,
		})
	}
}

func dispatchSiteFileCount(sites []DispatchSite) int {
	files := make(map[string]bool, len(sites))
	for _, site := range sites {
		if site.At.File != "" {
			files[site.At.File] = true
		}
	}
	return len(files)
}

package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const httpTransportGraphVersion = "semantic-graph/7"
const httpTransportEvidenceVersion = "go-http-transport-source/1"
const httpRequestGraphVersion = "semantic-graph/8"
const httpRequestEvidenceVersion = "go-http-request-origin/1"

func projectHTTPTransports(g *SemanticGraph, facts []archfacts.HTTPTransportFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = httpTransportGraphVersion
	for _, fact := range facts {
		source := entity(fact.Client.Kind, fact.Client.Name, fact.Client.Package)
		target := ""
		if fact.Source.Name != "" {
			target = entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package)
		}
		edge := semanticEdge("DependsOn", source, target, "go-http-client-construction", fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "net/http", httpTransportEvidenceVersion
		edge.HTTPTransport = &fact.Detail
		g.Edges = append(g.Edges, edge)
	}
}

func projectHTTPRequests(g *SemanticGraph, facts []archfacts.HTTPRequestFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = httpRequestGraphVersion
	for _, fact := range facts {
		source := entity(fact.Caller.Kind, fact.Caller.Name, fact.Caller.Package)
		target := ""
		if fact.Client.Name != "" {
			target = entity(fact.Client.Kind, fact.Client.Name, fact.Client.Package)
		}
		edge := semanticEdge("DependsOn", source, target, "go-http-client-request", fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "net/http", httpRequestEvidenceVersion
		edge.HTTPRequest = &fact.Detail
		g.Edges = append(g.Edges, edge)
	}
}

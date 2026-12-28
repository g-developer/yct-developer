package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const subprocessContextGraphVersion = "semantic-graph/12"
const subprocessContextEvidenceVersion = "go-subprocess-context-origin/1"
const subprocessContextScope = "go-subprocess-context-origin"

type SubprocessContextEvidence struct {
	Constructor string `json:"constructor"`
	Origin      string `json:"context_origin"`
	Outcome     string `json:"evaluation_outcome"`
}

func projectSubprocessContexts(g *SemanticGraph, facts []archfacts.SubprocessContextFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = subprocessContextGraphVersion
	for _, fact := range facts {
		source := entity(fact.Function.Kind, fact.Function.Name, fact.Function.Package)
		target := entity(fact.Command.Kind, fact.Command.Name, fact.Command.Package)
		edge := semanticEdge("Constructs", source, target, subprocessContextScope, fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "os/exec", subprocessContextEvidenceVersion
		edge.CommandContext = &SubprocessContextEvidence{fact.Constructor, fact.Origin, "insufficient_evidence"}
		g.Edges = append(g.Edges, edge)
	}
}

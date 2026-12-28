package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const loopFileCloseGraphVersion = "semantic-graph/10"
const loopFileCloseEvidenceVersion = "go-loop-file-close/1"
const loopFileCloseScope = "go-loop-file-deferred-close"

type LoopFileCloseEvidence struct {
	Invocation string `json:"invocation"`
	Outcome    string `json:"evaluation_outcome"`
}

func projectLoopFileCloses(g *SemanticGraph, facts []archfacts.LoopFileCloseFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = loopFileCloseGraphVersion
	for _, fact := range facts {
		source := entity(fact.Function.Kind, fact.Function.Name, fact.Function.Package)
		target := ""
		if fact.File.Name != "" {
			target = entity(fact.File.Kind, fact.File.Name, fact.File.Package)
		}
		edge := semanticEdge("Releases", source, target, loopFileCloseScope, fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "os", loopFileCloseEvidenceVersion
		edge.LoopFileClose = &LoopFileCloseEvidence{
			Invocation: "owning_function_exit_if_registered",
			Outcome:    "insufficient_evidence",
		}
		g.Edges = append(g.Edges, edge)
	}
}

package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const fileCloseResultGraphVersion = "semantic-graph/11"
const fileCloseResultEvidenceVersion = "go-file-close-result/1"
const fileCloseResultScope = "go-file-close-result"

type FileCloseResultEvidence struct {
	Mode    string `json:"open_mode"`
	Result  string `json:"close_result"`
	Outcome string `json:"evaluation_outcome"`
}

func projectFileCloseResults(g *SemanticGraph, facts []archfacts.FileCloseResultFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = fileCloseResultGraphVersion
	for _, fact := range facts {
		source := entity(fact.Function.Kind, fact.Function.Name, fact.Function.Package)
		target := ""
		if fact.File.Name != "" {
			target = entity(fact.File.Kind, fact.File.Name, fact.File.Package)
		}
		outcome := "insufficient_evidence"
		if fact.Mode == "read_only" {
			outcome = "not_applicable"
		}
		edge := semanticEdge("Releases", source, target, fileCloseResultScope, fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "os", fileCloseResultEvidenceVersion
		edge.FileCloseResult = &FileCloseResultEvidence{fact.Mode, fact.Result, outcome}
		g.Edges = append(g.Edges, edge)
	}
}

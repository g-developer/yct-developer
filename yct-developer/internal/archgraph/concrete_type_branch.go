package archgraph

import (
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

const concreteTypeBranchVersion = "go-concrete-type-branch/1"
const concreteTypeBranchScope = "go-type-switch-state-write"
const concreteTypeBranchRule = "arch.lsp.concrete_type_branch_on_abstraction"

type TypeBranchEvidence struct {
	Abstraction string            `json:"abstraction,omitempty"`
	CaseAt      *archfacts.Anchor `json:"case_at,omitempty"`
	WriteAt     *archfacts.Anchor `json:"write_at,omitempty"`
	Value       string            `json:"value,omitempty"`
}

func projectConcreteTypeBranches(g *SemanticGraph, facts []archfacts.ConcreteTypeBranch, entity func(kind, name, module string) string) {
	for _, fact := range facts {
		source := entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package)
		detail := TypeBranchEvidence{}
		if a := fact.Abstraction; a.Name != "" {
			detail.Abstraction = entity(a.Kind, a.Name, a.Package)
		}
		if fact.Reason != "" {
			edge := semanticEdge("Dispatches", source, "", concreteTypeBranchScope, fact.Anchors).withUnknown(fact.Reason)
			edge.TypeBranch, edge.EvidenceVersion = &detail, concreteTypeBranchVersion
			g.Edges = append(g.Edges, edge)
			continue
		}
		sites := []DispatchSite{{source, fact.Anchors[0]}}
		for _, witness := range fact.Witnesses {
			target := entity(witness.Type.Kind, witness.Type.Name, witness.Type.Package)
			anchors := append(slices.Clone(fact.Anchors), witness.CaseAt, witness.TypeAt, witness.WriteAt)
			edge := semanticEdge("Dispatches", source, target, concreteTypeBranchScope, anchors)
			route := detail
			route.CaseAt, route.WriteAt, route.Value = &witness.CaseAt, &witness.WriteAt, witness.Value
			edge.Field, edge.TypeBranch, edge.EvidenceVersion = &fact.Field, &route, concreteTypeBranchVersion
			g.Edges = append(g.Edges, edge)
			sites = append(sites, DispatchSite{target, witness.CaseAt}, DispatchSite{source, witness.WriteAt})
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: concreteTypeBranchRule, Outcome: "probable_violation", Discriminator: detail.Abstraction, Sites: sites,
		})
	}
}

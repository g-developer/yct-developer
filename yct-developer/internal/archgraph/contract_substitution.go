package archgraph

import (
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

const contractSubstitutionVersion = "semantic-graph/5"
const stubbedContractRule = "arch.lsp.stubbed_contract_implementation"
const writerPostconditionVersion = "go-io-writer-short-write/1"
const writerPostconditionRule = "arch.lsp.postcondition_contract_break"

type PostconditionAssessment struct {
	Rule    string `json:"rule"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}

func projectContractSubstitutions(g *SemanticGraph, facts []archfacts.ContractSubstitution, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = contractSubstitutionVersion
	for _, fact := range facts {
		entry := entity(fact.Entry.Kind, fact.Entry.Name, fact.Entry.Package)
		source, target := entry, ""
		if port := fact.Port; port.Name != "" {
			source = entity(port.Kind, port.Name, port.Package)
		}
		if implementation := fact.Implementation; implementation.Name != "" {
			target = entity(implementation.Kind, implementation.Name, implementation.Package)
		}
		edge := semanticEdge("Dispatches", source, target, "go-production-field-dispatch", slices.Compact(slices.Clone(fact.Anchors))).withUnknown(fact.Reason)
		edge.EvidenceVersion = contractSubstitutionVersion
		edge.Field, edge.AssemblyAt = &fact.Injection.Field, fact.Injection.AssemblyAt
		edge.Constructor = "Constructor:" + fact.Injection.Constructor // 已由对应 Injects 边建立。
		if post := fact.Writer; post != nil {
			edge.FrameworkOrigin, edge.EvidenceVersion = "io", writerPostconditionVersion
			switch {
			case post.Return.File != "":
				edge.Postcondition = &PostconditionAssessment{writerPostconditionRule, "confirmed_violation", ""}
				g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
					Rule: writerPostconditionRule, Outcome: "confirmed_violation", Discriminator: "io.Writer.Write",
					Sites: []DispatchSite{{entry, fact.Invocation}, {source, post.Use}, {target, post.Method}, {target, post.Guard}, {target, post.Return}},
				})
			case post.Reason != "":
				edge.Postcondition = &PostconditionAssessment{writerPostconditionRule, "insufficient_evidence", post.Reason}
			}
		}
		g.Edges = append(g.Edges, edge)
		if fact.Panic.File != "" {
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: stubbedContractRule, Outcome: "confirmed_violation",
				Sites: []DispatchSite{{entry, fact.Invocation}, {target, fact.Panic}},
			})
		}
	}
}

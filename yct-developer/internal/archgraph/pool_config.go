package archgraph

import (
	"slices"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

const poolConfigGraphVersion = "semantic-graph/6"
const poolConfigEvidenceVersion = "go-sql-pool-config/1"
const poolConfigRule = "net.dbpool.instance_param_contradiction"

type PoolConfigEvidence struct {
	MaxOpen         archfacts.PoolConfigValue `json:"max_open"`
	MaxIdle         archfacts.PoolConfigValue `json:"max_idle"`
	ConstructorCall *archfacts.Anchor         `json:"constructor_call,omitempty"`
	Constructor     *archfacts.Anchor         `json:"constructor,omitempty"`
	Outcome         string                    `json:"evaluation_outcome,omitempty"`
	EffectiveRule   string                    `json:"effective_rule,omitempty"`
}

func projectPoolConfigs(g *SemanticGraph, facts []archfacts.PoolConfigFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = poolConfigGraphVersion
	for _, fact := range facts {
		source := entity(fact.Caller.Kind, fact.Caller.Name, fact.Caller.Package)
		target := ""
		if fact.Receiver.Name != "" {
			target = entity(fact.Receiver.Kind, fact.Receiver.Name, fact.Receiver.Package)
		}
		anchors := slices.Compact(slices.Clone(fact.Anchors))
		edge := semanticEdge("DependsOn", source, target, "go-local-sql-pool-configuration", anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "database/sql", poolConfigEvidenceVersion
		detail := &PoolConfigEvidence{
			MaxOpen: fact.Open, MaxIdle: fact.Idle,
			ConstructorCall: fact.ConstructorCall, Constructor: fact.Constructor,
		}
		switch {
		case fact.Reason != "":
			detail.Outcome = "insufficient_evidence"
		case *fact.Open.Declared > 0 && *fact.Idle.Declared > *fact.Open.Declared:
			detail.Outcome = "confirmed_violation"
			detail.EffectiveRule = "After both setters complete without intervening pool changes, database/sql keeps the idle limit at or below the declared positive open limit."
		}
		edge.PoolConfig = detail
		g.Edges = append(g.Edges, edge)
		if detail.Outcome != "" {
			sites := make([]DispatchSite, 0, len(anchors))
			for _, at := range anchors {
				sites = append(sites, DispatchSite{source, at})
			}
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: poolConfigRule, Outcome: detail.Outcome, Discriminator: target, Sites: sites,
			})
		}
	}
}

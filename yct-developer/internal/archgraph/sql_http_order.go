package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const sqlHTTPOrderGraphVersion = "semantic-graph/9"
const sqlHTTPOrderEvidenceVersion = "go-sql-http-source-order/1"
const sqlHTTPOrderScope = "go-sql-transaction-http-source-order"

type SQLHTTPOrderEvidence struct {
	LocalHoldState string `json:"local_hold_state"`
	Outcome        string `json:"evaluation_outcome"`
}

func projectSQLHTTPOrders(g *SemanticGraph, facts []archfacts.SQLHTTPOrderFact, entity func(kind, name, module string) string) {
	if len(facts) == 0 {
		return
	}
	g.Version = sqlHTTPOrderGraphVersion
	for _, fact := range facts {
		source := entity(fact.Transaction.Kind, fact.Transaction.Name, fact.Transaction.Package)
		target := entity(fact.Method.Kind, fact.Method.Name, fact.Method.Package)
		edge := semanticEdge("DependsOn", source, target, sqlHTTPOrderScope, fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin, edge.EvidenceVersion = "database/sql", sqlHTTPOrderEvidenceVersion
		edge.SQLHTTPOrder = &SQLHTTPOrderEvidence{
			LocalHoldState: fact.HoldState,
			Outcome:        "insufficient_evidence",
		}
		g.Edges = append(g.Edges, edge)
	}
}

package archgraph

import "github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"

const responsibilityClusterVersion = "responsibility-clusters/1"

type ResponsibilityClusterFacts struct {
	Version          string                    `json:"version"`
	Receivers        []ReceiverComponents      `json:"receivers"`
	PackageFunctions []PackageComponents       `json:"package_functions"`
	AuditCandidates  []ResponsibilityCandidate `json:"audit_candidates,omitempty"`
}

type ResponsibilityCandidate struct {
	Rule     string `json:"rule"`
	Outcome  string `json:"outcome"`
	Receiver string `json:"receiver"`
}

type ReceiverComponents struct {
	Receiver   string                        `json:"receiver"`
	At         archfacts.Anchor              `json:"at"`
	LCOM4      int                           `json:"lcom4"`
	Components []ResponsibilityComponent     `json:"components"`
	Gaps       []archfacts.ResponsibilityGap `json:"gaps,omitempty"`
}

type PackageComponents struct {
	Package string `json:"package"`
	ResponsibilityComponent
}

type ResponsibilityComponent struct {
	Members   []ResponsibilitySite     `json:"members"`
	FieldUses []ResponsibilityFieldUse `json:"field_uses,omitempty"`
	Calls     []SemanticEdge           `json:"calls,omitempty"`
	Roots     []string                 `json:"roots,omitempty"`
}

type ResponsibilitySite struct {
	Entity string           `json:"entity"`
	At     archfacts.Anchor `json:"at"`
}

type ResponsibilityFieldUse struct {
	Method string                   `json:"method"`
	Field  archfacts.InterfaceField `json:"field"`
	At     archfacts.Anchor         `json:"at"`
	Access string                   `json:"access"`
	Guard  *archfacts.Anchor        `json:"guard,omitempty"`
}

func projectResponsibilities(g *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) {
	if len(facts.ReceiverCohesion) == 0 && len(facts.PackageFunctionClusters) == 0 {
		return
	}
	out := &ResponsibilityClusterFacts{
		Version: responsibilityClusterVersion, Receivers: make([]ReceiverComponents, 0, len(facts.ReceiverCohesion)), PackageFunctions: make([]PackageComponents, 0, len(facts.PackageFunctionClusters)),
	}
	for _, row := range facts.ReceiverCohesion {
		fact, candidate := projectReceiverCohesion(row, facts.TypeCoverage, entity)
		out.Receivers = append(out.Receivers, fact)
		if candidate {
			out.AuditCandidates = append(out.AuditCandidates, ResponsibilityCandidate{
				Rule: "arch.cohesion.lcom4_disjoint_responsibilities", Outcome: "probable_violation", Receiver: fact.Receiver,
			})
		}
	}
	for _, row := range facts.PackageFunctionClusters {
		out.PackageFunctions = append(out.PackageFunctions, PackageComponents{
			Package: row.Package, ResponsibilityComponent: projectResponsibilityComponent(row.ResponsibilityComponent, "go-package-direct-call", entity),
		})
	}
	g.Responsibilities = out
}

func projectReceiverCohesion(row archfacts.ReceiverCohesion, typeCoverage map[string]archfacts.CoverageState, entity func(kind, name, module string) string) (ReceiverComponents, bool) {
	receiver := entity(row.Receiver.Kind, row.Receiver.Name, row.Receiver.Package)
	fact := ReceiverComponents{
		Receiver:   receiver,
		At:         row.At,
		LCOM4:      len(row.Components),
		Gaps:       make([]archfacts.ResponsibilityGap, 0, len(row.Gaps)),
		Components: make([]ResponsibilityComponent, 0, len(row.Components)),
	}
	for _, gap := range row.Gaps {
		gap.Method = entity("Method", gap.Method, row.Receiver.Package)
		fact.Gaps = append(fact.Gaps, gap)
	}
	independentUpdates := 0
	for _, component := range row.Components {
		fact.Components = append(fact.Components, projectResponsibilityComponent(component, "go-same-receiver-call", entity))
		if hasIndependentStateOperation(component.Fields) {
			independentUpdates++
		}
	}
	// 所有直接共享的字段已归并。各组件还需独立的状态操作，且视图无已知缺口。
	candidate := fact.LCOM4 > 1 && independentUpdates == fact.LCOM4 && len(fact.Gaps) == 0 &&
		typeCoverage[row.Receiver.Package] == archfacts.Complete
	return fact, candidate
}

func hasIndependentStateOperation(uses []archfacts.ResponsibilityFieldUse) bool {
	first := make(map[archfacts.InterfaceField]string)
	shared := make(map[archfacts.InterfaceField]bool)
	for _, use := range uses {
		if method, found := first[use.Field]; !found {
			first[use.Field] = use.Method
		} else if method != use.Method {
			shared[use.Field] = true
		}
	}
	for _, use := range uses {
		if use.Access == "write" && use.Guard != nil && use.Field.At.File != "" && shared[use.Field] {
			return true
		}
	}
	return false
}

func projectResponsibilityComponent(fact archfacts.ResponsibilityComponent, scope string, entity func(kind, name, module string) string) ResponsibilityComponent {
	out := ResponsibilityComponent{}
	ids := make(map[string]string, len(fact.Members))
	for _, member := range fact.Members {
		e := member.Entity
		id := entity(e.Kind, e.Name, e.Package)
		ids[e.Name] = id
		out.Members = append(out.Members, ResponsibilitySite{id, member.At})
	}
	for _, field := range fact.Fields {
		out.FieldUses = append(out.FieldUses, ResponsibilityFieldUse{ids[field.Method], field.Field, field.At, field.Access, field.Guard})
	}
	for _, call := range fact.Calls {
		edge := semanticEdge("Call", ids[call.From], ids[call.To], scope, []archfacts.Anchor{call.At})
		edge.EvidenceVersion = responsibilityClusterVersion
		out.Calls = append(out.Calls, edge)
	}
	for _, name := range fact.Roots {
		out.Roots = append(out.Roots, ids[name])
	}
	return out
}

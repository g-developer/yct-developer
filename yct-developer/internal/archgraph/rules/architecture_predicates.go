package rules

import (
	"cmp"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/pack"
)

func projectRemainingArchitecturePredicates(g *SemanticGraph, facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	projectClusterMixingCandidates(g, facts, complete, entity)
	projectShotgunSurgeryCandidates(g, facts, complete, entity)
	projectServiceLocatorCandidates(g, facts, roles, complete, entity)
	projectDecoratorOrderCandidates(g, facts, entity)
	projectDecoratorReentrantCandidates(g, facts, entity)
}

func projectClusterMixingCandidates(g *SemanticGraph, facts archfacts.Go, complete func(string) bool, entity archEntityFunc) {
	clusters := make(map[string][]archfacts.PackageFunctionCluster, len(facts.PackageFunctionClusters))
	for _, cluster := range facts.PackageFunctionClusters {
		if complete(cluster.Package) && len(cluster.Members) > 1 && len(cluster.Calls) > 0 {
			clusters[cluster.Package] = append(clusters[cluster.Package], cluster)
		}
	}
	for pkg, rows := range clusters {
		if len(rows) < 2 {
			continue
		}
		var sites []DispatchSite
		for _, row := range rows {
			sites = appendClusterSites(sites, pkg, row, entity)
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.cohesion.package_function_cluster_mixing", Outcome: "probable_violation",
			Discriminator: entity("Module", pkg, pkg), Sites: sites,
		})
	}
}

func appendClusterSites(sites []DispatchSite, pkg string, row archfacts.PackageFunctionCluster, entity archEntityFunc) []DispatchSite {
	for _, member := range row.Members {
		sites = append(sites, DispatchSite{Source: entity(member.Entity.Kind, member.Entity.Name, member.Entity.Package), At: member.At})
	}
	for _, call := range row.Calls {
		sites = append(sites, DispatchSite{Source: entity("Function", call.From, pkg), At: call.At})
	}
	return sites
}

type shotgunDispatchEvidence struct {
	files map[string]bool
	sites []DispatchSite
}

func projectShotgunSurgeryCandidates(g *SemanticGraph, facts archfacts.Go, complete func(string) bool, entity archEntityFunc) {
	dispatches := make(map[string]*shotgunDispatchEvidence)
	for _, dispatch := range facts.BehavioralDispatches {
		if dispatch.Reason != "" || !complete(dispatch.Source.Package) || len(dispatch.Routes) == 0 {
			continue
		}
		recordShotgunDispatch(dispatches, dispatch, entity)
	}
	for key, evidence := range dispatches {
		if len(evidence.files) < 2 {
			continue
		}
		sortShotgunSites(evidence.sites)
		parts := strings.SplitN(key, "|", 2)
		typeName := parts[1]
		if i := strings.IndexByte(typeName, '@'); i >= 0 {
			typeName = typeName[:i]
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.shotgun_surgery", Outcome: "probable_violation",
			Discriminator: entity("Type", typeName, parts[0]), Sites: evidence.sites,
		})
	}
}

func recordShotgunDispatch(dispatches map[string]*shotgunDispatchEvidence, dispatch archfacts.BehavioralDispatch, entity archEntityFunc) {
	key := dispatch.Discriminator.Package + "|" + dispatch.Discriminator.Name
	ev := dispatches[key]
	if ev == nil {
		ev = &shotgunDispatchEvidence{files: make(map[string]bool)}
		dispatches[key] = ev
	}
	ev.files[dispatch.At.File] = true
	sourceID := entity(dispatch.Source.Kind, dispatch.Source.Name, dispatch.Source.Package)
	ev.sites = append(ev.sites, DispatchSite{Source: sourceID, At: dispatch.At})
	for _, route := range dispatch.Routes {
		ev.sites = append(ev.sites, DispatchSite{Source: sourceID, At: route.CallAt})
	}
}

func sortShotgunSites(sites []DispatchSite) {
	slices.SortFunc(sites, func(a, b DispatchSite) int {
		return cmp.Or(cmp.Compare(a.At.File, b.At.File), cmp.Compare(a.At.Line, b.At.Line), cmp.Compare(a.At.Column, b.At.Column))
	})
}

func projectServiceLocatorCandidates(g *SemanticGraph, facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	for _, dep := range facts.ConcreteDependencies {
		if !isServiceLocatorCandidate(dep, roles, complete) {
			continue
		}
		sourceID := entity(dep.SourceKind, dep.Source, dep.SourcePackage)
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.service_locator_hidden_dep", Outcome: "probable_violation",
			Discriminator: sourceID,
			Sites:         []DispatchSite{{Source: sourceID, At: dep.Use}},
			Evidence:      []string{"dependency_type:" + dep.Type, "use_kind:" + dep.UseKind},
		})
	}
}

func isServiceLocatorCandidate(dep archfacts.ConcreteDependencyFact, roles map[string]string, complete func(string) bool) bool {
	if dep.Reason != "" || dep.AssemblyContext || !complete(dep.SourcePackage) || !complete(dep.TargetPackage) {
		return false
	}
	if !isCoreRole(roles[dep.SourcePackage]) || roles[dep.TargetPackage] != "infrastructure" {
		return false
	}
	return dep.UseKind == "direct_call" || dep.UseKind == "call_result" || dep.UseKind == "constructor_call"
}

func projectDecoratorOrderCandidates(g *SemanticGraph, facts archfacts.Go, entity archEntityFunc) {
	byPort := make(map[string][]archfacts.ContractSubstitution, len(facts.ContractSubstitutions))
	for _, fact := range facts.ContractSubstitutions {
		if fact.Reason == "" && fact.Port.Name != "" && fact.Invocation.File != "" {
			byPort[fact.Port.Name] = append(byPort[fact.Port.Name], fact)
		}
	}
	for port, rows := range byPort {
		if len(rows) < 2 {
			continue
		}
		if sites, ok := collectDecoratorOrderSites(rows, entity); ok {
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "arch.pattern.decorator_order_semantic_dependency", Outcome: "probable_violation",
				Discriminator: entity("Method", port, rows[0].Port.Package), Sites: sites,
			})
		}
	}
}

func collectDecoratorOrderSites(rows []archfacts.ContractSubstitution, entity archEntityFunc) ([]DispatchSite, bool) {
	files := make(map[string]bool, len(rows))
	ports := make(map[string]bool, len(rows))
	sites := make([]DispatchSite, 0, 2*len(rows))
	for _, fact := range rows {
		files[fact.Invocation.File] = true
		ports[fact.Port.Name] = true
		implementationAt := fact.Invocation
		if len(fact.Anchors) > 0 {
			implementationAt = fact.Anchors[len(fact.Anchors)-1]
		}
		sites = append(sites,
			DispatchSite{Source: entity(fact.Entry.Kind, fact.Entry.Name, fact.Entry.Package), At: fact.Invocation},
			DispatchSite{Source: entity(fact.Implementation.Kind, fact.Implementation.Name, fact.Implementation.Package), At: implementationAt},
		)
	}
	return sites, len(files) > 1 && len(ports) == 1
}

func projectDecoratorReentrantCandidates(g *SemanticGraph, facts archfacts.Go, entity archEntityFunc) {
	for _, fact := range facts.ContractSubstitutions {
		if fact.Reason != "" || fact.Injection.Concrete == "" || !strings.Contains(fact.Implementation.Name, fact.Injection.Concrete) {
			continue
		}
		implementationAt := fact.Invocation
		if len(fact.Anchors) > 0 {
			implementationAt = fact.Anchors[len(fact.Anchors)-1]
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.decorator_reentrant_side_effect", Outcome: "probable_violation",
			Discriminator: entity(fact.Implementation.Kind, fact.Implementation.Name, fact.Implementation.Package),
			Sites: []DispatchSite{
				{Source: entity(fact.Entry.Kind, fact.Entry.Name, fact.Entry.Package), At: fact.Invocation},
				{Source: entity(fact.Implementation.Kind, fact.Implementation.Name, fact.Implementation.Package), At: implementationAt},
			},
		})
	}
}

func projectTypedArchitecturePredicates(g *SemanticGraph, facts archfacts.Go, complete func(string) bool, entity archEntityFunc) {
	projectNonExhaustiveEnumCandidates(g, facts, complete, entity)
	projectTerminalTransitionCandidates(g, facts, entity)
	projectExplicitArchitectureFactCandidates(g, facts, entity)
}

func projectNonExhaustiveEnumCandidates(g *SemanticGraph, facts archfacts.Go, complete func(string) bool, entity archEntityFunc) {
	for _, dispatch := range facts.BehavioralDispatches {
		if dispatch.Reason != "" || !complete(dispatch.Source.Package) || dispatch.Default {
			continue
		}
		typeKey := interfaceKey(dispatch.Discriminator.Name)
		all := facts.EnumValues[typeKey]
		if len(all) == 0 {
			continue
		}
		missing, sites := collectMissingEnumCases(dispatch, all, entity)
		if len(missing) == 0 {
			continue
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.state.nonexhaustive_enum_dispatch", Outcome: "probable_violation",
			Discriminator: entity(dispatch.Discriminator.Kind, dispatch.Discriminator.Name, dispatch.Discriminator.Package),
			Sites:         sites, Evidence: missing,
		})
	}
}

func collectMissingEnumCases(dispatch archfacts.BehavioralDispatch, all []archfacts.EnumCase, entity archEntityFunc) ([]string, []DispatchSite) {
	seen := make(map[string]bool, len(dispatch.Routes))
	for _, route := range dispatch.Routes {
		seen[route.Case.Value] = true
	}
	sourceID := entity(dispatch.Source.Kind, dispatch.Source.Name, dispatch.Source.Package)
	var missing []string
	sites := []DispatchSite{{Source: sourceID, At: dispatch.At}}
	for _, value := range all {
		if !seen[value.Value] {
			missing = append(missing, value.Value)
			sites = append(sites, DispatchSite{Source: sourceID, At: value.At})
		}
	}
	return missing, sites
}

type archTransitionKey struct{ object, field, state string }

func projectTerminalTransitionCandidates(g *SemanticGraph, facts archfacts.Go, entity archEntityFunc) {
	toSeen := collectTransitionTargets(facts.Transitions)
	for _, transition := range facts.Transitions {
		if transition.From == nil || transition.To == nil {
			continue
		}
		key := archTransitionKey{transition.ObjectType, transition.Field, transition.StateType}
		if !toSeen[key][transition.From.Value] || !terminalStateValue(transition.From.Value) {
			continue
		}
		at := pack.TransitionAnchors(transition)
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.state.illegal_or_terminal_transition", Outcome: "probable_violation",
			Discriminator: transition.StateType + "." + transition.Field,
			Sites:         []DispatchSite{{Source: entity("Function", transition.Function, facts.FilePackages[at[0].File]), At: at[0]}},
			Evidence:      []string{transition.From.Value, transition.To.Value},
		})
	}
}

func collectTransitionTargets(transitions []archfacts.Transition) map[archTransitionKey]map[string]bool {
	toSeen := make(map[archTransitionKey]map[string]bool, len(transitions))
	for _, transition := range transitions {
		if transition.To == nil {
			continue
		}
		key := archTransitionKey{transition.ObjectType, transition.Field, transition.StateType}
		if toSeen[key] == nil {
			toSeen[key] = make(map[string]bool)
		}
		toSeen[key][transition.To.Value] = true
	}
	return toSeen
}

func projectExplicitArchitectureFactCandidates(g *SemanticGraph, facts archfacts.Go, entity archEntityFunc) {
	for _, fact := range facts.Architecture {
		if fact.Rule != "arch.error.silent_fail_closed_drop" && fact.Rule != "arch.contract.tx_write_direct_mq_publish_no_outbox" {
			continue
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: fact.Rule, Outcome: "probable_violation", Discriminator: fact.Source.Name,
			Sites: buildArchitectureFactSites(fact, entity),
		})
	}
}

func buildArchitectureFactSites(fact archfacts.ArchitectureFact, entity archEntityFunc) []DispatchSite {
	sites := make([]DispatchSite, 0, len(fact.Anchors))
	for _, at := range fact.Anchors {
		sites = append(sites, DispatchSite{Source: entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package), At: at})
	}
	return sites
}

func terminalStateValue(value string) bool {
	value = strings.ToLower(value)
	for _, marker := range []string{"closed", "done", "failed", "cancelled", "canceled", "terminal", "completed", "complete"} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func (g *SemanticGraph) projectLayerCycleAndStabilityCandidates(facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	// Import cycles and stability inversion use only complete package role rows.
	for _, scc := range g.ViewTopologySCCs(facts) {
		g.appendLayerCycleCandidate(scc, roles, entity)
	}
	ce, ca := packageCoupling(facts.Imports)
	for _, edge := range facts.Imports {
		if !complete(edge.From) || !complete(edge.To) {
			continue
		}
		if roles[edge.From] == "" || roles[edge.To] == "" {
			continue
		}
		// stability returns Martin's instability index: lower values are more stable.
		if stability(edge.From, ce, ca) < stability(edge.To, ce, ca) {
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "arch.boundary.sdp_stability_inversion", Outcome: "probable_violation",
				Packages: []string{edge.From, edge.To},
				Sites:    []DispatchSite{{Source: entity("Module", edge.From, edge.From), At: edge.At}},
			})
		}
	}
}

func (g *SemanticGraph) appendLayerCycleCandidate(scc pack.ImportSCC, roles map[string]string, entity archEntityFunc) {
	var known []string
	for _, pkg := range scc.Packages {
		if roles[pkg] != "" {
			known = append(known, pkg)
		}
	}
	if len(known) < 2 {
		return
	}
	sites := make([]DispatchSite, 0, len(scc.Edges))
	for _, edge := range scc.Edges {
		sites = append(sites, DispatchSite{Source: entity("Module", edge.From, edge.From), At: edge.At})
	}
	g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
		Rule: "arch.boundary.role_layer_cycle", Outcome: "probable_violation",
		Packages: known, Sites: sites,
	})
}

func packageCoupling(edges []archfacts.Import) (map[string]int, map[string]int) {
	ce := make(map[string]int, len(edges))
	ca := make(map[string]int, len(edges))
	for _, e := range edges {
		ce[e.From]++
		ca[e.To]++
	}
	return ce, ca
}

func stability(pkg string, ce, ca map[string]int) float64 {
	e, a := ce[pkg], ca[pkg]
	if e+a == 0 {
		return 0
	}
	return float64(e) / float64(e+a)
}

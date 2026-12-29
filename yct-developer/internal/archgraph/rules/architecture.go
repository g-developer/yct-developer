package rules

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/pack"
)

type archEntityFunc func(kind, name, module string) string

// projectArchitectureCandidates derives the phase-three predicates from the
// typed facts already collected by archfacts. It deliberately emits only
// complete, source-anchored witnesses.
func projectArchitectureCandidates(g *SemanticGraph, facts archfacts.Go, entity archEntityFunc) {
	roles := buildCompleteRoleMap(facts)
	complete := func(pkg string) bool { return facts.TypeCoverage[pkg] == archfacts.Complete }
	projectTypedArchitecturePredicates(g, facts, complete, entity)
	projectRemainingArchitecturePredicates(g, facts, roles, complete, entity)
	g.projectCoreIOTaintCandidates(facts, roles, complete, entity)
	g.projectAmbientCoreDepCandidates(facts, roles, complete, entity)
	g.projectCFGInterleaveCandidates(facts, complete, entity)
	projectGoInterfaceCandidates(g, facts, roles, complete, entity)
	g.projectGinContextCandidates(facts, entity)
	g.projectConsumerISPCandidates(facts, roles, complete, entity)
	g.projectLayerCycleAndStabilityCandidates(facts, roles, complete, entity)
	g.projectACLAndSharedUtilCandidates(facts, roles, complete, entity)
	g.projectRegistryLabelDriftCandidates(facts, entity)
	sortAuditCandidates(g.AuditCandidates)
}

func buildCompleteRoleMap(facts archfacts.Go) map[string]string {
	roles := make(map[string]string, len(facts.PackageRoles))
	for _, role := range facts.PackageRoles {
		if facts.TypeCoverage[role.Package] == archfacts.Complete {
			roles[role.Package] = role.Role
		}
	}
	return roles
}

func (g *SemanticGraph) projectCoreIOTaintCandidates(facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	// A conditional path from a core package to a concrete I/O call is a
	// transitive I/O taint; the path already contains exact call anchors.
	for _, path := range g.ViewTopologyIO(facts) {
		role := roles[path.Entry.Package]
		if (role != "domain" && role != "application") || !complete(path.Entry.Package) || len(path.Edges) == 0 {
			continue
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.boundary.core_transitive_io_taint", Outcome: "probable_violation",
			Discriminator: path.Entry.ID, Sites: []DispatchSite{{Source: entity("Function", path.Entry.ID, path.Entry.Package), At: path.Entry.At}},
			Evidence: anchorKeys(coreIOPathAnchors(path)),
		})
	}
}

func coreIOPathAnchors(path pack.IOPath) []archfacts.Anchor {
	anchors := make([]archfacts.Anchor, 0, 1+len(path.Edges))
	anchors = append(anchors, path.Entry.At)
	for _, edge := range path.Edges {
		anchors = append(anchors, edge.At)
	}
	return anchors
}

func (g *SemanticGraph) projectAmbientCoreDepCandidates(facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	corePkgs := buildCorePackageSet(roles, facts.PackageRoles)
	for _, call := range facts.Calls {
		if call.Kind != "concrete_io" || call.Guard != nil {
			continue
		}
		fn, ok := facts.Functions[call.From]
		if !ok || !complete(fn.Package) || !corePkgs[fn.Package] {
			continue
		}
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.boundary.ambient_dep_in_core", Outcome: "probable_violation",
			Discriminator: call.To, Sites: []DispatchSite{{Source: entity("Function", call.From, fn.Package), At: call.At}}, Evidence: anchorKeys(pack.CallAnchors(call)),
		})
	}
}

func buildCorePackageSet(roles map[string]string, rows []archfacts.PackageRoleInference) map[string]bool {
	core := make(map[string]bool, len(roles))
	for pkg, role := range roles {
		if role == "domain" || role == "application" {
			core[pkg] = true
		}
	}
	for _, row := range rows {
		if roles[row.Package] == "mixed" && hasCoreRoleSignal(row.Evidence) {
			core[row.Package] = true
		}
	}
	return core
}

func (g *SemanticGraph) projectCFGInterleaveCandidates(facts archfacts.Go, complete func(string) bool, entity archEntityFunc) {
	// A decision dispatch whose branch directly performs concrete I/O keeps
	// policy and effect in the same control-flow site.
	callAt := make(map[string]archfacts.Call, len(facts.Calls))
	for _, call := range facts.Calls {
		callAt[call.From+"@"+anchorKey(call.At)] = call
	}
	for _, dispatch := range facts.BehavioralDispatches {
		if !complete(dispatch.Source.Package) {
			continue
		}
		anchors := findDecisionIOAnchors(dispatch, callAt)
		if len(anchors) == 0 {
			continue
		}
		full := make([]archfacts.Anchor, 0, 2+len(anchors))
		full = append(full, dispatch.TypeAt, dispatch.At)
		full = append(full, anchors...)
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.boundary.cfg_decision_effect_interleave", Outcome: "probable_violation",
			Discriminator: entity(dispatch.Discriminator.Kind, dispatch.Discriminator.Name, dispatch.Discriminator.Package),
			Sites:         []DispatchSite{{Source: entity(dispatch.Source.Kind, dispatch.Source.Name, dispatch.Source.Package), At: dispatch.At}},
			Evidence:      anchorKeys(full),
		})
	}
}

func findDecisionIOAnchors(dispatch archfacts.BehavioralDispatch, callAt map[string]archfacts.Call) []archfacts.Anchor {
	var anchors []archfacts.Anchor
	for _, route := range dispatch.Routes {
		call := callAt[dispatch.Source.Name+"@"+anchorKey(route.CallAt)]
		if call.Kind == "concrete_io" {
			anchors = append(anchors, route.CallAt)
		}
	}
	return anchors
}

func (g *SemanticGraph) projectGinContextCandidates(facts archfacts.Go, entity archEntityFunc) {
	for _, flow := range facts.GinContextFlows {
		if flow.FrameworkState != "gin_request_boundary" {
			continue
		}
		switch flow.Kind {
		case "ctx_async_goroutine_escape":
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "go.gin.ctx_async_goroutine_escape", Outcome: "probable_violation",
				Discriminator: flow.Function, Sites: []DispatchSite{{Source: entity("Function", flow.Function, facts.FilePackages[flow.OperationAt.File]), At: flow.OperationAt}},
				Evidence: anchorKeys([]archfacts.Anchor{flow.ContextAt, flow.OperationAt}),
			})
		case "background_ctx_drops_request_cancel":
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "go.gin.background_ctx_drops_request_cancel", Outcome: "probable_violation",
				Discriminator: flow.Function, Sites: []DispatchSite{{Source: entity("Function", flow.Function, facts.FilePackages[flow.OperationAt.File]), At: flow.OperationAt}},
				Evidence: anchorKeys([]archfacts.Anchor{flow.ContextAt, flow.OperationAt, flow.DownstreamAt}),
			})
		}
	}
}

func (g *SemanticGraph) projectACLAndSharedUtilCandidates(facts archfacts.Go, roles map[string]string, complete func(string) bool, entity archEntityFunc) {
	// Cross-domain concrete dependencies without a consumer-owned port are ACL
	// omissions. Shared/common utility imports from a domain package are kept as
	// a separate, narrower boundary predicate.
	for _, dep := range facts.ConcreteDependencies {
		if !isCompleteConcreteDep(dep, complete) {
			continue
		}
		sourceRole, targetRole := roles[dep.SourcePackage], roles[dep.TargetPackage]
		if isCoreRole(sourceRole) && sourceRole != targetRole && targetRole == "domain" {
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "arch.pattern.missing_acl_adapter", Outcome: "probable_violation",
				Packages: []string{dep.SourcePackage, dep.TargetPackage},
				Sites:    []DispatchSite{{Source: entity(dep.SourceKind, dep.Source, dep.SourcePackage), At: dep.Use}},
				Evidence: []string{dep.UseKind},
			})
		}
		if sourceRole == "domain" && isSharedUtility(dep.TargetPackage) {
			g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
				Rule: "arch.boundary.shared_util_domain_pollution", Outcome: "probable_violation",
				Packages: []string{dep.SourcePackage, dep.TargetPackage},
				Sites:    []DispatchSite{{Source: entity(dep.SourceKind, dep.Source, dep.SourcePackage), At: dep.Use}},
			})
		}
	}
}

func isCompleteConcreteDep(dep archfacts.ConcreteDependencyFact, complete func(string) bool) bool {
	return dep.Reason == "" && !dep.AssemblyContext && complete(dep.SourcePackage) && complete(dep.TargetPackage)
}

func isCoreRole(role string) bool {
	return role == "domain" || role == "application"
}

type labelDriftEvidence struct {
	targets map[string]bool
	sites   []DispatchSite
}

func (g *SemanticGraph) projectRegistryLabelDriftCandidates(facts archfacts.Go, entity archEntityFunc) {
	// Registry label drift: the same enum value resolves to different targets
	// across otherwise complete registry sites.
	labels := make(map[string]*labelDriftEvidence)
	for _, dispatch := range facts.BehavioralDispatches {
		if dispatch.Reason != "" {
			continue
		}
		collectDispatchLabels(labels, dispatch, entity)
	}
	for key, evidence := range labels {
		if len(evidence.targets) <= 1 {
			continue
		}
		slices.SortFunc(evidence.sites, func(a, b DispatchSite) int {
			if c := cmp.Compare(a.Source, b.Source); c != 0 {
				return c
			}
			return cmp.Compare(anchorKey(a.At), anchorKey(b.At))
		})
		g.AuditCandidates = append(g.AuditCandidates, SemanticAuditCandidate{
			Rule: "arch.pattern.registry_label_drift", Outcome: "probable_violation",
			Discriminator: key, Sites: evidence.sites,
		})
	}
}

func collectDispatchLabels(labels map[string]*labelDriftEvidence, dispatch archfacts.BehavioralDispatch, entity archEntityFunc) {
	for _, route := range dispatch.Routes {
		key := dispatch.Discriminator.Name + "|" + route.Value
		ev := labels[key]
		if ev == nil {
			ev = &labelDriftEvidence{targets: make(map[string]bool)}
			labels[key] = ev
		}
		ev.targets[route.Target.Name] = true
		ev.sites = append(ev.sites, DispatchSite{
			Source: entity(dispatch.Source.Kind, dispatch.Source.Name, dispatch.Source.Package),
			At:     route.CallAt,
		})
	}
}

func sortAuditCandidates(candidates []SemanticAuditCandidate) {
	slices.SortFunc(candidates, func(a, b SemanticAuditCandidate) int {
		return cmp.Or(
			cmp.Compare(a.Rule, b.Rule),
			cmp.Compare(a.Discriminator, b.Discriminator),
			cmp.Compare(a.Outcome, b.Outcome),
			cmp.Compare(strings.Join(a.Consumers, "\x00"), strings.Join(b.Consumers, "\x00")),
			cmp.Compare(strings.Join(a.Methods, "\x00"), strings.Join(b.Methods, "\x00")),
			cmp.Compare(strings.Join(a.Evidence, "\x00"), strings.Join(b.Evidence, "\x00")),
		)
	})
}

// These helpers avoid changing the public Topology JSON shape while reusing
// the same typed facts that produced it.
func (g *SemanticGraph) ViewTopologyIO(facts archfacts.Go) []pack.IOPath {
	return pack.ConditionalIO(facts)
}
func (g *SemanticGraph) ViewTopologySCCs(facts archfacts.Go) []pack.ImportSCC {
	return pack.ImportSCCs(facts.Imports)
}

func anchorKey(a archfacts.Anchor) string {
	return a.File + ":" + strconv.Itoa(a.Line) + ":" + strconv.Itoa(a.Column)
}

func anchorKeys(as []archfacts.Anchor) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, anchorKey(a))
	}
	return out
}

func sortedStrings(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func isSharedUtility(pkg string) bool {
	p := strings.ToLower(pkg)
	return strings.Contains(p, "/shared/") || strings.Contains(p, "/common/") || strings.HasSuffix(p, "/util") || strings.Contains(p, "/utils/")
}

func hasCoreRoleSignal(evidence []archfacts.RoleSignal) bool {
	for _, item := range evidence {
		if item.Kind == "decision_type_declaration" || item.Kind == "port_consumer" || item.Kind == "state_write" {
			return true
		}
	}
	return false
}

package rules

import (
	"context"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/pack"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archgraph/view"
)

const SemanticGraphVersion = "semantic-graph/3"
const dispatchEvidenceVersion = "semantic-graph/4"

type ProgramEntity struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Module string `json:"module,omitempty"`
}

type SemanticEdge struct {
	Kind            string                            `json:"kind"`
	Source          string                            `json:"source"`
	Target          string                            `json:"target"`
	ResolutionState string                            `json:"resolution_state"`
	EvidenceAnchors []archfacts.Anchor                `json:"evidence_anchors"`
	AnalysisScope   string                            `json:"analysis_scope"`
	FrameworkOrigin string                            `json:"framework_origin"`
	Confidence      string                            `json:"confidence"`
	EvidenceVersion string                            `json:"evidence_version"`
	Field           *archfacts.InterfaceField         `json:"field,omitempty"`
	Constructor     string                            `json:"constructor,omitempty"`
	AssemblyAt      *archfacts.Anchor                 `json:"assembly_at,omitempty"`
	Reason          string                            `json:"reason,omitempty"`
	DIP             *DependencyAssessment             `json:"dip_evidence,omitempty"`
	Boundary        *BoundaryAssessment               `json:"boundary_evidence,omitempty"`
	Dispatch        *DispatchEvidence                 `json:"dispatch_evidence,omitempty"`
	TypeBranch      *TypeBranchEvidence               `json:"concrete_type_branch_evidence,omitempty"`
	Postcondition   *PostconditionAssessment          `json:"postcondition_evidence,omitempty"`
	PoolConfig      *PoolConfigEvidence               `json:"pool_config_evidence,omitempty"`
	HTTPTransport   *archfacts.HTTPTransportSelection `json:"http_transport_evidence,omitempty"`
	HTTPRequest     *archfacts.HTTPRequestEvidence    `json:"http_request_evidence,omitempty"`
	SQLHTTPOrder    *SQLHTTPOrderEvidence             `json:"sql_http_order_evidence,omitempty"`
	LoopFileClose   *LoopFileCloseEvidence            `json:"loop_file_close_evidence,omitempty"`
	FileCloseResult *FileCloseResultEvidence          `json:"file_close_result_evidence,omitempty"`
	CommandContext  *SubprocessContextEvidence        `json:"subprocess_context_evidence,omitempty"`
	NginxPolicy     *archfacts.NginxPolicyDeclaration `json:"nginx_policy_declaration,omitempty"`
}

type BoundaryAssessment struct {
	Rule    string `json:"rule"`
	Outcome string `json:"outcome"`
}

type DependencyAssessment struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

type InterfaceConsumer struct {
	Consumer        string                `json:"consumer"`
	Interface       string                `json:"interface"`
	ObservedMethods []string              `json:"observed_methods"`
	Uses            []archfacts.MethodUse `json:"uses"`
	DeclaredMethods []string              `json:"declared_methods,omitempty"`
}

type SemanticGraph struct {
	Version            string                           `json:"version"`
	View               view.GoView                      `json:"view"`
	TypeCoverage       []archfacts.Coverage             `json:"type_coverage"`
	Limitations        []string                         `json:"limitations"`
	Entities           []ProgramEntity                  `json:"entities"`
	Edges              []SemanticEdge                   `json:"edges"`
	InterfaceConsumers []InterfaceConsumer              `json:"interface_consumers"`
	PackageRoles       []archfacts.PackageRoleInference `json:"package_roles"`
	AuditCandidates    []SemanticAuditCandidate         `json:"audit_candidates,omitempty"`
	Responsibilities   *ResponsibilityClusterFacts      `json:"responsibility_clusters,omitempty"`
}

func GenerateWithSemanticGraph(ctx context.Context, repo, module string, loads *analyzer.GoLoads, rt policy.RuntimeConfig) (*pack.TopologyEvidencePack, *SemanticGraph, error) {
	var source pack.SourceCoverage
	pack, err := pack.GenerateRaw(ctx, repo, module, loads, rt, &source, true)
	if err != nil {
		return nil, nil, err
	}
	graph := projectSemanticGraph(source.Facts())
	graph.View, graph.TypeCoverage = pack.View, source.Coverage()
	graph.Limitations = append(slices.Clone(pack.Limitations),
		"Go DTO and transaction evidence is bounded to proven local flows, direct calls, encoding/json and database/sql; ORM provenance is unresolved.",
		"Transaction method evidence records observed calls; path-complete cleanup is unresolved.",
	)
	if len(source.Facts().ContractSubstitutions) != 0 {
		graph.Limitations = append(graph.Limitations, "Go contract substitution evidence covers stable local instances in production main, direct named-field forwarding, and concrete bodies consisting of a direct builtin panic.")
	}
	if len(source.Facts().PoolConfigs) != 0 {
		graph.Limitations = append(graph.Limitations, "Go SQL pool configuration evidence covers local setter pairs and one direct constant-struct constructor; deployment capacity and concurrent effects are unresolved.")
	}
	if len(source.Facts().HTTPTransports) != 0 {
		graph.Limitations = append(graph.Limitations, "Go HTTP Transport evidence describes source construction only. A nil Transport interface selects the current net/http.DefaultTransport at use. An explicit reference reads that mutable variable at construction. The standard constant describes net/http.Transport's per-host idle default, not the value of a deployed pool. Reachability, later assignments, concurrent use, target hosts, lifetime, and connection reuse are unresolved.")
	}
	if len(source.Facts().HTTPRequests) != 0 {
		graph.Limitations = append(graph.Limitations, "Go HTTP request evidence records source calls and the initial origin of a constant URL. Receiver construction is proven only at function entry. Reachability, redirects, proxy destinations, and runtime transport behavior are unresolved.")
	}
	if len(source.Facts().SQLHTTPOrders) != 0 {
		graph.Limitations = append(graph.Limitations, "Go SQL and HTTP source order covers a local transaction at entry to a standard HTTP method call. Runtime execution, HTTP pool identity, cross-pool capacity, reverse waiting, and starvation are unresolved.")
	}
	if len(source.Facts().LoopFileCloses) != 0 {
		graph.Limitations = append(graph.Limitations, "Go loop file evidence records scheduling of Close at the owning function's exit if the defer is registered. Runtime execution, earlier closes, the number of open files, and descriptor limits are unresolved.")
	}
	if len(source.Facts().FileCloseResults) != 0 {
		graph.Limitations = append(graph.Limitations, "Go file Close result evidence covers local acquisition and selected top-level error routes. Actual writes, synchronization, and deployment durability are unresolved.")
	}
	if len(source.Facts().SubprocessContexts) != 0 {
		graph.Limitations = append(graph.Limitations, "Go subprocess context evidence covers Cmd configuration construction and local context declaration origin. Timeout duration, reachability, process start, actual deadline behavior, termination, pipes, WaitDelay, and descendant cleanup are unresolved.")
	}
	return pack, graph, nil
}

func WriteSemanticGraph(path string, graph *SemanticGraph) error {
	return pack.WritePack(path, ".yct-semantic-graph-*", graph)
}

func projectSemanticGraph(facts archfacts.Go) *SemanticGraph {
	out := &SemanticGraph{
		Version: SemanticGraphVersion, Entities: []ProgramEntity{}, Edges: []SemanticEdge{},
		InterfaceConsumers: []InterfaceConsumer{},
		PackageRoles:       []archfacts.PackageRoleInference{},
	}
	entities := make(map[string]bool)
	entity := func(kind, name, module string) string {
		id := kind + ":" + name
		if !entities[id] {
			out.Entities = append(out.Entities, ProgramEntity{id, kind, name, module})
			entities[id] = true
		}
		return id
	}
	projectConsumerCalls(out, facts, entity)
	projectFieldInjections(out, facts, entity)
	roles := projectPackageRoles(out, facts, entity)
	projectConcreteDependencies(out, facts, roles, entity)
	projectBoundaryFacts(out, facts, entity)
	projectArchitectureEdgeFacts(out, facts, entity)
	compactInterfaceConsumerMethods(out.InterfaceConsumers)
	projectDispatches(out, facts.BehavioralDispatches, entity)
	projectResponsibilities(out, facts, entity)
	projectArchitectureCandidates(out, facts, entity)
	projectContractSubstitutions(out, facts.ContractSubstitutions, entity)
	projectConcreteTypeBranches(out, facts.ConcreteTypeBranches, entity)
	projectPoolConfigs(out, facts.PoolConfigs, entity)
	projectHTTPTransports(out, facts.HTTPTransports, entity)
	projectHTTPRequests(out, facts.HTTPRequests, entity)
	projectSQLHTTPOrders(out, facts.SQLHTTPOrders, entity)
	projectLoopFileCloses(out, facts.LoopFileCloses, entity)
	projectFileCloseResults(out, facts.FileCloseResults, entity)
	projectSubprocessContexts(out, facts.SubprocessContexts, entity)
	slices.SortFunc(out.Entities, func(a, b ProgramEntity) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func projectConsumerCalls(out *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) {
	rows := make(map[[2]string]int, len(facts.ConsumerCalls))
	callerTypes := make(map[[2]string]map[string]bool, len(facts.ConsumerCalls))
	for _, use := range facts.ConsumerCalls {
		var consumer string
		callerKind := "Function"
		if use.ConsumerType != "" {
			consumer = entity("Type", use.ConsumerType, use.ConsumerModule)
			callerKind = "Method"
			ctKey := [2]string{use.Caller, use.Interface}
			if callerTypes[ctKey] == nil {
				callerTypes[ctKey] = make(map[string]bool)
			}
			callerTypes[ctKey][use.ConsumerType] = true
		} else {
			consumer = entity("Module", use.ConsumerModule, use.ConsumerModule)
		}
		iface := entity("Interface", use.Interface, use.InterfaceModule)
		caller := entity(callerKind, use.Caller, use.ConsumerModule)
		method := entity("Method", use.Interface+"."+use.MethodID, use.InterfaceModule)
		edge := semanticEdge("Call", caller, method, "go-interface-method-selection", []archfacts.Anchor{use.At})
		if use.Field.Name != "" {
			edge.Field = &use.Field
		}
		out.Edges = append(out.Edges, edge.withUnknown(use.UnknownReason))
		if use.UnknownReason != "" {
			continue
		}
		if use.UnknownReceiver {
			dependency := semanticEdge("DependsOn", caller, "", "go-interface-receiver-source", []archfacts.Anchor{use.At})
			out.Edges = append(out.Edges, dependency.withUnknown("unresolved_interface_receiver_source"))
		}
		key := [2]string{consumer, iface}
		index, found := rows[key]
		if !found {
			index = len(out.InterfaceConsumers)
			rows[key] = index
			out.InterfaceConsumers = append(out.InterfaceConsumers, InterfaceConsumer{Consumer: consumer, Interface: iface})
		}
		row := &out.InterfaceConsumers[index]
		row.ObservedMethods = append(row.ObservedMethods, use.Method)
		row.Uses = append(row.Uses, archfacts.MethodUse{Method: use.Method, At: use.At})
	}
	attachDeclaredInterfaceMethods(out, facts.Interfaces, callerTypes, rows)
}

func attachDeclaredInterfaceMethods(
	out *SemanticGraph,
	interfaces []archfacts.InterfaceUse,
	callerTypes map[[2]string]map[string]bool,
	rows map[[2]string]int,
) {
	for _, use := range interfaces {
		ifaceID := "Interface:" + use.Interface
		for consumerType := range callerTypes[[2]string{use.Consumer, use.Interface}] {
			if idx, ok := rows[[2]string{"Type:" + consumerType, ifaceID}]; ok {
				out.InterfaceConsumers[idx].DeclaredMethods = append(out.InterfaceConsumers[idx].DeclaredMethods, use.Declared...)
			}
		}
	}
}

func projectFieldInjections(out *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) {
	for _, binding := range facts.FieldInjections {
		owner := entity("Type", binding.Field.Owner, binding.Field.Module)
		source := ""
		if binding.Concrete != "" {
			source = entity("Type", binding.Concrete, binding.Module)
		}
		edge := semanticEdge("Injects", source, owner, "go-constructor-field-initialization", binding.Anchors)
		edge.Field, edge.AssemblyAt = &binding.Field, binding.AssemblyAt
		if binding.Constructor != "" {
			fn := facts.Functions[binding.Constructor]
			edge.Constructor = entity("Constructor", binding.Constructor, fn.Package)
		}
		out.Edges = append(out.Edges, edge.withUnknown(binding.Reason))
	}
}

func projectPackageRoles(out *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) map[string]archfacts.PackageRoleInference {
	roles := make(map[string]archfacts.PackageRoleInference, len(facts.PackageRoles))
	for _, role := range facts.PackageRoles {
		if facts.TypeCoverage[role.Package] != archfacts.Complete {
			role.Role, role.Gaps = "unknown", []string{"incomplete_package_view"}
		}
		roles[role.Package] = role
		out.PackageRoles = append(out.PackageRoles, role)
		entity("Module", role.Package, role.Package)
	}
	return roles
}

func projectConcreteDependencies(out *SemanticGraph, facts archfacts.Go, roles map[string]archfacts.PackageRoleInference, entity func(kind, name, module string) string) {
	for _, dep := range facts.ConcreteDependencies {
		source := entity(dep.SourceKind, dep.Source, dep.SourcePackage)
		target := ""
		if dep.Type != "" {
			target = entity("Type", dep.Type, dep.TargetPackage)
		} else if dep.TargetPackage != "" {
			target = entity("Module", dep.TargetPackage, dep.TargetPackage)
		}
		anchors := []archfacts.Anchor{dep.Use}
		if dep.Declaration.File != "" {
			anchors = append(anchors, dep.Declaration)
		}
		reason := concreteDepCoverageReason(dep, facts.TypeCoverage)
		edge := semanticEdge("DependsOn", source, target, "go-concrete-"+dep.UseKind, anchors).withUnknown(reason)
		assessment := assessDIP(dep, reason, roles[dep.SourcePackage], roles[dep.TargetPackage])
		edge.DIP = &assessment
		out.Edges = append(out.Edges, edge)
	}
}

func concreteDepCoverageReason(dep archfacts.ConcreteDependencyFact, coverage map[string]archfacts.CoverageState) string {
	if dep.Reason != "" {
		return dep.Reason
	}
	if coverage[dep.SourcePackage] != archfacts.Complete || coverage[dep.TargetPackage] != archfacts.Complete {
		return "incomplete_dependency_view"
	}
	return ""
}

func projectBoundaryFacts(out *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) {
	for _, fact := range facts.Boundaries {
		source := entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package)
		target := ""
		if fact.Target.Name != "" {
			target = entity(fact.Target.Kind, fact.Target.Name, fact.Target.Package)
		}
		edge := semanticEdge(fact.Kind, source, target, fact.Scope, fact.Anchors).withUnknown(fact.Reason)
		edge.FrameworkOrigin = fact.FrameworkOrigin
		if fact.Rule != "" {
			outcome := "confirmed_violation"
			if fact.Reason != "" {
				outcome = "insufficient_evidence"
			}
			edge.Boundary = &BoundaryAssessment{Rule: fact.Rule, Outcome: outcome}
		}
		out.Edges = append(out.Edges, edge)
	}
}

func projectArchitectureEdgeFacts(out *SemanticGraph, facts archfacts.Go, entity func(kind, name, module string) string) {
	for _, fact := range facts.Architecture {
		source := entity(fact.Source.Kind, fact.Source.Name, fact.Source.Package)
		target := ""
		if fact.Target.Name != "" {
			target = entity(fact.Target.Kind, fact.Target.Name, fact.Target.Package)
		}
		edge := semanticEdge("Call", source, target, fact.Scope, fact.Anchors).withUnknown(fact.Reason)
		edge.Boundary = &BoundaryAssessment{Rule: fact.Rule, Outcome: "confirmed_violation"}
		if fact.Reason != "" {
			edge.Boundary.Outcome = "insufficient_evidence"
		}
		out.Edges = append(out.Edges, edge)
	}
}

func compactInterfaceConsumerMethods(consumers []InterfaceConsumer) {
	for i := range consumers {
		row := &consumers[i]
		slices.Sort(row.ObservedMethods)
		row.ObservedMethods = slices.Compact(row.ObservedMethods)
		slices.Sort(row.DeclaredMethods)
		row.DeclaredMethods = slices.Compact(row.DeclaredMethods)
	}
}

// 该判定随旁件提供审计证据，不参与 Finding、Stop 或核销。
func assessDIP(dep archfacts.ConcreteDependencyFact, unresolved string, source, target archfacts.PackageRoleInference) DependencyAssessment {
	if unresolved != "" {
		return DependencyAssessment{"insufficient_evidence", unresolved}
	}
	if source.Role == "composition_root" {
		return DependencyAssessment{"not_applicable", "observed_composition_root"}
	}
	if hasUnprovenDIPRole(source.Role) || hasUnprovenDIPRole(target.Role) {
		return DependencyAssessment{"insufficient_evidence", "package_roles_unproven"}
	}
	if !isCoreToInfraDIPDirection(source.Role, target.Role) {
		return DependencyAssessment{"not_applicable", "outside_core_to_infrastructure_direction"}
	}
	if isAssemblyDIPDependency(dep) {
		return DependencyAssessment{"insufficient_evidence", "assembly_intent_requires_review"}
	}
	if source.Role == "application" {
		return DependencyAssessment{"insufficient_evidence", "port_consumer_alone_does_not_prove_core"}
	}
	if !hasAdapterIOSignal(target, dep.Type) {
		return DependencyAssessment{"insufficient_evidence", "infrastructure_role_unproven_for_type"}
	}
	return DependencyAssessment{"confirmed_violation", "core_uses_concrete_io_adapter"}
}

func isCoreToInfraDIPDirection(sourceRole, targetRole string) bool {
	return isCoreRole(sourceRole) && targetRole == "infrastructure"
}

func hasUnprovenDIPRole(role string) bool {
	return role == "" || role == "unknown" || role == "mixed"
}

func isAssemblyDIPDependency(dep archfacts.ConcreteDependencyFact) bool {
	return dep.AssemblyContext || dep.UseKind == "port_assembly" || dep.UseKind == "field_assembly"
}

func hasAdapterIOSignal(target archfacts.PackageRoleInference, typ string) bool {
	return slices.ContainsFunc(target.Evidence, func(s archfacts.RoleSignal) bool {
		return s.Kind == "adapter_io" && s.Type == typ
	})
}

func (edge SemanticEdge) withUnknown(reason string) SemanticEdge {
	if reason != "" {
		edge.ResolutionState, edge.Confidence, edge.Reason = "unknown", "unknown", reason
	}
	return edge
}

func semanticEdge(kind, source, target, scope string, anchors []archfacts.Anchor) SemanticEdge {
	return SemanticEdge{
		Kind: kind, Source: source, Target: target, ResolutionState: "resolved",
		EvidenceAnchors: anchors, AnalysisScope: scope, FrameworkOrigin: "none",
		Confidence: "high", EvidenceVersion: SemanticGraphVersion,
	}
}

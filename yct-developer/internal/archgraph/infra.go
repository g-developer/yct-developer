package archgraph

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

const InfraSemanticGraphVersion = "infra-semantic-graph/1"
const kubernetesInfraEvidenceVersion = "infra-semantic-graph/2"
const kubernetesIngressEvidenceVersion = "kubernetes-ingress-service-declaration/1"
const dockerFinalDeclarationVersion = "dockerfile-final-declaration/1"

type InfraSemanticGraph struct {
	Version  string          `json:"version"`
	Entities []ProgramEntity `json:"entities"`
	Edges    []SemanticEdge  `json:"edges"`
}

type infraRelationSpec struct {
	kind    string
	scope   string
	origin  string
	version string
}

var infraRelationSpecs = map[archfacts.InfraRelation]infraRelationSpec{
	archfacts.NginxScope:                {"Constructs", "nginx-local-scope", "nginx", InfraSemanticGraphVersion},
	archfacts.NginxProxy:                {"DependsOn", "nginx-local-proxy-pass", "nginx", InfraSemanticGraphVersion},
	archfacts.NginxInclude:              {"Import", "nginx-local-include", "nginx", InfraSemanticGraphVersion},
	archfacts.NginxLocalPolicy:          {"Reads", "nginx-local-policy", "nginx", "nginx-local-policy-declaration/1"},
	archfacts.DockerFinalStage:          {"Constructs", "dockerfile-default-final-stage", "dockerfile", InfraSemanticGraphVersion},
	archfacts.DockerFinalBase:           {"DependsOn", "dockerfile-default-final-base", "dockerfile", InfraSemanticGraphVersion},
	archfacts.DockerFinalUser:           {"Reads", "dockerfile-default-final-user", "dockerfile", InfraSemanticGraphVersion},
	archfacts.DockerFinalEntrypoint:     {"Reads", "dockerfile-default-final-entrypoint", "dockerfile", dockerFinalDeclarationVersion},
	archfacts.DockerFinalCmd:            {"Reads", "dockerfile-default-final-cmd", "dockerfile", dockerFinalDeclarationVersion},
	archfacts.DockerFinalHealthcheck:    {"Reads", "dockerfile-default-final-healthcheck", "dockerfile", dockerFinalDeclarationVersion},
	archfacts.DockerFinalCopyFrom:       {"DependsOn", "dockerfile-default-final-copy-from", "dockerfile", dockerFinalDeclarationVersion},
	archfacts.KubernetesServiceSelector: {"DependsOn", "kubernetes-service-selector", "kubernetes", kubernetesInfraEvidenceVersion},
	archfacts.KubernetesSliceService:    {"DependsOn", "kubernetes-endpointslice-service-reference", "kubernetes", kubernetesInfraEvidenceVersion},
	archfacts.KubernetesIngressService:  {"DependsOn", "kubernetes-ingress-service-reference", "kubernetes", kubernetesIngressEvidenceVersion},
}

// ProjectInfraFacts uses the shared vocabulary for declarations in scanned files.
func ProjectInfraFacts(facts []archfacts.InfraFact) *InfraSemanticGraph {
	if len(facts) == 0 {
		return nil
	}
	graph := &InfraSemanticGraph{Version: InfraSemanticGraphVersion}
	seen := make(map[string]bool)
	for _, fact := range slices.Concat(facts, projectKubernetesRelations(facts)) {
		if fact.Kubernetes != nil {
			continue
		}
		spec, ok := infraRelationSpecs[fact.Relation]
		if !ok {
			continue
		}
		graph.Edges = append(graph.Edges, buildInfraEdge(graph, seen, fact, spec))
	}
	if len(graph.Edges) == 0 {
		return nil
	}
	slices.SortFunc(graph.Entities, func(a, b ProgramEntity) int { return strings.Compare(a.ID, b.ID) })
	return graph
}

func internInfraEntity(graph *InfraSemanticGraph, seen map[string]bool, origin string, node archfacts.InfraNode) string {
	if node.At.File == "" {
		return ""
	}
	kind := "Resource"
	if node.Entry {
		kind = "Framework Entry"
	}
	id := fmt.Sprintf("%s:%s:%d:%d", origin, node.At.File, node.At.Line, node.At.Column)
	if !seen[id] {
		seen[id] = true
		graph.Entities = append(graph.Entities, ProgramEntity{ID: id, Kind: kind, Name: node.Name})
	}
	return id
}

func buildInfraEdge(graph *InfraSemanticGraph, seen map[string]bool, fact archfacts.InfraFact, spec infraRelationSpec) SemanticEdge {
	source := internInfraEntity(graph, seen, spec.origin, fact.Source)
	var target string
	var targetAt archfacts.Anchor
	if fact.Reason == "" {
		target = internInfraEntity(graph, seen, spec.origin, fact.Target)
		if fact.Relation != archfacts.KubernetesIngressService {
			targetAt = fact.Target.At
		}
	}
	anchors := []archfacts.Anchor{fact.At}
	for _, at := range []archfacts.Anchor{fact.Source.At, targetAt, fact.Cause} {
		if at.Line > 0 && !slices.Contains(anchors, at) {
			anchors = append(anchors, at)
		}
	}
	anchors = append(anchors, fact.Evidence...)
	edge := semanticEdge(spec.kind, source, target, spec.scope, anchors).withUnknown(fact.Reason)
	edge.FrameworkOrigin, edge.EvidenceVersion = spec.origin, spec.version
	edge.NginxPolicy = fact.NginxPolicy
	return edge
}

type kubernetesIdentity struct {
	namespace string
	kind      string
	name      string
}

func kubernetesKey(fact archfacts.InfraFact) kubernetesIdentity {
	return kubernetesIdentity{fact.Kubernetes.Namespace, fact.Kubernetes.Kind, fact.Source.Name}
}

type kubernetesLabelTarget struct {
	fact   archfacts.InfraFact
	labels map[string]archfacts.KubernetesLabel
}

func projectKubernetesRelations(facts []archfacts.InfraFact) []archfacts.InfraFact {
	declarations, counts, services := indexKubernetesDeclarations(facts)
	workloads := indexKubernetesWorkloads(declarations, counts)
	var relations []archfacts.InfraFact
	for _, declaration := range declarations {
		relations = appendKubernetesRelations(relations, declaration, counts, services, workloads)
	}
	return relations
}

func indexKubernetesDeclarations(facts []archfacts.InfraFact) ([]archfacts.InfraFact, map[kubernetesIdentity]int, map[kubernetesIdentity]archfacts.InfraFact) {
	var declarations []archfacts.InfraFact
	counts := make(map[kubernetesIdentity]int)
	services := make(map[kubernetesIdentity]archfacts.InfraFact)
	for _, fact := range facts {
		if fact.Kubernetes == nil {
			continue
		}
		declarations = append(declarations, fact)
		if fact.Source.Name == "" {
			continue
		}
		key := kubernetesKey(fact)
		counts[key]++
		// A root cause invalidates the declaration as a target. Selector evidence
		// is separate from Service identity, including for selectorless Services.
		if fact.Relation == archfacts.KubernetesServiceSelector && fact.Cause.File == "" {
			services[key] = fact
		}
	}
	slices.SortFunc(declarations, func(a, b archfacts.InfraFact) int {
		left, right := a.Source.At, b.Source.At
		return cmp.Or(cmp.Compare(left.File, right.File), cmp.Compare(left.Line, right.Line), cmp.Compare(left.Column, right.Column))
	})
	return declarations, counts, services
}

func indexKubernetesWorkloads(declarations []archfacts.InfraFact, counts map[kubernetesIdentity]int) map[string][]kubernetesLabelTarget {
	workloads := make(map[string][]kubernetesLabelTarget)
	for _, fact := range declarations {
		resource := fact.Kubernetes
		if fact.Relation != archfacts.KubernetesWorkloadLabels || resource.Namespace == "" ||
			counts[kubernetesKey(fact)] != 1 || len(resource.Labels) == 0 {
			continue
		}
		labels := make(map[string]archfacts.KubernetesLabel, len(resource.Labels))
		for _, label := range resource.Labels {
			labels[label.Key] = label
		}
		workloads[resource.Namespace] = append(workloads[resource.Namespace], kubernetesLabelTarget{fact, labels})
	}
	return workloads
}

func appendKubernetesRelations(
	relations []archfacts.InfraFact,
	declaration archfacts.InfraFact,
	counts map[kubernetesIdentity]int,
	services map[kubernetesIdentity]archfacts.InfraFact,
	workloads map[string][]kubernetesLabelTarget,
) []archfacts.InfraFact {
	resource := declaration.Kubernetes
	if declaration.At.File == "" && len(resource.Backends) == 0 {
		return relations
	}
	relation := buildBaseKubernetesRelation(declaration, counts)
	if relation.Relation == archfacts.KubernetesIngressService && len(resource.Backends) > 0 {
		return appendKubernetesIngressBackends(relations, relation, resource, counts, services)
	}
	if relation.Reason == "" {
		switch relation.Relation {
		case archfacts.KubernetesSliceService:
			resolveKubernetesSliceService(&relation, resource, counts, services)
		case archfacts.KubernetesServiceSelector:
			if matched, ok := appendKubernetesSelectorMatches(relations, relation, resource, workloads[resource.Namespace]); ok {
				return matched
			}
			relation.Reason = "No unique scanned workload declaration in another file with this namespace and all selector labels"
		}
	}
	return append(relations, relation)
}

func buildBaseKubernetesRelation(declaration archfacts.InfraFact, counts map[kubernetesIdentity]int) archfacts.InfraFact {
	resource := declaration.Kubernetes
	relation := declaration
	relation.Kubernetes = nil
	if resource.NamespaceAt.Line > 0 {
		relation.Evidence = append(relation.Evidence, resource.NamespaceAt)
	}
	for _, label := range resource.Labels {
		relation.Evidence = append(relation.Evidence, label.At)
	}
	if relation.Reason == "" {
		if resource.Namespace == "" {
			relation.Reason = "Source namespace is not explicitly resolved"
		} else if counts[kubernetesKey(declaration)] != 1 {
			relation.Reason = "Source identity is ambiguous among scanned declarations"
		}
	}
	return relation
}

func appendKubernetesIngressBackends(
	relations []archfacts.InfraFact,
	relation archfacts.InfraFact,
	resource *archfacts.KubernetesDeclaration,
	counts map[kubernetesIdentity]int,
	services map[kubernetesIdentity]archfacts.InfraFact,
) []archfacts.InfraFact {
	for _, backend := range resource.Backends {
		ref := relation
		ref.At = backend.At
		ref.Evidence = slices.Clone(relation.Evidence)
		if backend.PortAt.File != "" {
			ref.Evidence = append(ref.Evidence, backend.PortAt)
		}
		if backend.PortFieldAt.File != "" {
			ref.Evidence = append(ref.Evidence, backend.PortFieldAt)
		}
		if ref.Reason == "" {
			ref.Reason = backend.Reason
		}
		if ref.Reason == "" {
			key := kubernetesIdentity{resource.Namespace, "Service", backend.ServiceName}
			target := services[key]
			if counts[key] == 1 && target.Source.At.File != "" {
				ref.Target = target.Source
				ref.Evidence = append(ref.Evidence, target.Kubernetes.IngressTargetEvidence...)
			} else {
				ref.Reason = "No unique Service declaration with this namespace and name among scanned declarations"
			}
		}
		relations = append(relations, ref)
	}
	return relations
}

func resolveKubernetesSliceService(
	relation *archfacts.InfraFact,
	resource *archfacts.KubernetesDeclaration,
	counts map[kubernetesIdentity]int,
	services map[kubernetesIdentity]archfacts.InfraFact,
) {
	key := kubernetesIdentity{resource.Namespace, "Service", resource.ServiceName}
	target := services[key]
	if counts[key] == 1 && target.Source.At.File != "" && target.Source.At.File != relation.Source.At.File {
		relation.Target = target.Source
		relation.Evidence = append(relation.Evidence, target.Kubernetes.NamespaceAt)
		return
	}
	relation.Reason = "No unique Service declaration in another scanned file with this namespace and name"
}

func appendKubernetesSelectorMatches(
	relations []archfacts.InfraFact,
	relation archfacts.InfraFact,
	resource *archfacts.KubernetesDeclaration,
	targets []kubernetesLabelTarget,
) ([]archfacts.InfraFact, bool) {
	start := len(relations)
	for _, target := range targets {
		if target.fact.Source.At.File == relation.Source.At.File || !target.matches(resource.Labels) {
			continue
		}
		match := relation
		match.Evidence = slices.Clone(relation.Evidence)
		for _, selector := range resource.Labels {
			match.Evidence = append(match.Evidence, target.labels[selector.Key].At)
		}
		match.Target = target.fact.Source
		match.Evidence = append(match.Evidence, target.fact.Kubernetes.NamespaceAt)
		relations = append(relations, match)
	}
	return relations, len(relations) != start
}

func (target kubernetesLabelTarget) matches(selector []archfacts.KubernetesLabel) bool {
	for _, requirement := range selector {
		label, ok := target.labels[requirement.Key]
		if !ok || label.Value != requirement.Value {
			return false
		}
	}
	return true
}

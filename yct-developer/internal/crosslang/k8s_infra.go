package crosslang

import (
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

var (
	k8sDNSLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	k8sLabelPart  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`)
	k8sPortLetter = regexp.MustCompile(`[a-z]`)
)

func k8sDNSName(value string) bool {
	if len(value) > 253 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if len(part) > 63 || !k8sDNSLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func k8sLocalMapping(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.MappingNode && node.Tag == "!!map" && k8sReadinessMapping(node)
}

// k8sLocalField returns the original value and key without resolving aliases or merges.
func k8sLocalField(node *yaml.Node, name string) (value, key *yaml.Node) {
	if !k8sLocalMapping(node) {
		return nil, nil
	}
	return k8sDirectField(node, name)
}

func k8sDirectField(node *yaml.Node, name string) (value, key *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return nil, nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		field := node.Content[i]
		if k8sString(field) && field.Value == name {
			if key != nil {
				return nil, nil
			}
			value, key = node.Content[i+1], field
		}
	}
	return value, key
}

func validK8sLabelKeyName(raw string) bool {
	name := raw
	if prefix, suffix, qualified := strings.Cut(raw, "/"); qualified {
		if !k8sDNSName(prefix) {
			return false
		}
		name = suffix
	}
	return len(name) <= 63 && k8sLabelPart.MatchString(name)
}

func validK8sLabelValue(value *yaml.Node) bool {
	if value.Kind != yaml.ScalarNode || value.Tag != "!!str" || len(value.Value) > 63 {
		return false
	}
	return value.Value == "" || k8sLabelPart.MatchString(value.Value)
}

func k8sLocalLabels(node *yaml.Node, anchor func(*yaml.Node) archfacts.Anchor) []archfacts.KubernetesLabel {
	if !k8sLocalMapping(node) || len(node.Content) == 0 {
		return nil
	}
	labels := make([]archfacts.KubernetesLabel, 0, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if !validK8sLabelKeyName(key.Value) || !validK8sLabelValue(value) {
			return nil
		}
		labels = append(labels, archfacts.KubernetesLabel{Key: key.Value, Value: value.Value, At: anchor(key)})
	}
	return labels
}

type k8sAPIRelationKey struct {
	api  string
	kind string
}

var k8sExactRelations = map[k8sAPIRelationKey]archfacts.InfraRelation{
	{"v1", "Service"}:                        archfacts.KubernetesServiceSelector,
	{"discovery.k8s.io/v1", "EndpointSlice"}: archfacts.KubernetesSliceService,
	{"networking.k8s.io/v1", "Ingress"}:      archfacts.KubernetesIngressService,
}

func k8sDeclarationRelation(api *yaml.Node, kind string) (archfacts.InfraRelation, bool) {
	if rel, ok := k8sExactRelations[k8sAPIRelationKey{api.Value, kind}]; ok {
		return rel, true
	}
	if k8sStandardWorkloadAPI(kind, api) {
		return archfacts.KubernetesWorkloadLabels, true
	}
	return 0, false
}

func makeK8sAnchorHelpers(file string, offset, firstColumnOffset int) (legacy, original func(*yaml.Node) archfacts.Anchor) {
	legacy = func(node *yaml.Node) archfacts.Anchor {
		if node == nil {
			return archfacts.Anchor{}
		}
		column := node.Column
		if node.Line == 1 {
			column += firstColumnOffset
		}
		return archfacts.Anchor{File: file, Line: offset + node.Line, Column: column}
	}
	original = func(node *yaml.Node) archfacts.Anchor {
		at := legacy(node)
		if node != nil && node.Line == 1 && offset > 0 {
			// 同行文档的 YAML 视图已移除前缀 ---。
			at.Column += len("---")
		}
		return at
	}
	return legacy, original
}

func populateK8sServiceFact(root, name *yaml.Node, namespaceKey *yaml.Node, fact *archfacts.InfraFact, anchor, originalAnchor func(*yaml.Node) archfacts.Anchor) {
	fact.Kubernetes.IngressTargetEvidence = []archfacts.Anchor{originalAnchor(name), originalAnchor(namespaceKey)}
	spec, specKey := k8sLocalField(root, "spec")
	selector, key := k8sLocalField(spec, "selector")
	fact.At = anchor(key)
	if key == nil {
		if spec != nil && !k8sLocalMapping(spec) {
			fact.At = anchor(specKey)
			fact.Reason = "Service spec could not be resolved"
		}
		return
	}
	fact.Kubernetes.Labels = k8sLocalLabels(selector, anchor)
	if len(fact.Kubernetes.Labels) > 0 {
		return
	}
	if k8sLocalMapping(selector) && len(selector.Content) == 0 {
		fact.At = archfacts.Anchor{}
		return
	}
	fact.Reason = "Service selector is not a complete local string mapping"
}

func populateK8sSliceFact(metadata *yaml.Node, fact *archfacts.InfraFact, anchor func(*yaml.Node) archfacts.Anchor) {
	labels, labelsKey := k8sDirectField(metadata, "labels")
	service, key := k8sLocalField(labels, "kubernetes.io/service-name")
	fact.At = anchor(key)
	if k8sString(service) && k8sDNSName(service.Value) {
		fact.Kubernetes.ServiceName = service.Value
		return
	}
	if key != nil {
		fact.Reason = "EndpointSlice service name could not be resolved"
		return
	}
	if labels != nil && !k8sLocalMapping(labels) {
		fact.At = anchor(labelsKey)
		fact.Reason = "EndpointSlice labels could not be resolved"
	}
}

func populateK8sWorkloadFact(kind string, root, metadata *yaml.Node, fact *archfacts.InfraFact, anchor func(*yaml.Node) archfacts.Anchor) {
	if kind != "Pod" {
		spec, _ := k8sLocalField(root, "spec")
		template, _ := k8sLocalField(spec, "template")
		metadata, _ = k8sLocalField(template, "metadata")
	}
	labels, _ := k8sLocalField(metadata, "labels")
	fact.Kubernetes.Labels = k8sLocalLabels(labels, anchor)
}

type k8sDeclSourceCtx struct {
	root, metadata, name, nameKey, metadataKey *yaml.Node
	hasName, ingress                           bool
	anchor                                     func(*yaml.Node) archfacts.Anchor
}

func assignK8sFactSource(fact *archfacts.InfraFact, sc k8sDeclSourceCtx) {
	if sc.hasName && (!sc.ingress || k8sLocalMapping(sc.metadata)) {
		fact.Source = archfacts.InfraNode{At: sc.anchor(sc.name), Name: sc.name.Value}
		return
	}
	source := sc.nameKey
	if source == nil {
		source = sc.metadataKey
	}
	if source == nil {
		source = sc.root
	}
	fact.Source.At = sc.anchor(source)
	fact.Reason = "Ingress metadata.name is not an unambiguous local name"
}

func initK8sDeclarationFact(root, metadata *yaml.Node, relation archfacts.InfraRelation, kind string, anchor func(*yaml.Node) archfacts.Anchor) (archfacts.InfraFact, *yaml.Node, *yaml.Node, bool) {
	_, metadataKey := k8sDirectField(root, "metadata")
	name, nameKey := k8sDirectField(metadata, "name")
	ingress := relation == archfacts.KubernetesIngressService
	hasName := k8sString(name) && k8sDNSName(name.Value)
	if !ingress && !hasName {
		return archfacts.InfraFact{}, nil, nil, false
	}
	resource := &archfacts.KubernetesDeclaration{Kind: kind}
	namespace, namespaceKey := k8sLocalField(metadata, "namespace")
	resource.NamespaceAt = anchor(namespaceKey)
	if k8sString(namespace) && len(namespace.Value) <= 63 && k8sDNSLabel.MatchString(namespace.Value) {
		resource.Namespace = namespace.Value
	}
	fact := archfacts.InfraFact{Relation: relation, Kubernetes: resource}
	assignK8sFactSource(&fact, k8sDeclSourceCtx{
		root: root, metadata: metadata, name: name, nameKey: nameKey, metadataKey: metadataKey,
		hasName: hasName, ingress: ingress, anchor: anchor,
	})
	return fact, name, namespaceKey, true
}

type k8sDeclEmitCtx struct {
	relation     archfacts.InfraRelation
	kind         string
	root         *yaml.Node
	metadata     *yaml.Node
	name         *yaml.Node
	namespaceKey *yaml.Node
	anchor       func(*yaml.Node) archfacts.Anchor
	origAnchor   func(*yaml.Node) archfacts.Anchor
}

func observeK8sStructuredFact(fact *archfacts.InfraFact, dc k8sDeclEmitCtx) {
	switch dc.relation {
	case archfacts.KubernetesServiceSelector:
		populateK8sServiceFact(dc.root, dc.name, dc.namespaceKey, fact, dc.anchor, dc.origAnchor)
	case archfacts.KubernetesSliceService:
		populateK8sSliceFact(dc.metadata, fact, dc.anchor)
	case archfacts.KubernetesWorkloadLabels:
		populateK8sWorkloadFact(dc.kind, dc.root, dc.metadata, fact, dc.anchor)
	}
}

func emitK8sIngressDeclFact(fact archfacts.InfraFact, root *yaml.Node, localRoot bool, anchor func(*yaml.Node) archfacts.Anchor, emit func(archfacts.InfraFact)) {
	spec, key := k8sDirectField(root, "spec")
	fact.Kubernetes.Backends = k8sIngressBackends(spec, key, anchor)
	if !localRoot && spec == nil && fact.Source.Name != "" {
		fact.At = anchor(root)
		fact.Cause = fact.At
	}
	emit(fact)
}

func observeKubernetesDeclaration(file string, root *yaml.Node, offset, firstColumnOffset int, emit func(archfacts.InfraFact)) {
	api, _ := k8sDirectField(root, "apiVersion")
	kind, _ := k8sDirectField(root, "kind")
	if !k8sString(api) || !k8sString(kind) {
		return
	}
	relation, ok := k8sDeclarationRelation(api, kind.Value)
	if !ok {
		return
	}
	legacyAnchor, originalAnchor := makeK8sAnchorHelpers(file, offset, firstColumnOffset)
	anchor := legacyAnchor
	if relation == archfacts.KubernetesIngressService {
		anchor = originalAnchor
	}
	metadata, _ := k8sDirectField(root, "metadata")
	fact, name, namespaceKey, valid := initK8sDeclarationFact(root, metadata, relation, kind.Value, anchor)
	if !valid {
		return
	}
	localRoot := k8sLocalMapping(root)
	if !localRoot && fact.Reason == "" {
		fact.Reason = "Kubernetes declaration root is not a complete local mapping"
	}
	if relation == archfacts.KubernetesIngressService {
		emitK8sIngressDeclFact(fact, root, localRoot, anchor, emit)
		return
	}
	if !localRoot {
		fact.At, fact.Cause = anchor(root), anchor(root)
		emit(fact)
		return
	}
	observeK8sStructuredFact(&fact, k8sDeclEmitCtx{
		relation: relation, kind: kind.Value, root: root, metadata: metadata,
		name: name, namespaceKey: namespaceKey, anchor: legacyAnchor, origAnchor: originalAnchor,
	})
	emit(fact)
}

func appendIngressBackendNode(backends []archfacts.KubernetesIngressBackend, backend, key *yaml.Node, anchor func(*yaml.Node) archfacts.Anchor) []archfacts.KubernetesIngressBackend {
	if backend == nil {
		return backends
	}
	if !k8sLocalMapping(backend) {
		return append(backends, archfacts.KubernetesIngressBackend{At: anchor(key), Reason: "Ingress backend is not a complete local mapping"})
	}
	service, serviceKey := k8sLocalField(backend, "service")
	resource, _ := k8sLocalField(backend, "resource")
	if service == nil {
		if !k8sLocalMapping(resource) {
			return append(backends, archfacts.KubernetesIngressBackend{At: anchor(key), Reason: "Ingress backend does not declare a local service or resource"})
		}
		return backends
	}
	name, nameKey := k8sLocalField(service, "name")
	port, portKey := k8sLocalField(service, "port")
	ref := archfacts.KubernetesIngressBackend{At: anchor(serviceKey), PortAt: anchor(portKey)}
	if nameKey != nil {
		ref.At = anchor(nameKey)
	}
	switch {
	case resource != nil:
		ref.Reason = "Ingress backend declares both service and resource"
	case !k8sString(name) || len(name.Value) > 63 || !k8sDNSLabel.MatchString(name.Value):
		ref.Reason = "Ingress backend service name could not be resolved"
	default:
		ref.ServiceName = name.Value
		if field := k8sIngressPortField(port); field != nil {
			ref.PortFieldAt = anchor(field)
		} else {
			ref.Reason = "Ingress backend service port is not a valid local name or number"
		}
	}
	return append(backends, ref)
}

func k8sYAMLSeqItems(node, key *yaml.Node, reason string, backends *[]archfacts.KubernetesIngressBackend, anchor func(*yaml.Node) archfacts.Anchor) []*yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" {
		*backends = append(*backends, archfacts.KubernetesIngressBackend{At: anchor(key), Reason: reason})
		return nil
	}
	return node.Content
}

func appendIngressRuleBackends(backends []archfacts.KubernetesIngressBackend, rule *yaml.Node, anchor func(*yaml.Node) archfacts.Anchor) []archfacts.KubernetesIngressBackend {
	if !k8sLocalMapping(rule) {
		return append(backends, archfacts.KubernetesIngressBackend{At: anchor(rule), Reason: "Ingress rule is not a complete local mapping"})
	}
	http, httpKey := k8sLocalField(rule, "http")
	if http == nil {
		return backends
	}
	if !k8sLocalMapping(http) {
		return append(backends, archfacts.KubernetesIngressBackend{At: anchor(httpKey), Reason: "Ingress rule http is not a complete local mapping"})
	}
	paths, pathsKey := k8sLocalField(http, "paths")
	for _, path := range k8sYAMLSeqItems(paths, pathsKey, "Ingress HTTP paths are not a local sequence", &backends, anchor) {
		if !k8sLocalMapping(path) {
			backends = append(backends, archfacts.KubernetesIngressBackend{At: anchor(path), Reason: "Ingress HTTP path is not a complete local mapping"})
			continue
		}
		backend, key := k8sLocalField(path, "backend")
		if key == nil {
			backends = append(backends, archfacts.KubernetesIngressBackend{At: anchor(path), Reason: "Ingress HTTP path does not declare a backend"})
			continue
		}
		backends = appendIngressBackendNode(backends, backend, key, anchor)
	}
	return backends
}

func k8sIngressBackends(spec, specKey *yaml.Node, anchor func(*yaml.Node) archfacts.Anchor) []archfacts.KubernetesIngressBackend {
	if spec == nil {
		return nil
	}
	var backends []archfacts.KubernetesIngressBackend
	if !k8sLocalMapping(spec) {
		return append(backends, archfacts.KubernetesIngressBackend{At: anchor(specKey), Reason: "Ingress spec is not a complete local mapping"})
	}
	defBackend, defKey := k8sLocalField(spec, "defaultBackend")
	backends = appendIngressBackendNode(backends, defBackend, defKey, anchor)
	rules, rulesKey := k8sLocalField(spec, "rules")
	for _, rule := range k8sYAMLSeqItems(rules, rulesKey, "Ingress rules are not a local sequence", &backends, anchor) {
		backends = appendIngressRuleBackends(backends, rule, anchor)
	}
	return backends
}

func isValidK8sPortName(value *yaml.Node) bool {
	return k8sString(value) && len(value.Value) <= 15 && k8sDNSLabel.MatchString(value.Value) &&
		k8sPortLetter.MatchString(value.Value) && !strings.Contains(value.Value, "--")
}

func isValidK8sPortNumber(value *yaml.Node) bool {
	var number int
	return value.Kind == yaml.ScalarNode && value.Tag == "!!int" &&
		value.Decode(&number) == nil && number >= 1 && number <= 65535
}

func k8sIngressPortField(port *yaml.Node) *yaml.Node {
	if !k8sLocalMapping(port) || len(port.Content) != 2 {
		return nil
	}
	key, value := port.Content[0], port.Content[1]
	if key.Value == "name" && isValidK8sPortName(value) {
		return key
	}
	if key.Value == "number" && isValidK8sPortNumber(value) {
		return key
	}
	return nil
}

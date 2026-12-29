package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"regexp"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

var k8sDocumentSeparator = regexp.MustCompile(`(?m)\n---(?:[ \t]+|$)`)

func k8sReadinessDocuments(text string) map[int]string {
	parts := k8sDocumentSeparator.Split(text, -1)
	documents := make(map[int]string, len(parts))
	offset := 0
	for _, doc := range parts {
		documents[offset] = doc
		nl := strings.Count(doc, "\n")
		offset += nl + 1
	}
	return documents
}

func isK8sWorkload(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet":
		return true
	}
	return false
}

type k8sReadinessRequest struct {
	file       string
	offset     int
	legacyKind string
	legacyName string
	legacyLine int
	report     func(protocol.InfraScopeGap)
}

func (r k8sReadinessRequest) gap(kind, name string, legacyLine int, node *yaml.Node, reason string) {
	if r.report == nil {
		return
	}
	anchor := legacyLine
	if node != nil {
		anchor = r.offset + node.Line
	}
	r.report(protocol.InfraScopeGap{
		Coverage: archfacts.Coverage{Predicate: "k8s-readiness-declaration", Subject: kind + ":" + name, State: archfacts.Partial},
		File:     r.file, LineStart: anchor, LineEnd: anchor, Reason: reason,
	})
}

func resolveK8sPodSpecNode(req k8sReadinessRequest, resource *yaml.Node, kind, name string, line int) (*yaml.Node, bool) {
	spec := composeField(resource, "spec")
	if !k8sReadinessMapping(spec) {
		req.gap(kind, name, line, spec, "Workload spec could not be resolved")
		return nil, false
	}
	if kind != "Pod" {
		if template := composeField(spec, "template"); !k8sReadinessMapping(template) {
			req.gap(kind, name, line, template, "Workload pod template could not be resolved")
			return nil, false
		}
	}
	podSpec := k8sPodSpec(resource, kind)
	if !k8sReadinessMapping(podSpec) {
		req.gap(kind, name, line, podSpec, "Workload PodSpec could not be resolved")
		return nil, false
	}
	gates := composeField(podSpec, "readinessGates")
	if gates != nil && (gates.Kind != yaml.SequenceNode || len(gates.Content) != 0) {
		req.gap(kind, name, line, gates, "PodSpec readinessGates cannot be assessed from container probe declarations")
		return nil, false
	}
	return podSpec, true
}

func resolveK8sWorkloadIdentity(req k8sReadinessRequest, resource *yaml.Node) (kind, name, apiVer string, line int, ok bool) {
	if resource == nil {
		if isK8sWorkload(req.legacyKind) {
			req.gap(req.legacyKind, req.legacyName, req.legacyLine, nil, "Workload YAML could not be parsed")
		}
		return "", "", "", 0, false
	}
	rootKind := composeField(resource, "kind")
	if !k8sString(rootKind) || !isK8sWorkload(rootKind.Value) {
		return "", "", "", 0, false
	}
	kind, line = rootKind.Value, req.offset+rootKind.Line
	if metadataName := composeField(composeField(resource, "metadata"), "name"); k8sString(metadataName) {
		name = metadataName.Value
	}
	apiVersion := composeField(resource, "apiVersion")
	if !k8sString(apiVersion) || !k8sReadinessMapping(resource) {
		req.gap(kind, name, line, rootKind, "Workload root fields could not be resolved")
		return "", "", "", 0, false
	}
	if !k8sStandardWorkloadAPI(kind, apiVersion) {
		req.gap(kind, name, line, rootKind, fmt.Sprintf("Workload API identity %s / %s is not supported for readiness declarations", apiVersion.Value, kind))
		return "", "", "", 0, false
	}
	return kind, name, apiVersion.Value, line, true
}

func resolveK8sPodContainers(req k8sReadinessRequest, resource *yaml.Node) (kind, name string, line int, apiVer string, containers *yaml.Node, ok bool) {
	kind, name, apiVer, line, ok = resolveK8sWorkloadIdentity(req, resource)
	if !ok {
		return "", "", 0, "", nil, false
	}
	podSpec, ok := resolveK8sPodSpecNode(req, resource, kind, name, line)
	if !ok {
		return "", "", 0, "", nil, false
	}
	containers = composeField(podSpec, "containers")
	if containers == nil || containers.Kind != yaml.SequenceNode || len(containers.Content) == 0 {
		req.gap(kind, name, line, containers, "PodSpec containers is not a non-empty YAML sequence")
		return "", "", 0, "", nil, false
	}
	return kind, name, line, apiVer, containers, true
}

func recordK8sContainerName(container *yaml.Node, names map[*yaml.Node]string, nameCounts map[string]int) {
	if container.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i < len(container.Content); i += 2 {
		key, name := container.Content[i], container.Content[i+1]
		if key.Tag == "!!str" && key.Value == "name" && k8sString(name) && strings.TrimSpace(name.Value) != "" {
			names[container] = name.Value
			nameCounts[name.Value]++
		}
	}
}

func collectK8sContainerNames(containers *yaml.Node) (map[*yaml.Node]string, map[string]int) {
	names := make(map[*yaml.Node]string, len(containers.Content))
	nameCounts := make(map[string]int, len(containers.Content))
	for _, container := range containers.Content {
		recordK8sContainerName(container, names, nameCounts)
	}
	return names, nameCounts
}

func inspectK8sContainersReadiness(req k8sReadinessRequest, kind, name string, line int, containers *yaml.Node) ([]protocol.K8sContainerDeclaration, bool, bool) {
	names, nameCounts := collectK8sContainerNames(containers)
	hasProbe, unresolved := false, false
	declarations := make([]protocol.K8sContainerDeclaration, 0, len(containers.Content))
	for _, container := range containers.Content {
		if container.Kind != yaml.MappingNode || !k8sReadinessMapping(container) {
			req.gap(kind, name, line, container, "PodSpec container mapping could not be resolved")
			unresolved = true
			continue
		}
		cName := names[container]
		if cName == "" {
			req.gap(kind, name, line, container, "PodSpec container needs a direct non-empty string name")
			unresolved = true
			continue
		}
		if nameCounts[cName] > 1 {
			req.gap(kind, name, line, container, "PodSpec container name is duplicated")
			unresolved = true
			continue
		}
		probe := composeField(container, "readinessProbe")
		if probe == nil {
			declarations = append(declarations, protocol.K8sContainerDeclaration{Name: cName, Line: req.offset + container.Line})
			continue
		}
		if k8sProbeDeclared(probe) {
			hasProbe = true
		} else {
			req.gap(kind, name, line, probe, "Container readinessProbe does not declare a recognizable action")
			unresolved = true
		}
	}
	return declarations, hasProbe, unresolved
}

func observeK8sReadiness(req k8sReadinessRequest, resource *yaml.Node) (*protocol.HighLevelSignal, bool) {
	kind, name, line, apiVer, containers, ok := resolveK8sPodContainers(req, resource)
	if !ok {
		return nil, false
	}
	declarations, hasProbe, unresolved := inspectK8sContainersReadiness(req, kind, name, line, containers)
	if hasProbe || unresolved {
		return nil, hasProbe
	}
	return &protocol.HighLevelSignal{
		SignalID:        protocol.SigNetLBHealthcheckOrDrainRisk,
		Domain:          protocol.DomainNetworkLB,
		AdapterKind:     string(protocol.InfraKubernetes),
		File:            req.file,
		SectionOrSymbol: kind + ":" + name,
		LineStart:       line,
		LineEnd:         line,
		Severity:        "audit_required",
		Confidence:      "high",
		Capability:      "k8s-readiness-declaration",
		Snippet:         fmt.Sprintf("kind: %s (%s)", kind, name),
		Detail:          fmt.Sprintf("Kubernetes %s %q omits readinessProbe in all declared containers", kind, name),
		SuggestedAction: "Review whether the workload should declare a readinessProbe.",
		K8sReadiness: &protocol.K8sReadinessDeclaration{
			APIVersion:                  apiVer,
			Kind:                        kind,
			Containers:                  declarations,
			DeclaredReadinessProbeCount: 0,
		},
	}, false
}

func k8sStandardWorkloadAPI(kind string, version *yaml.Node) bool {
	if !k8sString(version) {
		return false
	}
	switch kind {
	case "Pod":
		return version.Value == "v1"
	case "Deployment", "StatefulSet", "DaemonSet":
		return version.Value == "apps/v1"
	}
	return false
}

func k8sString(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Tag == "!!str" && node.Value != ""
}

// 遇到合并键或重复键时，保留该映射的覆盖缺口。
func k8sReadinessMapping(node *yaml.Node) bool {
	node = unwrapComposeAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	keys := make(map[string]bool, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if !k8sString(key) || isComposeMergeKey(key) || keys[key.Value] {
			return false
		}
		keys[key.Value] = true
	}
	return true
}

func k8sValidExecProbe(action *yaml.Node) bool {
	command := composeField(action, "command")
	if command == nil || command.Kind != yaml.SequenceNode || len(command.Content) == 0 {
		return false
	}
	for _, arg := range command.Content {
		arg = unwrapComposeAlias(arg)
		if arg == nil || arg.Kind != yaml.ScalarNode || arg.Tag != "!!str" {
			return false
		}
	}
	return k8sString(unwrapComposeAlias(command.Content[0]))
}

func k8sValidPortProbe(key string, action *yaml.Node) bool {
	port := composeField(action, "port")
	var number int
	numericPort := port != nil && port.Tag == "!!int" && port.Decode(&number) == nil && number > 0 && number <= 65535
	return numericPort || (key != "grpc" && k8sString(port))
}

func k8sProbeDeclared(probe *yaml.Node) bool {
	if !k8sReadinessMapping(probe) {
		return false
	}
	actions := 0
	for _, key := range []string{"exec", "httpGet", "tcpSocket", "grpc"} {
		action := composeField(probe, key)
		if action == nil {
			continue
		}
		if !k8sReadinessMapping(action) {
			return false
		}
		if key == "exec" {
			if !k8sValidExecProbe(action) {
				return false
			}
		} else if !k8sValidPortProbe(key, action) {
			return false
		}
		actions++
	}
	return actions == 1
}

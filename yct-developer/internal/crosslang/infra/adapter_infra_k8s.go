package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

var k8sQuantityRe = regexp.MustCompile(`^([0-9]+)([kmgtpe]i?|)$`)

func k8sResourceLimitsEvidence(relPath string, resource *yaml.Node, kind string, apiVersion, name string, lineOffset int) (*protocol.K8sResourceLimitsDeclaration, k8sResourceLimitsState) {
	containers := k8sWorkloadContainers(resource, kind, apiVersion, name)
	if containers == nil {
		return nil, k8sResourceLimitsUnavailable
	}
	declaration := &protocol.K8sResourceLimitsDeclaration{
		APIVersion: apiVersion, Kind: kind, Name: name,
		WorkloadAnchor: archfacts.Anchor{File: relPath, Line: lineOffset + resource.Line, Column: resource.Column},
		Containers:     make([]protocol.K8sContainerResourceLimit, 0, len(containers.Content)),
	}
	missingBudget := false
	for _, container := range containers.Content {
		item, missing, ok := inspectK8sContainerLimit(container)
		if !ok {
			return nil, k8sResourceLimitsUnavailable
		}
		if missing {
			missingBudget = true
		}
		declaration.Containers = append(declaration.Containers, item)
	}
	if !missingBudget {
		return declaration, k8sResourceLimitsComplete
	}
	return declaration, k8sResourceLimitsIncomplete
}

func k8sWorkloadContainers(resource *yaml.Node, kind, apiVersion, name string) *yaml.Node {
	if !k8sReadinessMapping(resource) || !k8sStandardWorkloadAPI(kind, composeField(resource, "apiVersion")) || apiVersion == "" || name == "" {
		return nil
	}
	podSpec := k8sPodSpec(resource, kind)
	if !k8sReadinessMapping(podSpec) {
		return nil
	}
	containers := composeField(podSpec, "containers")
	if containers == nil || containers.Kind != yaml.SequenceNode || len(containers.Content) == 0 {
		return nil
	}
	return containers
}

func inspectK8sContainerLimit(container *yaml.Node) (protocol.K8sContainerResourceLimit, bool, bool) {
	if !k8sReadinessMapping(container) {
		return protocol.K8sContainerResourceLimit{}, false, false
	}
	nameNode, _ := k8sDirectField(container, "name")
	if !k8sString(nameNode) {
		return protocol.K8sContainerResourceLimit{}, false, false
	}
	resources, _ := k8sDirectField(container, "resources")
	limits, _ := k8sDirectField(resources, "limits")
	if (resources != nil && !k8sReadinessMapping(resources)) || (limits != nil && !k8sReadinessMapping(limits)) {
		return protocol.K8sContainerResourceLimit{}, false, false
	}
	memory, _ := k8sDirectField(limits, "memory")
	cpu, _ := k8sDirectField(limits, "cpu")
	memoryPresent, cpuPresent := k8sString(memory), k8sString(cpu)
	return protocol.K8sContainerResourceLimit{
		Name: nameNode.Value, MemoryLimit: memoryPresent, CPULimit: cpuPresent,
	}, !memoryPresent || !cpuPresent, true
}

func k8sQuantityBytes(node *yaml.Node) (int64, bool) {
	if !k8sString(node) {
		return 0, false
	}
	s := strings.TrimSpace(strings.ToLower(node.Value))
	m := k8sQuantityRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	unit := m[2]
	powers := map[string]int{"k": 1, "m": 2, "g": 3, "t": 4, "p": 5, "e": 6, "ki": 1, "mi": 2, "gi": 3, "ti": 4, "pi": 5, "ei": 6}
	if unit == "" {
		return n, true
	}
	base := int64(1024)
	if len(unit) == 1 {
		base = 1000
	}
	for i := 0; i < powers[unit]; i++ {
		n *= base
	}
	return n, true
}

type k8sRuntimeBudgetSpec struct {
	resourceKey   string
	capability    string
	parseRuntime  func(*yaml.Node) (int64, bool)
	parseResource func(*yaml.Node) (int64, bool)
	exceeds       func(runtimeValue, resourceValue int64) bool
}

var k8sRuntimeBudgetSpecs = map[string]k8sRuntimeBudgetSpec{
	"GOMEMLIMIT": {
		resourceKey:   "memory",
		capability:    "k8s-runtime-memory-budget",
		parseRuntime:  k8sQuantityBytes,
		parseResource: k8sQuantityBytes,
		exceeds:       func(runtimeValue, resourceValue int64) bool { return runtimeValue > resourceValue },
	},
	"GOMAXPROCS": {
		resourceKey: "cpu",
		capability:  "k8s-runtime-cpu-quota",
		parseRuntime: func(node *yaml.Node) (int64, bool) {
			parsed, err := strconv.ParseInt(node.Value, 10, 64)
			return parsed, err == nil
		},
		parseResource: func(node *yaml.Node) (int64, bool) {
			s := strings.TrimSpace(strings.ToLower(node.Value))
			if strings.HasSuffix(s, "m") {
				parsed, err := strconv.ParseInt(strings.TrimSuffix(s, "m"), 10, 64)
				return parsed, err == nil && parsed > 0
			}
			parsed, err := strconv.ParseInt(s, 10, 64)
			return parsed * 1000, err == nil
		},
		exceeds: func(runtimeValue, resourceValue int64) bool { return runtimeValue*1000 > resourceValue },
	},
}

type k8sEnvBudgetTarget struct {
	file          string
	resource      *yaml.Node
	limits        *yaml.Node
	containerName string
	nameKey       *yaml.Node
	kind          string
	name          string
	lineOffset    int
}

func k8sContainerRuntimeBudget(file string, resource, container *yaml.Node, kind, name string, lineOffset int) []protocol.HighLevelSignal {
	if !k8sReadinessMapping(container) {
		return nil
	}
	containerName, nameKey := k8sDirectField(container, "name")
	resources, _ := k8sDirectField(container, "resources")
	limits, _ := k8sDirectField(resources, "limits")
	env, _ := k8sDirectField(container, "env")
	if !k8sString(containerName) || nameKey == nil || !k8sReadinessMapping(limits) || env == nil || env.Kind != yaml.SequenceNode {
		return nil
	}
	target := k8sEnvBudgetTarget{
		file: file, resource: resource, limits: limits,
		containerName: containerName.Value, nameKey: nameKey,
		kind: kind, name: name, lineOffset: lineOffset,
	}
	out := make([]protocol.HighLevelSignal, 0, len(env.Content))
	for _, item := range env.Content {
		if sig := checkK8sEnvRuntimeBudget(target, item); sig != nil {
			out = append(out, *sig)
		}
	}
	return out
}

func checkK8sEnvRuntimeBudget(t k8sEnvBudgetTarget, item *yaml.Node) *protocol.HighLevelSignal {
	if !k8sReadinessMapping(item) {
		return nil
	}
	key, _ := k8sDirectField(item, "name")
	value, valueKey := k8sDirectField(item, "value")
	if !k8sString(key) || !k8sString(value) || valueKey == nil {
		return nil
	}
	spec, ok := k8sRuntimeBudgetSpecs[key.Value]
	if !ok {
		return nil
	}
	runtimeValue, ok := spec.parseRuntime(value)
	if !ok || runtimeValue <= 0 {
		return nil
	}
	resourceNode, _ := k8sDirectField(t.limits, spec.resourceKey)
	if !k8sString(resourceNode) {
		return nil
	}
	resourceValue, ok := spec.parseResource(resourceNode)
	if !ok || !spec.exceeds(runtimeValue, resourceValue) {
		return nil
	}
	return &protocol.HighLevelSignal{
		SignalID: protocol.SigLinuxContainerCgroupOOM, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraKubernetes),
		File: t.file, SectionOrSymbol: t.kind + ":" + t.name + "/container:" + t.containerName,
		LineStart: t.lineOffset + valueKey.Line, LineEnd: t.lineOffset + valueKey.Line,
		Severity: "advisory", Confidence: "high",
		Snippet:         key.Value + "=" + value.Value,
		Capability:      spec.capability,
		Detail:          "container " + strconv.Quote(t.containerName) + " runtime " + key.Value + " budget " + value.Value + " exceeds resources.limits." + spec.resourceKey + "=" + resourceNode.Value,
		SuggestedAction: "Align the runtime budget with the same container's Kubernetes resource limit.",
		K8sRuntimeBudget: &protocol.K8sRuntimeBudgetDeclaration{
			WorkloadAnchor:   k8sWorkloadAnchor(t.file, t.resource, t.lineOffset),
			ContainerAnchor:  archfacts.Anchor{File: t.file, Line: t.lineOffset + t.nameKey.Line, Column: t.nameKey.Column},
			ContainerName:    t.containerName,
			RuntimeVariable:  key.Value,
			RuntimeValue:     value.Value,
			RuntimeAnchor:    archfacts.Anchor{File: t.file, Line: t.lineOffset + valueKey.Line, Column: valueKey.Column},
			ResourceVariable: spec.resourceKey,
			ResourceValue:    resourceNode.Value,
			ResourceAnchor:   archfacts.Anchor{File: t.file, Line: t.lineOffset + resourceNode.Line, Column: resourceNode.Column},
			Conflict:         "runtime_exceeds_container_limit",
		},
	}
}

func k8sWorkloadAnchor(file string, resource *yaml.Node, lineOffset int) archfacts.Anchor {
	kindKey, _ := k8sDirectField(resource, "kind")
	if kindKey != nil {
		return archfacts.Anchor{File: file, Line: lineOffset + kindKey.Line, Column: kindKey.Column}
	}
	return archfacts.Anchor{File: file, Line: lineOffset + resource.Line, Column: resource.Column}
}

func k8sExternalLiveness(file string, resource, container *yaml.Node, kind, name string, lineOffset int) *protocol.HighLevelSignal {
	probe, probeKey := k8sDirectField(container, "livenessProbe")
	if !k8sReadinessMapping(probe) || probeKey == nil {
		return nil
	}
	dependency, dependencyNode, probeKind := k8sProbeExternalTarget(probe)
	if dependency == "" || dependencyNode == nil {
		return nil
	}
	containerName, nameKey := k8sDirectField(container, "name")
	if !k8sString(containerName) || nameKey == nil {
		return nil
	}
	return &protocol.HighLevelSignal{
		SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraKubernetes),
		File: file, SectionOrSymbol: kind + ":" + name + "/container:" + containerName.Value,
		LineStart: lineOffset + probeKey.Line, LineEnd: lineOffset + probeKey.Line,
		Severity: "advisory", Confidence: "high", Snippet: "livenessProbe",
		Capability:      "k8s-liveness-external-dependency",
		Detail:          fmt.Sprintf("container %q liveness probe reaches external dependency %q", containerName.Value, dependency),
		SuggestedAction: "Keep liveness local to the process; use readiness for external dependency health.",
		K8sLivenessExternal: &protocol.K8sLivenessExternalDeclaration{
			WorkloadAnchor:   k8sWorkloadAnchor(file, resource, lineOffset),
			ContainerAnchor:  archfacts.Anchor{File: file, Line: lineOffset + nameKey.Line, Column: nameKey.Column},
			ProbeAnchor:      archfacts.Anchor{File: file, Line: lineOffset + probeKey.Line, Column: probeKey.Column},
			Dependency:       dependency,
			DependencyAnchor: archfacts.Anchor{File: file, Line: lineOffset + dependencyNode.Line, Column: dependencyNode.Column},
			ProbeKind:        probeKind,
		},
	}
}

func k8sProbeExternalTarget(probe *yaml.Node) (string, *yaml.Node, string) {
	if host, hostKey := k8sHTTPGetExternalHost(probe); host != "" {
		return host, hostKey, "httpGet"
	}
	if arg, argNode := k8sExecExternalURL(probe); arg != "" {
		return arg, argNode, "exec"
	}
	return "", nil, ""
}

func k8sHTTPGetExternalHost(probe *yaml.Node) (string, *yaml.Node) {
	httpGet, _ := k8sDirectField(probe, "httpGet")
	if !k8sReadinessMapping(httpGet) {
		return "", nil
	}
	host, hostKey := k8sDirectField(httpGet, "host")
	if k8sString(host) && host.Value != "localhost" && host.Value != "127.0.0.1" && host.Value != "::1" {
		return host.Value, hostKey
	}
	return "", nil
}

func k8sExecExternalURL(probe *yaml.Node) (string, *yaml.Node) {
	execNode, _ := k8sDirectField(probe, "exec")
	if !k8sReadinessMapping(execNode) {
		return "", nil
	}
	command, _ := k8sDirectField(execNode, "command")
	if command == nil || command.Kind != yaml.SequenceNode {
		return "", nil
	}
	for _, arg := range command.Content {
		if k8sString(arg) && strings.Contains(arg.Value, "://") {
			return arg.Value, arg
		}
	}
	return "", nil
}

func k8sDestinationRuleEvidence(relPath string, resource *yaml.Node, lineOffset int) *protocol.K8sOutlierPolicyDeclaration {
	api, kind, name, kindKey, spec := k8sDestinationRuleBase(resource)
	if spec == nil {
		return nil
	}
	trafficPolicy, _ := k8sDirectField(spec, "trafficPolicy")
	if trafficPolicy != nil && !k8sReadinessMapping(trafficPolicy) {
		return nil
	}
	outlier, _ := k8sDirectField(trafficPolicy, "outlierDetection")
	pool, _ := k8sDirectField(trafficPolicy, "connectionPool")
	if (outlier != nil && !k8sReadinessMapping(outlier)) || (pool != nil && !k8sReadinessMapping(pool)) {
		return nil
	}
	return &protocol.K8sOutlierPolicyDeclaration{
		APIVersion: api, Kind: kind, Name: name,
		DeclarationAnchor: archfacts.Anchor{File: relPath, Line: lineOffset + kindKey.Line, Column: kindKey.Column},
		OutlierDetection:  k8sReadinessMapping(outlier),
		ConnectionPool:    k8sReadinessMapping(pool),
	}
}

func k8sDestinationRuleBase(resource *yaml.Node) (api, kind, name string, kindKey, spec *yaml.Node) {
	if !k8sReadinessMapping(resource) {
		return "", "", "", nil, nil
	}
	apiNode, _ := k8sDirectField(resource, "apiVersion")
	kindNode, kKey := k8sDirectField(resource, "kind")
	metadata, _ := k8sDirectField(resource, "metadata")
	nameNode, _ := k8sDirectField(metadata, "name")
	specNode, _ := k8sDirectField(resource, "spec")
	if !k8sString(apiNode) || !k8sString(kindNode) || !k8sString(nameNode) || kindNode.Value != "DestinationRule" || kKey == nil || !k8sReadinessMapping(specNode) {
		return "", "", "", nil, nil
	}
	return apiNode.Value, kindNode.Value, nameNode.Value, kKey, specNode
}

func k8sPreStopWorkload(resource, podSpec *yaml.Node, kind string) bool {
	rootKind := composeField(resource, "kind")
	if !k8sString(rootKind) || rootKind.Value != kind ||
		!k8sStandardWorkloadAPI(kind, composeField(resource, "apiVersion")) ||
		!k8sReadinessMapping(resource) || !k8sReadinessMapping(podSpec) {
		return false
	}
	if k8sDirectPodSpecKinds[kind] {
		return true
	}
	spec := composeField(resource, "spec")
	return k8sReadinessMapping(spec) && k8sReadinessMapping(composeField(spec, "template"))
}

func k8sPreStopBudgetInversion(podSpec *yaml.Node, graceSec int) (seconds, line int, declared bool) {
	containers := composeField(podSpec, "containers")
	if containers == nil || containers.Kind != yaml.SequenceNode {
		return 0, 0, false
	}
	for _, container := range containers.Content {
		lifecycle := composeField(container, "lifecycle")
		hook := composeField(lifecycle, "preStop")
		exec := composeField(hook, "exec")
		command := composeField(exec, "command")
		if sleepSec, line := parseK8sPreStopSleep(command); line > 0 && sleepSec >= graceSec {
			declared := k8sReadinessMapping(container) && k8sReadinessMapping(lifecycle) &&
				k8sReadinessMapping(hook) && k8sReadinessMapping(exec) &&
				!slices.ContainsFunc(command.Content, func(arg *yaml.Node) bool {
					return arg.Kind != yaml.ScalarNode || arg.Tag != "!!str"
				})
			return sleepSec, line, declared
		}
	}
	return 0, 0, false
}

func parseK8sPreStopSleep(command *yaml.Node) (int, int) {
	if command == nil || command.Kind != yaml.SequenceNode || len(command.Content) < 2 {
		return 0, 0
	}
	args := command.Content
	switch path.Base(args[0].Value) {
	case "sleep":
		if seconds, err := strconv.Atoi(args[1].Value); err == nil {
			return seconds, args[0].Line
		}
	case "sh", "bash":
		if len(args) >= 3 && args[1].Value == "-c" {
			if m := k8sPreStopSleepRe.FindStringSubmatch(args[2].Value); m != nil {
				if seconds, err := strconv.Atoi(strings.Join(m[1:], "")); err == nil {
					return seconds, args[2].Line
				}
			}
		}
	}
	return 0, 0
}

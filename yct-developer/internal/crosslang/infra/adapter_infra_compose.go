package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

var k8sDirectPodSpecKinds = map[string]bool{
	"Pod": true,
}

var k8sTrafficPolicyHandlers = map[string]func(relPath string, resource *yaml.Node, kind, metaName string, kindLine, lineOffset int) []protocol.HighLevelSignal{
	"Ingress": func(relPath string, resource *yaml.Node, kind, metaName string, kindLine, lineOffset int) []protocol.HighLevelSignal {
		sec := kind + ":" + metaName
		limitAnnotationCount := k8sIngressLimitAnnotationCount(resource)
		var ingressEvidence *protocol.K8sIngressAdmissionDeclaration
		admissionAPIVersion, admissionKind, admissionName, admissionKindKey, admissionOK := k8sIngressAdmissionFields(resource)
		if admissionOK {
			ingressEvidence = &protocol.K8sIngressAdmissionDeclaration{
				APIVersion: admissionAPIVersion, Kind: admissionKind, Name: admissionName,
				DeclarationAnchor:    archfacts.Anchor{File: relPath, Line: lineOffset + admissionKindKey.Line, Column: admissionKindKey.Column},
				LimitAnnotationCount: limitAnnotationCount,
			}
		}
		if limitAnnotationCount != 0 {
			return nil
		}
		capName := ""
		if ingressEvidence != nil {
			capName = "k8s-ingress-admission"
		}
		return []protocol.HighLevelSignal{{
			SignalID:            protocol.SigNetMissingCircuitOrBackpressure,
			Domain:              protocol.DomainNetworkLB,
			AdapterKind:         string(protocol.InfraKubernetes),
			File:                relPath,
			SectionOrSymbol:     sec,
			LineStart:           kindLine,
			LineEnd:             kindLine,
			Severity:            "audit_required",
			Confidence:          "high",
			Snippet:             fmt.Sprintf("kind: %s (%s)", kind, metaName),
			Capability:          capName,
			K8sIngressAdmission: ingressEvidence,
			Detail:              fmt.Sprintf("Kubernetes Ingress %q defines no rate-limit or connection-limit backpressure annotations", metaName),
			SuggestedAction:     "Configure ingress rate/connection limit annotations (e.g. limit-rps / limit-connections) to shed excess load.",
		}}
	},
	"DestinationRule": func(relPath string, resource *yaml.Node, kind, metaName string, kindLine, lineOffset int) []protocol.HighLevelSignal {
		sec := kind + ":" + metaName
		outlierEvidence := k8sDestinationRuleEvidence(relPath, resource, lineOffset)
		missingPolicy := outlierEvidence == nil || (!outlierEvidence.OutlierDetection && !outlierEvidence.ConnectionPool)
		if !missingPolicy {
			return nil
		}
		capName := ""
		if outlierEvidence != nil && !outlierEvidence.OutlierDetection && !outlierEvidence.ConnectionPool {
			capName = "k8s-outlier-policy"
		}
		return []protocol.HighLevelSignal{{
			SignalID:         protocol.SigNetMissingCircuitOrBackpressure,
			Domain:           protocol.DomainNetworkLB,
			AdapterKind:      string(protocol.InfraKubernetes),
			File:             relPath,
			SectionOrSymbol:  sec,
			LineStart:        kindLine,
			LineEnd:          kindLine,
			Severity:         "audit_required",
			Confidence:       "high",
			Snippet:          fmt.Sprintf("kind: %s (%s)", kind, metaName),
			Detail:           fmt.Sprintf("Istio DestinationRule %q omits trafficPolicy.outlierDetection and connectionPool circuit-breaking", metaName),
			SuggestedAction:  "Configure connectionPool limits and outlierDetection thresholds for upstream circuit breaking.",
			Capability:       capName,
			K8sOutlierPolicy: outlierEvidence,
		}}
	},
}

func parseK8sDocHeaders(docLines []string, lineOffset int) (apiVersion, kind, metaName string, kindLine int) {
	kindLine = lineOffset + 1
	for idx, raw := range docLines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "kind:") {
			kind = strings.TrimSpace(strings.TrimPrefix(t, "kind:"))
			kindLine = lineOffset + idx + 1
		}
		if apiVersion == "" && strings.HasPrefix(t, "apiVersion:") {
			apiVersion = strings.TrimSpace(strings.TrimPrefix(t, "apiVersion:"))
		}
		if metaName == "" && strings.HasPrefix(t, "name:") {
			metaName = strings.TrimSpace(strings.TrimPrefix(t, "name:"))
		}
	}
	return apiVersion, kind, metaName, kindLine
}

func parseK8sDocNodeAndHeaders(doc string, docLines []string, lineOffset int) (*yaml.Node, string, string, string, int) {
	apiVersion, kind, metaName, kindLine := parseK8sDocHeaders(docLines, lineOffset)
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &root); err != nil || len(root.Content) == 0 {
		return nil, apiVersion, kind, metaName, kindLine
	}
	resource := root.Content[0]
	if !k8sReadinessMapping(resource) {
		return resource, apiVersion, kind, metaName, kindLine
	}
	if node, _ := k8sDirectField(resource, "apiVersion"); k8sString(node) {
		apiVersion = node.Value
	}
	if node, key := k8sDirectField(resource, "kind"); k8sString(node) {
		kind = node.Value
		if key != nil {
			kindLine = lineOffset + key.Line
		}
	}
	if metadata, _ := k8sDirectField(resource, "metadata"); k8sReadinessMapping(metadata) {
		if node, _ := k8sDirectField(metadata, "name"); k8sString(node) {
			metaName = node.Value
		}
	}
	return resource, apiVersion, kind, metaName, kindLine
}

type k8sAuditCtx struct {
	relPath           string
	covered           func(string)
	gap               func(protocol.InfraScopeGap)
	fact              func(archfacts.InfraFact)
	readinessDocs     map[int]string
	localDeclarations bool
}

type k8sDocContext struct {
	audit      *k8sAuditCtx
	doc        string
	docLines   []string
	resource   *yaml.Node
	apiVersion string
	kind       string
	metaName   string
	kindLine   int
	lineOffset int
}

func AnalyzeKubernetesYAML(relPath string, src []byte, covered func(string), gap func(protocol.InfraScopeGap), fact func(archfacts.InfraFact)) []protocol.HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	docs := strings.Split(text, "\n---")
	ctx := &k8sAuditCtx{
		relPath:           relPath,
		covered:           covered,
		gap:               gap,
		fact:              fact,
		readinessDocs:     k8sReadinessDocuments(text),
		localDeclarations: fact != nil && !strings.ContainsRune(text, '\r'),
	}
	signals := make([]protocol.HighLevelSignal, 0, len(docs))
	lineOffset := 0
	for _, doc := range docs {
		docLines := strings.Split(doc, "\n")
		signals = append(signals, analyzeK8sDocument(ctx, doc, docLines, lineOffset)...)
		lineOffset += len(docLines)
	}
	return signals
}

func analyzeK8sDocument(ctx *k8sAuditCtx, doc string, docLines []string, lineOffset int) []protocol.HighLevelSignal {
	resource, apiVersion, kind, metaName, kindLine := parseK8sDocNodeAndHeaders(doc, docLines, lineOffset)
	d := k8sDocContext{
		audit: ctx, doc: doc, docLines: docLines, resource: resource,
		apiVersion: apiVersion, kind: kind, metaName: metaName, kindLine: kindLine, lineOffset: lineOffset,
	}
	var signals []protocol.HighLevelSignal
	isWorkload := isK8sWorkload(kind)
	if isWorkload {
		signals = append(signals, checkK8sWorkloadLimitsSignal(d)...)
	}
	signals = append(signals, checkK8sContainerBudgetsAndLiveness(d)...)
	readinessSignals, hasReadinessProbe, sameDocument := checkK8sReadinessDoc(d)
	signals = append(signals, readinessSignals...)
	if isWorkload {
		signals = append(signals, checkK8sWorkloadDrainSignals(d, hasReadinessProbe, sameDocument)...)
	}
	if policyHandler := k8sTrafficPolicyHandlers[kind]; policyHandler != nil {
		signals = append(signals, policyHandler(ctx.relPath, resource, kind, metaName, kindLine, lineOffset)...)
	}
	return signals
}

func checkK8sWorkloadLimitsSignal(d k8sDocContext) []protocol.HighLevelSignal {
	limitsEvidence, limitsState := k8sResourceLimitsEvidence(d.audit.relPath, d.resource, d.kind, d.apiVersion, d.metaName, d.lineOffset)
	if limitsState == k8sResourceLimitsComplete {
		return nil
	}
	capName := ""
	if limitsState == k8sResourceLimitsIncomplete {
		capName = "k8s-resource-limits"
	}
	return []protocol.HighLevelSignal{{
		SignalID:          protocol.SigLinuxContainerCgroupOOM,
		Domain:            protocol.DomainLinuxSystem,
		AdapterKind:       string(protocol.InfraKubernetes),
		File:              d.audit.relPath,
		SectionOrSymbol:   d.kind + ":" + d.metaName,
		LineStart:         d.kindLine,
		LineEnd:           d.kindLine,
		Severity:          "audit_required",
		Confidence:        "high",
		Snippet:           "kind: " + d.kind + " (" + d.metaName + ")",
		Detail:            "Kubernetes " + d.kind + " " + strconv.Quote(d.metaName) + " lacks container resources.limits (CPU/memory cgroup OOM & throttling risk)",
		SuggestedAction:   "Define container resources.requests and resources.limits aligned with runtime GOMEMLIMIT/heap settings.",
		Capability:        capName,
		K8sResourceLimits: limitsEvidence,
	}}
}

func checkK8sContainerBudgetsAndLiveness(d k8sDocContext) []protocol.HighLevelSignal {
	podSpec := k8sPodSpec(d.resource, d.kind)
	if !k8sReadinessMapping(podSpec) {
		return nil
	}
	containers := composeField(podSpec, "containers")
	if containers == nil || containers.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]protocol.HighLevelSignal, 0, len(containers.Content))
	for _, container := range containers.Content {
		out = append(out, k8sContainerRuntimeBudget(d.audit.relPath, d.resource, container, d.kind, d.metaName, d.lineOffset)...)
		if signal := k8sExternalLiveness(d.audit.relPath, d.resource, container, d.kind, d.metaName, d.lineOffset); signal != nil {
			out = append(out, *signal)
		}
	}
	return out
}

func unmarshalK8sReadinessResource(readinessDoc string, sameDoc bool, fallback *yaml.Node) *yaml.Node {
	if sameDoc {
		return fallback
	}
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(readinessDoc), &root); err == nil && len(root.Content) != 0 {
		return root.Content[0]
	}
	return nil
}

func checkK8sReadinessDoc(d k8sDocContext) ([]protocol.HighLevelSignal, bool, bool) {
	readinessDoc, ok := d.audit.readinessDocs[d.lineOffset]
	if !ok {
		return nil, false, false
	}
	sameDocument := readinessDoc == d.doc
	readinessResource := unmarshalK8sReadinessResource(readinessDoc, sameDocument, d.resource)
	req := k8sReadinessRequest{
		file: d.audit.relPath, offset: d.lineOffset,
		legacyKind: d.kind, legacyName: d.metaName, legacyLine: d.kindLine, report: d.audit.gap,
	}
	signal, declared := observeK8sReadiness(req, readinessResource)
	if d.audit.localDeclarations {
		firstLine, _, _ := strings.Cut(readinessDoc, "\n")
		inline := strings.TrimSpace(firstLine)
		// 分隔线后的块映射不是合法文档。旧探针视图仍按原规则处理。
		if d.lineOffset == 0 || inline == "" || strings.HasPrefix(inline, "#") || strings.HasPrefix(inline, "{") {
			observeKubernetesDeclaration(d.audit.relPath, readinessResource, d.lineOffset, len(d.docLines[0])-len(firstLine), d.audit.fact)
		}
	}
	if signal == nil {
		return nil, sameDocument && declared, sameDocument
	}
	return []protocol.HighLevelSignal{*signal}, sameDocument && declared, sameDocument
}

func checkK8sWorkloadDrainSignals(d k8sDocContext, hasReadinessProbe, sameDocument bool) []protocol.HighLevelSignal {
	sec := d.kind + ":" + d.metaName
	podSpec := k8sPodSpec(d.resource, d.kind)
	grace := composeField(podSpec, "terminationGracePeriodSeconds")
	var signals []protocol.HighLevelSignal
	if grace != nil && grace.Tag == "!!int" {
		signals = append(signals, checkK8sGraceValueSignal(d, podSpec, grace, sec, sameDocument)...)
	}
	isServingWorkload := d.kind == "Deployment" || d.kind == "StatefulSet" || strings.Contains(d.doc, "containerPort:")
	if hasReadinessProbe && isServingWorkload && !strings.Contains(d.doc, "preStop:") && grace == nil {
		signals = append(signals, protocol.HighLevelSignal{
			SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraKubernetes),
			File: d.audit.relPath, SectionOrSymbol: sec, LineStart: d.kindLine, LineEnd: d.kindLine,
			Severity: "audit_required", Confidence: "high",
			Snippet:         "kind: " + d.kind + " (" + d.metaName + ")",
			Detail:          "Kubernetes " + d.kind + " " + strconv.Quote(d.metaName) + " lacks preStop drain hook and explicit terminationGracePeriodSeconds (kube-proxy endpoint removal races with SIGTERM)",
			SuggestedAction: "Add lifecycle.preStop sleep (5-15s) and terminationGracePeriodSeconds exceeding preStop + app graceful shutdown timeout.",
		})
	}
	if strings.Contains(d.doc, ":latest") {
		signals = append(signals, protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxContainerCgroupOOM, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraKubernetes),
			File: d.audit.relPath, SectionOrSymbol: sec, LineStart: d.kindLine, LineEnd: d.kindLine,
			Severity: "audit_required", Confidence: "high", Snippet: "image: ...:latest",
			Detail:          "Kubernetes " + d.kind + " " + strconv.Quote(d.metaName) + " references mutable :latest image tag",
			SuggestedAction: "Pin container image to an immutable semver tag or digest.",
		})
	}
	return signals
}

func checkK8sGraceValueSignal(d k8sDocContext, podSpec, grace *yaml.Node, sec string, sameDocument bool) []protocol.HighLevelSignal {
	var graceSec int
	if err := grace.Decode(&graceSec); err != nil {
		return nil
	}
	if graceSec <= 0 {
		graceLine := d.lineOffset + grace.Line
		graceStr := strconv.Itoa(graceSec)
		return []protocol.HighLevelSignal{{
			SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraKubernetes),
			File: d.audit.relPath, SectionOrSymbol: sec, LineStart: graceLine, LineEnd: graceLine,
			Severity: "block", Confidence: "high",
			Snippet:         "terminationGracePeriodSeconds: " + graceStr,
			Detail:          "Kubernetes " + d.kind + " " + strconv.Quote(d.metaName) + " sets terminationGracePeriodSeconds=" + graceStr + " (immediate SIGKILL drops active requests)",
			SuggestedAction: "Set terminationGracePeriodSeconds >= preStop sleep + max in-flight request drain duration.",
		}}
	}
	if d.audit.covered != nil && d.metaName != "" && composeField(podSpec, "containers") != nil {
		d.audit.covered(sec)
	}
	sleepSec, line, declared := k8sPreStopBudgetInversion(podSpec, graceSec)
	if line <= 0 {
		return nil
	}
	sleepLine := d.lineOffset + line
	var proof *protocol.K8sPreStopGrace
	if declared && sameDocument && k8sPreStopWorkload(d.resource, podSpec, d.kind) {
		proof = &protocol.K8sPreStopGrace{
			DeclaredPreStopSleepSeconds: sleepSec, DeclaredPositiveGraceSeconds: graceSec,
			PreStopSleepLine: sleepLine, GraceLine: d.lineOffset + grace.Line,
		}
	}
	sleepStr, graceStr := strconv.Itoa(sleepSec), strconv.Itoa(graceSec)
	return []protocol.HighLevelSignal{{
		SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraKubernetes),
		File: d.audit.relPath, SectionOrSymbol: sec, LineStart: sleepLine, LineEnd: sleepLine,
		Severity: "block", Confidence: "high",
		Snippet:         "preStop sleep " + sleepStr + "s vs terminationGracePeriodSeconds " + graceStr + "s",
		Capability:      "k8s-prestop-grace",
		Detail:          "Kubernetes " + d.kind + " " + strconv.Quote(d.metaName) + " drain budget inversion: preStop sleep (" + sleepStr + "s) >= terminationGracePeriodSeconds (" + graceStr + "s)",
		SuggestedAction: "Increase terminationGracePeriodSeconds strictly above preStop sleep + application drain time.",
		K8sPreStopGrace: proof,
	}}
}

func parseInfraSeconds(node *yaml.Node) (float64, bool) {
	if node == nil || node.Kind != yaml.ScalarNode {
		return 0, false
	}
	s := strings.ToLower(strings.TrimSpace(node.Value))
	m := infraDurRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	switch m[2] {
	case "ms":
		return v / 1000.0, true
	case "m":
		return v * 60.0, true
	case "h":
		return v * 3600.0, true
	default:
		return v, true
	}
}

func k8sPodSpec(resource *yaml.Node, kind string) *yaml.Node {
	spec := composeField(resource, "spec")
	if k8sDirectPodSpecKinds[kind] {
		return spec
	}
	return composeField(composeField(spec, "template"), "spec")
}

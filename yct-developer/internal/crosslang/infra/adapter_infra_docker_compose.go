package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

type composeInspectCtx struct {
	relPath           string
	lines             []string
	base              composeBaseSource
	uncertain         string
	direct            map[string]*yaml.Node
	serviceHasHealth  map[string]bool
	serviceCount      map[string]int
	observeStopSignal func(string)
	signals           []protocol.HighLevelSignal
}

type composeFindingSpec struct {
	id         string
	domain     protocol.Domain
	severity   string
	confidence string
	detail     string
	action     string
}

func (c *composeInspectCtx) add(svc string, anchor *yaml.Node, spec composeFindingSpec) {
	file, sourceLines := c.relPath, c.lines
	if c.base.nodes[anchor] {
		file, sourceLines = c.base.file, c.base.lines
	}
	line := anchor.Line
	snip := ""
	if line >= 1 && line <= len(sourceLines) {
		snip = strings.TrimSpace(sourceLines[line-1])
	}
	c.signals = append(c.signals, protocol.HighLevelSignal{
		SignalID: spec.id, Domain: spec.domain, AdapterKind: string(protocol.InfraDockerCompose), File: file,
		SectionOrSymbol: "service:" + svc, LineStart: line, LineEnd: line,
		Severity: spec.severity, Confidence: spec.confidence, Snippet: snip,
		Detail: spec.detail, SuggestedAction: spec.action,
	})
}

func AnalyzeDockerCompose(relPath string, src []byte, readRelated func(string) ([]byte, error), observeStopSignal func(string)) []protocol.HighLevelSignal {
	services, direct, err := composeServices(src)
	if err != nil {
		return nil
	}
	base, uncertain := composeOverlayBase(relPath, readRelated)
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	serviceHasHealth, serviceCount := collectComposeServiceHealth(services, base, observeStopSignal != nil)
	ctx := &composeInspectCtx{
		relPath:           relPath,
		lines:             lines,
		base:              base,
		uncertain:         uncertain,
		direct:            direct,
		serviceHasHealth:  serviceHasHealth,
		serviceCount:      serviceCount,
		observeStopSignal: observeStopSignal,
	}
	for i := 0; i < len(services.Content); i += 2 {
		inspectComposeService(ctx, services.Content[i], services.Content[i+1])
	}
	return ctx.signals
}

func collectComposeServiceHealth(services *yaml.Node, base composeBaseSource, countServices bool) (map[string]bool, map[string]int) {
	n := len(services.Content) / 2
	serviceHasHealth := make(map[string]bool, n)
	var serviceCount map[string]int
	if countServices {
		serviceCount = make(map[string]int, n)
	}
	for i := 0; i < len(services.Content); i += 2 {
		key, service := services.Content[i], services.Content[i+1]
		if serviceCount != nil {
			serviceCount[key.Value]++
		}
		inherited := composeField(base.services, key.Value)
		if composeServiceHealthEnabled(service, inherited) {
			serviceHasHealth[key.Value] = true
		}
	}
	return serviceHasHealth, serviceCount
}

func composeServiceHealthEnabled(service, inherited *yaml.Node) bool {
	h := effectiveComposeField(service, inherited, "healthcheck")
	dis := effectiveComposeField(service, inherited, "healthcheck", "disable")
	tst := effectiveComposeField(service, inherited, "healthcheck", "test")
	return h != nil && h.Kind == yaml.MappingNode && h.Tag != "!reset" &&
		(dis == nil || !strings.EqualFold(dis.Value, "true")) &&
		(tst == nil || len(tst.Content) == 0 || tst.Content[0].Value != "NONE")
}

func inspectComposeService(ctx *composeInspectCtx, key, service *yaml.Node) {
	inherited := composeField(ctx.base.services, key.Value)
	var declarations map[string]*yaml.Node
	if ctx.uncertain == "" && ctx.direct[key.Value] == service &&
		(ctx.base.services == nil || (ctx.base.direct != nil &&
			(inherited == nil || directComposeFields(ctx.base.direct[key.Value]) != nil))) {
		declarations = directComposeFields(service)
	}
	inspectComposeLimits(ctx, key, service, inherited)
	healthEnabled := inspectComposeHealthcheck(ctx, key, service, inherited)
	inspectComposeStopSignal(ctx, key, service, inherited, declarations)
	inspectComposeGracePeriod(ctx, key, service, inherited, healthEnabled)
	inspectComposeDependsOn(ctx, key, service, inherited)
	inspectComposeRestartPolicy(ctx, key, service, inherited)
	inspectComposePrivileged(ctx, key, service, declarations)
}

func inspectComposeLimits(ctx *composeInspectCtx, key, service, inherited *yaml.Node) {
	hasLimit := composeLimitValue(effectiveComposeField(service, inherited, "mem_limit")) ||
		composeLimitValue(effectiveComposeField(service, inherited, "cpus")) ||
		composeLimitValue(effectiveComposeField(service, inherited, "deploy", "resources", "limits", "memory")) ||
		composeLimitValue(effectiveComposeField(service, inherited, "deploy", "resources", "limits", "cpus"))
	if hasLimit {
		return
	}
	severity, confidence := "audit_required", "high"
	detail := fmt.Sprintf("compose service %q defines no memory/CPU cgroup limits", key.Value)
	if ctx.uncertain != "" {
		severity, confidence = "advisory", "medium"
		detail = ctx.uncertain + ": " + detail
	}
	ctx.add(key.Value, key, composeFindingSpec{
		id: protocol.SigLinuxContainerCgroupOOM, domain: protocol.DomainLinuxSystem, severity: severity, confidence: confidence,
		detail: detail, action: "Set deploy.resources.limits (or mem_limit / cpus) to isolate noisy neighbors.",
	})
}

func inspectComposeHealthcheck(ctx *composeInspectCtx, key, service, inherited *yaml.Node) bool {
	health := effectiveComposeField(service, inherited, "healthcheck")
	if !composeServiceHealthEnabled(service, inherited) {
		detail := fmt.Sprintf("compose service %q has no enabled healthcheck", key.Value)
		if ctx.uncertain != "" {
			detail = ctx.uncertain + ": " + detail
		}
		ctx.add(key.Value, key, composeFindingSpec{
			id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "advisory", confidence: "medium",
			detail: detail, action: "Add an enabled healthcheck with interval, timeout, and retries so dependents wait for readiness.",
		})
		return false
	}
	intvSec, okIntv := parseInfraSeconds(effectiveComposeField(service, inherited, "healthcheck", "interval"))
	toSec, okTo := parseInfraSeconds(effectiveComposeField(service, inherited, "healthcheck", "timeout"))
	if okIntv && okTo && intvSec > 0 && toSec >= intvSec {
		ctx.add(key.Value, health, composeFindingSpec{
			id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "audit_required", confidence: "high",
			detail: fmt.Sprintf("compose service %q healthcheck timeout (%gs) >= interval (%gs), causing overlapping health probes", key.Value, toSec, intvSec),
			action: "Keep healthcheck.timeout strictly smaller than healthcheck.interval.",
		})
	}
	return true
}

func isComposeKillSignal(stopSig *yaml.Node) bool {
	if stopSig == nil || stopSig.Kind != yaml.ScalarNode {
		return false
	}
	sigUp := strings.ToUpper(strings.TrimSpace(stopSig.Value))
	return sigUp == "SIGKILL" || sigUp == "KILL" || sigUp == "9"
}

func shouldObserveComposeStopSignal(ctx *composeInspectCtx, keyName string, service, stopSig *yaml.Node, kill bool) bool {
	if ctx.observeStopSignal == nil || ctx.uncertain != "" || ctx.serviceCount[keyName] != 1 {
		return false
	}
	localService := unwrapComposeAlias(service)
	if localService == nil || localService.Kind != yaml.MappingNode {
		return false
	}
	if stopSig == nil {
		return true
	}
	if stopSig.Kind != yaml.ScalarNode || strings.Contains(stopSig.Value, "$") {
		return false
	}
	return !kill || (stopSig.Tag != "!reset" && !ctx.base.nodes[stopSig])
}

func inspectComposeStopSignal(ctx *composeInspectCtx, key, service, inherited *yaml.Node, declarations map[string]*yaml.Node) {
	stopSig := effectiveComposeField(service, inherited, "stop_signal")
	kill := isComposeKillSignal(stopSig)
	if kill {
		ctx.add(key.Value, stopSig, composeFindingSpec{
			id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "block", confidence: "high",
			detail: fmt.Sprintf("compose service %q sets stop_signal=%s, bypassing graceful in-flight request draining", key.Value, stopSig.Value),
			action: "Use SIGTERM (or SIGQUIT for nginx) paired with an explicit stop_grace_period.",
		})
		signal := &ctx.signals[len(ctx.signals)-1]
		signal.Capability = protocol.ComposeStopSignalCapability
		if declarations["stop_signal"] == stopSig {
			anchor := archfacts.Anchor{File: ctx.relPath, Line: stopSig.Line, Column: stopSig.Column}
			attachComposeStopSignalDecl(signal, key.Value, stopSig, anchor)
		}
	}
	// An inherited block belongs to its base file. A safe inherited value can
	// still establish absence after an overlay override is removed.
	if shouldObserveComposeStopSignal(ctx, key.Value, service, stopSig, kill) {
		ctx.observeStopSignal("service:" + key.Value)
	}
}

func attachComposeStopSignalDecl(signal *protocol.HighLevelSignal, serviceName string, stopSig *yaml.Node, anchor archfacts.Anchor) {
	switch stopSig.Tag {
	case "!!str":
		signal.ComposeStopSignal = &protocol.ComposeStopSignalDeclaration{Service: serviceName, DeclaredStopSignal: stopSig.Value, Anchor: anchor}
	case "!!int":
		var value int
		if stopSig.Decode(&value) == nil && value == 9 {
			signal.ComposeStopSignal = &protocol.ComposeStopSignalDeclaration{Service: serviceName, DeclaredStopSignal: value, Anchor: anchor}
		}
	}
}

func isComposeNonEmptyScalar(node *yaml.Node) bool {
	return node != nil && node.Tag != "!reset" && node.Tag != "!!null" &&
		node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) != ""
}

func inspectComposeGracePeriod(ctx *composeInspectCtx, key, service, inherited *yaml.Node, healthEnabled bool) {
	grace := effectiveComposeField(service, inherited, "stop_grace_period")
	if isComposeNonEmptyScalar(grace) {
		if sec, ok := parseInfraSeconds(grace); ok && sec <= 0 {
			ctx.add(key.Value, grace, composeFindingSpec{
				id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "block", confidence: "high",
				detail: fmt.Sprintf("compose service %q sets stop_grace_period=%s (zero graceful drain window)", key.Value, grace.Value),
				action: "Set a positive stop_grace_period (e.g. 30s) exceeding max in-flight request duration.",
			})
		}
		return
	}
	ports := effectiveComposeField(service, inherited, "ports")
	if healthEnabled && ports != nil && ports.Tag != "!reset" && ports.Tag != "!!null" {
		ctx.add(key.Value, key, composeFindingSpec{
			id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "advisory", confidence: "medium",
			detail: fmt.Sprintf("port-exposed compose service %q omits explicit stop_grace_period for graceful traffic drain", key.Value),
			action: "Configure stop_grace_period (e.g. 30s) aligned with application graceful shutdown timeout.",
		})
	}
}

func inspectComposeDependsOn(ctx *composeInspectCtx, key, service, inherited *yaml.Node) {
	deps := effectiveComposeField(service, inherited, "depends_on")
	if deps == nil {
		return
	}
	if deps.Kind == yaml.SequenceNode {
		for _, dep := range deps.Content {
			if ctx.serviceHasHealth[dep.Value] {
				ctx.add(key.Value, dep, composeFindingSpec{
					id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "audit_required", confidence: "high",
					detail: "compose service " + strconv.Quote(key.Value) + " depends_on " + strconv.Quote(dep.Value) + " without condition: service_healthy (starts before dependency is ready)",
					action: "Use mapping syntax `depends_on: { <dep>: { condition: service_healthy } }` so startup waits for readiness.",
				})
			}
		}
		return
	}
	if deps.Kind == yaml.MappingNode {
		for j := 0; j < len(deps.Content); j += 2 {
			depName := deps.Content[j].Value
			cond := composeField(deps.Content[j+1], "condition")
			if ctx.serviceHasHealth[depName] && (cond == nil || strings.TrimSpace(cond.Value) == "service_started") {
				ctx.add(key.Value, deps.Content[j], composeFindingSpec{
					id: protocol.SigNetLBHealthcheckOrDrainRisk, domain: protocol.DomainNetworkLB, severity: "audit_required", confidence: "high",
					detail: "compose service " + strconv.Quote(key.Value) + " depends_on " + strconv.Quote(depName) + " with condition service_started instead of service_healthy",
					action: "Change depends_on condition to `service_healthy` to align startup gating with the dependency healthcheck.",
				})
			}
		}
	}
}

func inspectComposeRestartPolicy(ctx *composeInspectCtx, key, service, inherited *yaml.Node) {
	rp := effectiveComposeField(service, inherited, "deploy", "restart_policy")
	if rp == nil || rp.Kind != yaml.MappingNode {
		return
	}
	cond := composeField(rp, "condition")
	if cond == nil || strings.EqualFold(cond.Value, "none") {
		return
	}
	if composeField(rp, "max_attempts") == nil && composeField(rp, "delay") == nil {
		ctx.add(key.Value, rp, composeFindingSpec{
			id: protocol.SigNetMissingCircuitOrBackpressure, domain: protocol.DomainNetworkLB, severity: "audit_required", confidence: "high",
			detail: fmt.Sprintf("compose service %q sets deploy.restart_policy without max_attempts or delay backpressure", key.Value),
			action: "Configure deploy.restart_policy.max_attempts, delay, and window to prevent unbounded restart storms.",
		})
	}
}

func inspectComposePrivileged(ctx *composeInspectCtx, key, service *yaml.Node, declarations map[string]*yaml.Node) {
	privileged := composeField(service, "privileged")
	if privileged == nil || privileged.Tag != "!!bool" || !strings.EqualFold(privileged.Value, "true") {
		return
	}
	ctx.add(key.Value, privileged, composeFindingSpec{
		id: protocol.SigLinuxContainerCgroupOOM, domain: protocol.DomainLinuxSystem, severity: "block", confidence: "high",
		detail: fmt.Sprintf("compose service %q sets privileged: true, bypassing Linux namespace/cgroup isolation", key.Value),
		action: "Remove privileged: true and grant only minimal required Linux capabilities via cap_add.",
	})
	signal := &ctx.signals[len(ctx.signals)-1]
	signal.Capability = "compose-privileged"
	if declarations["privileged"] == privileged && privileged.Kind == yaml.ScalarNode {
		var value bool
		if privileged.Decode(&value) == nil && value {
			signal.ComposePrivileged = &protocol.ComposePrivilegedDeclaration{
				Service: key.Value, DeclaredServicePrivileged: value,
				Anchor: archfacts.Anchor{File: ctx.relPath, Line: privileged.Line, Column: privileged.Column},
			}
		}
	}
}

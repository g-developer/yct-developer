package infra

import (
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

const (
	nginxScopeCheck      = "nginx-static-scope"
	nginxPoolCheck       = "nginx-keepalive"
	nginxTimeoutCheck    = "nginx-explicit-timeout"
	nginxKeepaliveAction = "Configure `keepalive <N>;` in upstream and `proxy_http_version 1.1; proxy_set_header Connection \"\";`."
)

type nginxUpstreamKey struct {
	owner *nginxDirective
	name  string
}

type nginxProxyAnalyzer struct {
	file       string
	blocks     []*nginxDirective
	report     func(protocol.InfraScopeGap)
	fact       func(archfacts.InfraFact)
	barriers   map[*nginxDirective]nginxScopeBarrier
	used       map[*nginxDirective]bool
	upstreams  map[nginxUpstreamKey][]*nginxDirective
	validators map[string]func(*nginxDirective) bool
	somaxconn  *nginxDirective
	signals    []protocol.HighLevelSignal
}

func newNginxProxyAnalyzer(file string, blocks []*nginxDirective, report func(protocol.InfraScopeGap), fact func(archfacts.InfraFact)) *nginxProxyAnalyzer {
	a := &nginxProxyAnalyzer{
		file:       file,
		blocks:     blocks,
		report:     report,
		fact:       fact,
		barriers:   make(map[*nginxDirective]nginxScopeBarrier),
		used:       make(map[*nginxDirective]bool),
		upstreams:  make(map[nginxUpstreamKey][]*nginxDirective),
		validators: getNginxScopeContextValidators(),
	}
	for _, d := range blocks {
		if d.problem != "" {
			a.barriers[d] = nginxScopeBarrier{reason: d.problem}
		} else if includes := d.directives("include"); d.context != "" && len(includes) > 0 {
			a.barriers[d] = nginxIncludeBarrier(file, includes[0])
		}
		if validate := a.validators[d.context]; validate != nil && validate(d) {
			key := nginxUpstreamKey{d.parent, strings.ToLower(d.words[1])}
			a.upstreams[key] = append(a.upstreams[key], d)
		}
	}
	a.somaxconn = findLastNginxDirective(blocks, "net.core.somaxconn")
	return a
}

func nginxProxyGapAt(a *nginxProxyAnalyzer, d, anchor *nginxDirective, predicate, reason string) {
	if a.report != nil {
		a.report(protocol.InfraScopeGap{
			Coverage: archfacts.Coverage{Predicate: predicate, Subject: d.subject(), State: archfacts.Partial},
			File:     a.file, LineStart: anchor.start, LineEnd: anchor.end, Reason: reason,
		})
	}
}

func nginxProxyGap(a *nginxProxyAnalyzer, d *nginxDirective, predicate, reason string) {
	nginxProxyGapAt(a, d, d, predicate, reason)
}

func (a *nginxProxyAnalyzer) add(d *nginxDirective, id, detail, action string, evidence func(*protocol.HighLevelSignal)) {
	a.signals = append(a.signals, protocol.HighLevelSignal{
		SignalID: id, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
		File: a.file, SectionOrSymbol: d.subject(), LineStart: d.start, LineEnd: d.end,
		Severity: "audit_required", Confidence: "high", Snippet: d.snippet,
		Detail: detail, SuggestedAction: action,
	})
	if evidence != nil {
		evidence(&a.signals[len(a.signals)-1])
	}
}

func nginxScopeUncertainty(a *nginxProxyAnalyzer, d *nginxDirective) nginxScopeBarrier {
	var nearest nginxScopeBarrier
	for scope := d; scope != nil; scope = scope.parent {
		if barrier, found := a.barriers[scope]; found {
			if nearest.reason == "" {
				nearest = barrier
			}
			a.used[scope] = true
		}
	}
	return nearest
}

func (a *nginxProxyAnalyzer) checkWorkerFDBudget() {
	rlimit := findLastNginxDirective(a.blocks, "worker_rlimit_nofile")
	if rlimit == nil {
		return
	}
	limit, err := strconv.ParseInt(rlimit.words[1], 10, 64)
	if err != nil {
		return
	}
	for _, b := range a.blocks {
		a.checkBlockWorkerConnections(b, rlimit, limit)
	}
}

func (a *nginxProxyAnalyzer) checkBlockWorkerConnections(b, rlimit *nginxDirective, limit int64) {
	for _, d := range b.children {
		if d.block || d.words[0] != "worker_connections" || len(d.words) != 2 {
			continue
		}
		connections, err := strconv.ParseInt(d.words[1], 10, 64)
		if err != nil || connections <= limit {
			continue
		}
		detail := "worker_connections=" + strconv.FormatInt(connections, 10) +
			" exceeds worker_rlimit_nofile=" + strconv.FormatInt(limit, 10) + " in the same nginx configuration"
		a.signals = append(a.signals, protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraNginx),
			File: a.file, SectionOrSymbol: d.subject(), LineStart: d.start, LineEnd: d.end,
			Severity: "advisory", Confidence: "high", Snippet: d.snippet, Capability: "nginx-fd-budget-layer",
			Detail: detail, SuggestedAction: "Raise worker_rlimit_nofile or lower worker_connections with the host/service fd budget.",
			LinuxBudget: &protocol.LinuxBudgetDeclaration{
				Scope: "nginx", PrimaryVariable: "worker_connections", PrimaryValue: connections,
				PrimaryAnchor: d.anchor(a.file), Counterpart: "worker_rlimit_nofile",
				CounterpartValue: limit, CounterpartAnchor: rlimit.anchor(a.file),
			},
		})
	}
}

func (a *nginxProxyAnalyzer) emitScopeFacts() {
	if a.fact == nil {
		return
	}
	for _, d := range a.blocks {
		if d.parent == nil || d.context == "" {
			continue
		}
		if validate := a.validators[d.context]; validate != nil && !validate(d) {
			continue
		}
		reason := scopeProblemReason(d)
		relation := archfacts.InfraFact{
			Relation: archfacts.NginxScope, Source: nginxScopeNode(a.file, d.parent), At: d.anchor(a.file), Reason: reason,
		}
		if reason == "" {
			relation.Target = nginxScopeNode(a.file, d)
		}
		a.fact(relation)
	}
}

func (a *nginxProxyAnalyzer) inspectBlockIncludes(d *nginxDirective) {
	conditional := d.words[0] == "if" && (d.parent.context == "location" || d.parent.context == "server")
	if !conditional && a.fact == nil {
		return
	}
	for _, include := range d.directives("include") {
		barrier := nginxIncludeBarrier(a.file, include)
		if conditional {
			nginxProxyGapAt(a, d.parent, include, nginxScopeCheck, barrier.reason)
		}
		if a.fact != nil && !include.block {
			a.fact(archfacts.InfraFact{
				Relation: archfacts.NginxInclude, Source: nginxScopeNode(a.file, d),
				At: barrier.at, Reason: barrier.reason,
			})
		}
	}
}

func (a *nginxProxyAnalyzer) inspectUpstreamBlock(d *nginxDirective) {
	if !a.validators["upstream"](d) {
		nginxProxyGap(a, d, nginxPoolCheck, "unsupported upstream name")
		return
	}
	if len(a.upstreams[nginxUpstreamKey{d.parent, strings.ToLower(d.words[1])}]) != 1 {
		nginxProxyGap(a, d, nginxPoolCheck, "multiple declarations of the upstream in this scope")
		return
	}
	if reason := nginxScopeUncertainty(a, d).reason; reason != "" {
		nginxProxyGap(a, d, nginxPoolCheck, reason)
		return
	}
	pooled, reason := nginxPool(d)
	if reason != "" {
		nginxProxyGap(a, d, nginxPoolCheck, reason)
		return
	}
	if !pooled {
		detail := "nginx upstream " + strconv.Quote(d.words[1]) + " has no keepalive pool (every proxied request opens a new TCP socket)"
		a.add(d, protocol.SigNetConnPoolOrKeepAliveMissing, detail, nginxKeepaliveAction, func(sig *protocol.HighLevelSignal) {
			sig.Capability = protocol.NginxKeepaliveLinkCapability
			sig.NginxKeepalive = &protocol.NginxKeepaliveDeclaration{
				ScopeAnchor: d.anchor(a.file), UpstreamAnchor: d.anchor(a.file), UpstreamName: d.words[1],
				FailureKind: "missing_pool", FailureReason: "upstream has no keepalive pool", PoolObserved: false,
			}
		})
	}
}

func (a *nginxProxyAnalyzer) checkStreamingBuffering(d *nginxDirective, passes []*nginxDirective) {
	buffering := d.directives("proxy_buffering")
	if len(buffering) != 1 || !buffering[0].staticArg() || !strings.EqualFold(buffering[0].words[1], "on") {
		return
	}
	a.checkStreamingHeaders(d, passes[0], buffering[0], "proxy_set_header", "nginx streaming location enables proxy buffering while explicitly requesting X-Accel-Buffering: no", "X-Accel-Buffering no")
	a.checkStreamingHeaders(d, passes[0], buffering[0], "add_header", "nginx streaming location enables proxy buffering while adding X-Accel-Buffering: no", "add_header X-Accel-Buffering no")
}

func (a *nginxProxyAnalyzer) checkStreamingHeaders(d, pass, buf *nginxDirective, dirName, detail, directiveLabel string) {
	for _, header := range d.directives(dirName) {
		if len(header.words) == 3 && strings.EqualFold(header.words[1], "X-Accel-Buffering") && strings.EqualFold(header.words[2], "no") {
			a.add(d, protocol.SigNetConnPoolOrKeepAliveMissing, detail,
				"Disable proxy_buffering in the same streaming location or remove the conflicting streaming header.",
				func(sig *protocol.HighLevelSignal) {
					sig.Capability = "nginx-streaming-buffer"
					sig.NginxStreamingBuffer = &protocol.NginxStreamingBufferDeclaration{
						ScopeAnchor: d.anchor(a.file), ProxyPassAnchor: pass.anchor(a.file),
						BufferingAnchor: buf.anchor(a.file), StreamingAnchor: header.anchor(a.file),
						BufferingValue: buf.words[1], StreamingDirective: directiveLabel,
					}
				})
		}
	}
}

func (a *nginxProxyAnalyzer) checkListenBacklog(d *nginxDirective) {
	if a.somaxconn == nil {
		return
	}
	maxConn, err2 := strconv.ParseInt(a.somaxconn.words[1], 10, 64)
	if err2 != nil {
		return
	}
	for _, listen := range d.directives("listen") {
		a.checkListenWords(d, listen, maxConn)
	}
}

func (a *nginxProxyAnalyzer) checkListenWords(d, listen *nginxDirective, maxConn int64) {
	for _, word := range listen.words[1:] {
		if !strings.HasPrefix(word, "backlog=") {
			continue
		}
		backlog, err := strconv.ParseInt(strings.TrimPrefix(word, "backlog="), 10, 64)
		if err != nil || backlog <= maxConn {
			continue
		}
		detail := "listen backlog=" + strconv.FormatInt(backlog, 10) + " exceeds net.core.somaxconn=" + strconv.FormatInt(maxConn, 10) + " in the same configuration"
		a.signals = append(a.signals, protocol.HighLevelSignal{
			SignalID: protocol.SigLinuxKernelSysctlRisk, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraNginx),
			File: a.file, SectionOrSymbol: d.subject(), LineStart: listen.start, LineEnd: listen.end,
			Severity: "advisory", Confidence: "high", Snippet: listen.snippet,
			Capability: "nginx-listen-backlog-somaxconn", Detail: detail,
			SuggestedAction: "Raise net.core.somaxconn or lower the listen backlog.",
			LinuxBudget: &protocol.LinuxBudgetDeclaration{
				Scope: d.subject(), PrimaryVariable: "listen backlog", PrimaryValue: backlog,
				PrimaryAnchor: listen.anchor(a.file), Counterpart: "net.core.somaxconn",
				CounterpartValue: maxConn, CounterpartAnchor: a.somaxconn.anchor(a.file),
			},
		})
	}
}

func (a *nginxProxyAnalyzer) inspectProxyBlock(d *nginxDirective, passes []*nginxDirective) {
	a.checkStreamingBuffering(d, passes)
	a.checkListenBacklog(d)
	barrier := nginxScopeUncertainty(a, d)
	observeNginxLocalPolicies(a.fact, a.file, d, passes, barrier)
	if barrier.reason != "" {
		nginxProxyGap(a, d, nginxScopeCheck, barrier.reason)
		observeNginxProxy(a.fact, a.file, d, passes, nil, barrier)
		return
	}
	if d.context != "location" || len(passes) != 1 {
		reason := "unsupported proxy_pass scope or multiple targets at line " + strconv.Itoa(passes[0].start)
		nginxProxyGap(a, d, nginxScopeCheck, reason)
		observeNginxProxy(a.fact, a.file, d, passes, nil, nginxScopeBarrier{reason: reason})
		return
	}
	target, reason := nginxStaticProxyName(passes[0])
	if reason != "" {
		nginxProxyGap(a, d, nginxScopeCheck, reason)
		observeNginxProxy(a.fact, a.file, d, passes, nil, nginxScopeBarrier{reason: reason})
		return
	}
	owner := d.parent
	for owner.context != "<root>" && owner.context != "http" {
		owner = owner.parent
	}
	a.checkProxyTimeouts(d, owner)
	a.checkProxyUpstreamLinkage(d, owner, target, passes)
}

func (a *nginxProxyAnalyzer) checkProxyTimeouts(d, owner *nginxDirective) {
	missing, reason := nginxMissingTimeout(d, owner.context == "http")
	if reason != "" {
		nginxProxyGap(a, d, nginxTimeoutCheck, reason)
		return
	}
	if missing {
		detail := "nginx proxy location " + strconv.Quote(strings.Join(d.words[1:], " ")) + " omits explicit proxy_connect_timeout / proxy_read_timeout"
		a.add(d, protocol.SigNetMissingTimeout, detail,
			"Set bounded proxy_connect_timeout, proxy_send_timeout, and proxy_read_timeout aligned with upstream SLOs.", nil)
	}
}

func (a *nginxProxyAnalyzer) checkProxyUpstreamLinkage(d, owner *nginxDirective, target string, passes []*nginxDirective) {
	matches := a.upstreams[nginxUpstreamKey{owner, target}]
	if len(matches) != 1 {
		reason := "no unique local upstream declaration for proxy_pass target " + strconv.Quote(target) + " at line " + strconv.Itoa(passes[0].start)
		nginxProxyGap(a, d, nginxPoolCheck, reason)
		observeNginxProxy(a.fact, a.file, d, passes, nil, nginxScopeBarrier{reason: reason})
		return
	}
	upstream := matches[0]
	if barrier := nginxScopeUncertainty(a, upstream); barrier.reason != "" {
		nginxProxyGap(a, d, nginxPoolCheck, barrier.reason)
		observeNginxProxy(a.fact, a.file, d, passes, nil, barrier)
		return
	}
	observeNginxProxy(a.fact, a.file, d, passes, upstream, nginxScopeBarrier{})
	pooled, reason := nginxPool(upstream)
	if reason != "" {
		nginxProxyGap(a, d, nginxPoolCheck, reason)
	}
	if !pooled {
		return
	}
	mismatch, reason := nginxKeepaliveMismatch(d)
	if reason != "" {
		nginxProxyGap(a, d, nginxPoolCheck, reason)
		return
	}
	if mismatch == "" {
		return
	}
	detail := "nginx " + d.subject() + " proxies to keepalive upstream " + strconv.Quote(upstream.words[1]) + " with " + mismatch
	a.add(d, protocol.SigNetConnPoolOrKeepAliveMissing, detail,
		"Use `proxy_http_version 1.1;` and `proxy_set_header Connection \"\";` for upstream keepalive.",
		func(sig *protocol.HighLevelSignal) {
			version := ""
			if versions := d.effective("proxy_http_version"); len(versions) == 1 && versions[0].staticArg() {
				version = versions[0].words[1]
			}
			linkage, _ := nginxConnection(d)
			sig.Capability = protocol.NginxKeepaliveLinkCapability
			sig.NginxKeepalive = &protocol.NginxKeepaliveDeclaration{
				ScopeAnchor: d.anchor(a.file), UpstreamAnchor: upstream.anchor(a.file), UpstreamName: upstream.words[1],
				ProxyPassAnchor: passes[0].anchor(a.file), FailureKind: "http_linkage", FailureReason: mismatch,
				PoolObserved: true, HTTPVersion: version, HeaderLinkage: linkage,
			}
		})
}

// NginxDirective exposes the internal nginx directive AST node for root anchor wrappers.
type NginxDirective = nginxDirective

func AnalyzeNginxProxyScopes(file string, blocks []*nginxDirective, report func(protocol.InfraScopeGap), fact func(archfacts.InfraFact)) []protocol.HighLevelSignal {
	a := newNginxProxyAnalyzer(file, blocks, report, fact)
	a.checkWorkerFDBudget()
	a.emitScopeFacts()
	for _, d := range blocks {
		a.inspectBlockIncludes(d)
		if d.context == "upstream" {
			a.inspectUpstreamBlock(d)
		}
		if passes := d.directives("proxy_pass"); len(passes) > 0 {
			a.inspectProxyBlock(d, passes)
		}
	}
	for _, d := range blocks {
		if reason := a.barriers[d].reason; reason != "" && !a.used[d] {
			nginxProxyGap(a, d, nginxScopeCheck, reason)
		}
	}
	return a.signals
}

type nginxScopeBarrier struct {
	reason string
	at     archfacts.Anchor
}

func nginxIncludeBarrier(file string, include *nginxDirective) nginxScopeBarrier {
	return nginxScopeBarrier{reason: fmt.Sprintf("unresolved include at line %d", include.start), at: include.anchor(file)}
}

func (d *nginxDirective) anchor(file string) archfacts.Anchor {
	return archfacts.Anchor{File: file, Line: d.start, Column: d.column}
}

func nginxScopeNode(file string, d *nginxDirective) archfacts.InfraNode {
	if d.parent == nil {
		return archfacts.InfraNode{At: archfacts.Anchor{File: file}, Name: file}
	}
	return archfacts.InfraNode{At: d.anchor(file), Name: d.subject(), Entry: d.context == "location"}
}

func observeNginxProxy(fact func(archfacts.InfraFact), file string, scope *nginxDirective, passes []*nginxDirective, upstream *nginxDirective, barrier nginxScopeBarrier) {
	if fact == nil {
		return
	}
	scope = nginxProxyLocation(scope)
	if scope == nil {
		return
	}
	var target archfacts.InfraNode
	if upstream != nil {
		target = nginxScopeNode(file, upstream)
	}
	for _, pass := range passes {
		fact(archfacts.InfraFact{
			Relation: archfacts.NginxProxy, Source: nginxScopeNode(file, scope), Target: target,
			At: pass.anchor(file), Cause: barrier.at, Reason: barrier.reason,
		})
	}
}

func nginxProxyLocation(scope *nginxDirective) *nginxDirective {
	for scope != nil && scope.context != "location" {
		scope = scope.parent
	}
	return scope
}

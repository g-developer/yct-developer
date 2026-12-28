package crosslang

import (
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

var nginxLocalPolicyNames = []string{"resolver", "proxy_next_upstream_tries", "proxy_next_upstream_timeout"}

func nginxRootScope(scope *nginxDirective) *nginxDirective {
	root := scope
	for root.parent != nil {
		root = root.parent
	}
	return root
}

func resolveNginxPolicyReason(name string, settings []*nginxDirective, root *nginxDirective, barrierReason string, policy *archfacts.NginxPolicyDeclaration) string {
	if barrierReason != "" {
		return barrierReason
	}
	setting := settings[0]
	if setting.parent == root {
		return "unproven nginx declaration scope"
	}
	if len(settings) != 1 {
		return "multiple local " + name + " declarations"
	}
	policy.Value, policy.ResolverAddrs = nginxLocalPolicyValue(setting)
	if policy.Value == "" {
		return "unsupported local " + name + " declaration"
	}
	return ""
}

type nginxPolicyEmitReq struct {
	emit     func(archfacts.InfraFact)
	file     string
	location *nginxDirective
	passes   []*nginxDirective
	settings []*nginxDirective
	barrier  nginxScopeBarrier
	reason   string
	policy   *archfacts.NginxPolicyDeclaration
}

func emitNginxPolicyFacts(req nginxPolicyEmitReq) {
	target := archfacts.InfraNode{At: req.policy.DeclarationAt, Name: req.policy.Directive}
	for _, pass := range req.passes {
		fact := archfacts.InfraFact{
			Relation: archfacts.NginxLocalPolicy, Source: nginxScopeNode(req.file, req.location), Target: target,
			At: pass.anchor(req.file), Cause: req.barrier.at, Reason: req.reason, NginxPolicy: req.policy,
		}
		if req.reason != "" {
			for _, candidate := range req.settings {
				fact.Evidence = append(fact.Evidence, candidate.anchor(req.file))
			}
		}
		req.emit(fact)
	}
}

func resolveEffectiveNginxSettings(scope, root *nginxDirective, name string) []*nginxDirective {
	settings := scope.effective(name)
	if len(settings) == 0 {
		settings = root.directives(name)
	}
	return settings
}

func observeNginxLocalPolicies(emit func(archfacts.InfraFact), file string, scope *nginxDirective, passes []*nginxDirective, barrier nginxScopeBarrier) {
	if emit == nil {
		return
	}
	location := nginxProxyLocation(scope)
	if location == nil {
		return
	}
	if barrier.reason == "" && (scope != location || len(passes) != 1 || passes[0].block ||
		len(passes[0].words) != 2 || passes[0].words[1] == "") {
		barrier = nginxScopeBarrier{reason: "unsupported proxy_pass consumer", at: passes[0].anchor(file)}
	}
	root := nginxRootScope(scope)
	for _, name := range nginxLocalPolicyNames {
		settings := resolveEffectiveNginxSettings(scope, root, name)
		if len(settings) == 0 {
			continue
		}
		setting := settings[0]
		policy := &archfacts.NginxPolicyDeclaration{
			Directive: name, Scope: setting.parent.subject(), ScopeAt: setting.parent.anchor(file),
			DeclarationAt: setting.anchor(file),
		}
		reason := resolveNginxPolicyReason(name, settings, root, barrier.reason, policy)
		emitNginxPolicyFacts(nginxPolicyEmitReq{
			emit: emit, file: file, location: location, passes: passes,
			settings: settings, barrier: barrier, reason: reason, policy: policy,
		})
	}
}

func nginxResolverPolicyValue(words []string) (string, []string) {
	var valid string
	var addresses []string
	for _, arg := range words {
		if value, ok := strings.CutPrefix(arg, "valid="); ok {
			if valid != "" || !nginxPolicyTime(value, false, true) {
				return "", nil
			}
			valid = value
			continue
		}
		if !nginxResolverAddress(arg) {
			return "", nil
		}
		addresses = append(addresses, arg)
	}
	if len(addresses) != 0 && valid != "" {
		return valid, addresses
	}
	return "", nil
}

func nginxLocalPolicyValue(d *nginxDirective) (string, []string) {
	if d.block {
		return "", nil
	}
	if d.words[0] == "resolver" {
		return nginxResolverPolicyValue(d.words[1:])
	}
	if !d.staticArg() {
		return "", nil
	}
	value := d.words[1]
	if d.words[0] == "proxy_next_upstream_tries" {
		if _, err := strconv.ParseUint(value, 10, 31); err == nil {
			return value, nil
		}
		return "", nil
	}
	if nginxPolicyTime(value, true, false) {
		return value, nil
	}
	return "", nil
}

var nginxResolverHost = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func splitNginxResolverHostPort(address string) (string, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			inner := address[1 : len(address)-1]
			return "", strings.Contains(inner, ":") && net.ParseIP(inner) != nil
		}
		return "", false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", false
	}
	if strings.HasPrefix(address, "[") {
		return "", net.ParseIP(host) != nil && strings.Contains(host, ":")
	}
	return host, true
}

func nginxResolverAddress(address string) bool {
	host := address
	if strings.Contains(address, ":") {
		var ok bool
		host, ok = splitNginxResolverHostPort(address)
		if !ok || host == "" {
			return ok
		}
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !nginxResolverHost.MatchString(label) {
			return false
		}
	}
	return true
}

var nginxTimeUnitScale = map[string]uint64{
	"":  1,
	"s": 1,
	"m": 60,
	"h": 3600,
	"d": 86400,
}

func nginxPolicyTime(value string, milliseconds, positive bool) bool {
	if value == "" {
		return false
	}
	unitStart := strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' })
	if unitStart == -1 {
		unitStart = len(value)
	}
	unit := value[unitStart:]
	var scale uint64
	if unit == "ms" {
		if !milliseconds {
			return false
		}
		scale = 1
	} else {
		var ok bool
		scale, ok = nginxTimeUnitScale[unit]
		if !ok {
			return false
		}
		if milliseconds {
			scale *= 1000
		}
	}
	n, err := strconv.ParseUint(value[:unitStart], 10, 31)
	return err == nil && (!positive || n > 0) && n <= math.MaxInt32/scale
}

package infra

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"gopkg.in/yaml.v3"
)

const nginxTokenStart = `^(?:\s+|#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[;{}]|(?:\\.|`

const nginxTokenEnd = `[^\s;{}"'\\])+)`

var nginxDirectiveTokenRe = regexp.MustCompile(nginxTokenStart + nginxTokenEnd)

type nginxLocationScanState struct {
	depth        int
	words        []string
	retryArgs    []string
	hasProxyPass bool
}

func (s *nginxLocationScanState) handleSemicolon() (done bool, args []string) {
	if s.depth == 1 && len(s.words) > 1 {
		if s.words[0] == "proxy_pass" {
			s.hasProxyPass = true
		} else if s.words[0] == "proxy_next_upstream" {
			s.retryArgs = append([]string(nil), s.words[1:]...)
		}
	}
	if s.depth == 0 {
		return true, nil
	}
	s.words = s.words[:0]
	return false, nil
}

func (s *nginxLocationScanState) stepToken(token string) (done bool, args []string) {
	if token == "{" {
		s.depth++
		s.words = s.words[:0]
		return false, nil
	}
	if token == "}" {
		s.depth--
		if s.depth <= 0 {
			if s.hasProxyPass {
				return true, s.retryArgs
			}
			return true, nil
		}
		s.words = s.words[:0]
		return false, nil
	}
	if token == ";" {
		return s.handleSemicolon()
	}
	if s.depth == 1 && token[0] != '#' && strings.TrimSpace(token) != "" {
		if token[0] == '"' || token[0] == '\'' {
			token = token[1 : len(token)-1]
		}
		s.words = append(s.words, token)
	}
	return false, nil
}

// nginxLocationRetryArgs reads only the directives owned by this location.
func nginxLocationRetryArgs(text string) []string {
	s := nginxLocationScanState{words: make([]string, 0, 8)}
	for len(text) > 0 {
		token := nginxDirectiveTokenRe.FindString(text)
		if token == "" {
			break
		}
		text = text[len(token):]
		if done, args := s.stepToken(token); done {
			return args
		}
	}
	return nil
}

func hasCleanNginxScope(location *nginxDirective) bool {
	if location == nil {
		return false
	}
	for scope := location; scope != nil; scope = scope.parent {
		if scope.problem != "" || len(scope.directives("include")) != 0 {
			return false
		}
	}
	for _, sibling := range location.parent.directives("location") {
		if sibling != location && slices.Equal(sibling.words, location.words) {
			return false
		}
	}
	return true
}

func validateNginxRetryLocation(location *nginxDirective, args []string) (pass, retry *nginxDirective, ok bool) {
	if !hasCleanNginxScope(location) || slices.Contains(args, "off") {
		return nil, nil, false
	}
	passes := location.directives("proxy_pass")
	retries := location.directives("proxy_next_upstream")
	if len(passes) != 1 || passes[0].block || len(passes[0].words) != 2 || passes[0].words[1] == "" ||
		len(retries) != 1 || retries[0].block || !slices.Equal(retries[0].words[1:], args) {
		return nil, nil, false
	}
	return passes[0], retries[0], true
}

func nginxLocationRetryDeclaration(file string, location *nginxDirective, args []string) *protocol.NginxRetryDeclaration {
	pass, retry, ok := validateNginxRetryLocation(location, args)
	if !ok {
		return nil
	}
	return &protocol.NginxRetryDeclaration{
		Scope: location.subject(), ScopeAt: location.anchor(file), ProxyPassAt: pass.anchor(file),
		DirectiveAt: retry.anchor(file), DeclaredConditions: retry.words[1:],
	}
}

func nginxLocationRetryBudgetDeclaration(file string, location *nginxDirective, args []string) *protocol.NginxRetryBudgetDeclaration {
	pass, retry, ok := validateNginxRetryLocation(location, args)
	if !ok {
		return nil
	}
	return &protocol.NginxRetryBudgetDeclaration{
		Scope: location.subject(), ScopeAnchor: location.anchor(file),
		ProxyPassAnchor: pass.anchor(file), ProxyNextUpstreamAnchor: retry.anchor(file),
		DeclaredConditions: append([]string(nil), retry.words[1:]...),
		TriesPresent:       len(location.directives("proxy_next_upstream_tries")) > 0,
		TimeoutPresent:     len(location.directives("proxy_next_upstream_timeout")) > 0,
	}
}

type nginxLocationCtx struct {
	relPath        string
	text           string
	lines          []string
	covered        func(string)
	subjectByLine  map[int]string
	locationCount  map[string]int
	locationByLine map[int]*nginxDirective
}

func AnalyzeNginxConf(relPath string, src []byte, covered func(string), gap func(protocol.InfraScopeGap), fact func(archfacts.InfraFact)) []protocol.HighLevelSignal {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	blocks := parseNginxScopes(text)
	signals := AnalyzeNginxProxyScopes(relPath, blocks, gap, fact)
	subjectByLine, locationCount, locationByLine := indexNginxLocations(blocks, covered != nil)
	ctx := &nginxLocationCtx{
		relPath: relPath, text: text, lines: lines, covered: covered,
		subjectByLine: subjectByLine, locationCount: locationCount, locationByLine: locationByLine,
	}
	extra := make([]protocol.HighLevelSignal, 0, 8)
	extra = append(extra, inspectNginxUpstreams(relPath, text, lines)...)
	for i, offset := 0, 0; i < len(lines); offset, i = offset+len(lines[i])+1, i+1 {
		trim := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "location ") && strings.Contains(trim, "{") {
			extra = append(extra, inspectNginxLocationLine(ctx, i, offset, trim)...)
		}
		if strings.Contains(trim, "client_max_body_size") && strings.Contains(trim, " 0;") {
			extra = append(extra, protocol.HighLevelSignal{
				SignalID: protocol.SigLinuxUnboundedMemoryOrIO, Domain: protocol.DomainLinuxSystem, AdapterKind: string(protocol.InfraNginx),
				File: relPath, SectionOrSymbol: "http/server", LineStart: i + 1, LineEnd: i + 1,
				Severity: "audit_required", Confidence: "high", Snippet: trim,
				Detail:          "client_max_body_size 0 disables request body size limit (disk/memory exhaustion risk)",
				SuggestedAction: "Set an explicit bounded client_max_body_size matching application payload limits.",
			})
		}
	}
	return append(signals, extra...)
}

func indexNginxLocations(blocks []*nginxDirective, trackCovered bool) (map[int]string, map[string]int, map[int]*nginxDirective) {
	subjectByLine := make(map[int]string, len(blocks))
	locationCount := make(map[string]int, len(blocks))
	locationByLine := make(map[int]*nginxDirective, len(blocks))
	for _, d := range blocks {
		if d.context != "location" {
			continue
		}
		if _, exists := locationByLine[d.start]; exists {
			locationByLine[d.start] = nil
		} else {
			locationByLine[d.start] = d
		}
		if trackCovered {
			// The legacy coverage subject has no server or source position.
			subject := d.subject()
			locationCount[subject]++
			if _, exists := subjectByLine[d.start]; !exists {
				subjectByLine[d.start] = subject
			}
		}
	}
	return subjectByLine, locationCount, locationByLine
}

func inspectNginxUpstreams(relPath, text string, lines []string) []protocol.HighLevelSignal {
	signals := make([]protocol.HighLevelSignal, 0, 4)
	for i := 0; i < len(lines); i++ {
		trim := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "worker_shutdown_timeout") && (strings.Contains(trim, " 0;") || strings.Contains(trim, " 0s;")) {
			signals = append(signals, protocol.HighLevelSignal{
				SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
				File: relPath, SectionOrSymbol: "worker_shutdown_timeout", LineStart: i + 1, LineEnd: i + 1,
				Severity: "block", Confidence: "high", Snippet: trim,
				Detail:          "nginx worker_shutdown_timeout=0 aborts in-flight connections immediately on reload/shutdown",
				SuggestedAction: "Set a positive worker_shutdown_timeout aligned with upstream request budgets.",
			})
		}
		if strings.HasPrefix(trim, "upstream ") && strings.Contains(trim, "{") {
			signals = append(signals, inspectNginxUpstreamBlock(relPath, text, lines, i, trim)...)
		}
	}
	return signals
}

func inspectNginxUpstreamBlock(relPath, text string, lines []string, startIdx int, trim string) []protocol.HighLevelSignal {
	var out []protocol.HighLevelSignal
	end := protocol.FindClosingBraceLine(lines, startIdx)
	name := strings.Fields(trim)[1]
	block := strings.Join(lines[startIdx:min(len(lines), end+1)], "\n")
	if strings.Contains(block, "max_fails=0") {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
			File: relPath, SectionOrSymbol: "upstream:" + name, LineStart: startIdx + 1, LineEnd: end + 1,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "nginx upstream " + strconv.Quote(name) + " sets max_fails=0, disabling passive unhealthy-backend ejection",
			SuggestedAction: "Set positive `max_fails` and `fail_timeout` per upstream server to eject failing nodes.",
		})
	} else if strings.Contains(block, "server ") && !strings.Contains(block, "max_fails") && !strings.Contains(block, "fail_timeout") {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigNetLBHealthcheckOrDrainRisk, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
			File: relPath, SectionOrSymbol: "upstream:" + name, LineStart: startIdx + 1, LineEnd: end + 1,
			Severity: "advisory", Confidence: "high", Snippet: trim,
			Detail:          "nginx upstream " + strconv.Quote(name) + " servers lack explicit max_fails / fail_timeout health thresholds",
			SuggestedAction: "Tune `max_fails` and `fail_timeout` per upstream server to eject unhealthy backends quickly.",
		})
	}
	if strings.Contains(block, "server ") && !strings.Contains(block, "max_conns=") &&
		!strings.Contains(text, "limit_req ") && !strings.Contains(text, "limit_conn ") {
		out = append(out, protocol.HighLevelSignal{
			SignalID: protocol.SigNetMissingCircuitOrBackpressure, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
			File: relPath, SectionOrSymbol: "upstream:" + name, LineStart: startIdx + 1, LineEnd: end + 1,
			Severity: "audit_required", Confidence: "high", Snippet: trim,
			Detail:          "nginx upstream " + strconv.Quote(name) + " lacks max_conns and config defines no limit_req/limit_conn backpressure guard",
			SuggestedAction: "Bound per-upstream concurrency via `max_conns=<N>` or enforce ingress `limit_req` / `limit_conn` zones.",
		})
	}
	return out
}

func inspectNginxLocationLine(ctx *nginxLocationCtx, i, offset int, trim string) []protocol.HighLevelSignal {
	end := protocol.FindClosingBraceLine(ctx.lines, i)
	locName := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trim, "location "), "{"))
	retryArgs := nginxLocationRetryArgs(ctx.text[offset:])
	if len(retryArgs) == 0 {
		return nil
	}
	if ctx.covered != nil && ctx.locationCount[ctx.subjectByLine[i+1]] < 2 {
		ctx.covered("location:" + locName)
	}
	if slices.Contains(retryArgs, "non_idempotent") {
		return []protocol.HighLevelSignal{{
			SignalID: protocol.SigNetRetryStormOrNoBackoff, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
			File: ctx.relPath, SectionOrSymbol: "location:" + locName, LineStart: i + 1, LineEnd: end + 1,
			Severity: "block", Confidence: "high", Snippet: "proxy_next_upstream ... non_idempotent",
			Capability:            "nginx-location-directives",
			NginxRetryDeclaration: nginxLocationRetryDeclaration(ctx.relPath, ctx.locationByLine[i+1], retryArgs),
			Detail:                "nginx location " + strconv.Quote(locName) + " enables proxy_next_upstream non_idempotent (retrying POST/PATCH risks duplicate writes & retry storms)",
			SuggestedAction:       "Remove `non_idempotent` from proxy_next_upstream and cap proxy_next_upstream_tries.",
		}}
	}
	locNode := ctx.locationByLine[i+1]
	if slices.Contains(retryArgs, "off") || locNode == nil ||
		len(locNode.directives("proxy_next_upstream_tries")) != 0 ||
		len(locNode.directives("proxy_next_upstream_timeout")) != 0 {
		return nil
	}
	budget := nginxLocationRetryBudgetDeclaration(ctx.relPath, locNode, retryArgs)
	capName := ""
	if budget != nil {
		capName = "nginx-retry-budget"
	}
	return []protocol.HighLevelSignal{{
		SignalID: protocol.SigNetRetryStormOrNoBackoff, Domain: protocol.DomainNetworkLB, AdapterKind: string(protocol.InfraNginx),
		File: ctx.relPath, SectionOrSymbol: "location:" + locName, LineStart: i + 1, LineEnd: end + 1,
		Severity: "audit_required", Confidence: "high", Snippet: trim,
		Capability:       capName,
		NginxRetryBudget: budget,
		Detail:           "nginx location " + strconv.Quote(locName) + " enables proxy_next_upstream without bounding proxy_next_upstream_tries or proxy_next_upstream_timeout",
		SuggestedAction:  "Bound failover attempts with `proxy_next_upstream_tries` and `proxy_next_upstream_timeout`.",
	}}
}

func k8sIngressLimitAnnotationCount(resource *yaml.Node) int {
	if resource == nil {
		return 0
	}
	metadata := composeField(resource, "metadata")
	annotations := composeField(metadata, "annotations")
	if annotations == nil || annotations.Kind != yaml.MappingNode {
		return 0
	}
	count := 0
	for i := 0; i+1 < len(annotations.Content); i += 2 {
		key := strings.ToLower(strings.TrimSpace(annotations.Content[i].Value))
		if strings.Contains(key, "limit-rps") || strings.Contains(key, "limit-rpm") ||
			strings.Contains(key, "limit-connections") || strings.Contains(key, "rate-limit") {
			count++
		}
	}
	return count
}

func k8sIngressAdmissionFields(resource *yaml.Node) (apiVersion, kind, name string, kindKey *yaml.Node, ok bool) {
	if resource == nil || resource.Kind != yaml.MappingNode || resource.Tag != "!!map" {
		return "", "", "", nil, false
	}
	apiNode, _ := k8sDirectField(resource, "apiVersion")
	kindNode, kindKey := k8sDirectField(resource, "kind")
	metadata, _ := k8sDirectField(resource, "metadata")
	nameNode, _ := k8sDirectField(metadata, "name")
	if !k8sString(apiNode) || !k8sString(kindNode) || !k8sString(nameNode) || kindNode.Value != "Ingress" || nameNode.Value == "" {
		return "", "", "", nil, false
	}
	return apiNode.Value, kindNode.Value, nameNode.Value, kindKey, true
}

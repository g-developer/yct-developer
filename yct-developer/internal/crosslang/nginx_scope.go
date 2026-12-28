package crosslang

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type nginxDirective struct {
	words      []string
	start, end int
	column     int
	snippet    string
	block      bool
	parent     *nginxDirective
	children   []*nginxDirective
	context    string
	problem    string
}

func (d *nginxDirective) directives(name string) []*nginxDirective {
	var matches []*nginxDirective
	for _, child := range d.children {
		if child.words[0] == name {
			matches = append(matches, child)
		}
	}
	return matches
}

func (d *nginxDirective) subject() string {
	if len(d.words) > 1 {
		return d.words[0] + ":" + strings.Join(d.words[1:], " ")
	}
	return d.words[0]
}

func (d *nginxDirective) staticArg() bool {
	return !d.block && len(d.words) == 2 && d.words[1] != "" && !strings.ContainsAny(d.words[1], "$\\")
}

type nginxBlockContextRule struct {
	parents map[string]bool
	valid   func(words []string) bool
}

var nginxBlockContextRules = map[string]nginxBlockContextRule{
	"http": {
		parents: map[string]bool{"<root>": true},
		valid:   func(words []string) bool { return len(words) == 1 },
	},
	"server": {
		parents: map[string]bool{"http": true, "<root>": true},
		valid:   func(words []string) bool { return len(words) == 1 },
	},
	"location": {
		parents: map[string]bool{"server": true, "location": true, "<root>": true},
		valid: func(words []string) bool {
			return len(words) == 2 || (len(words) == 3 && slices.Contains([]string{"=", "~", "~*", "^~"}, words[1]))
		},
	},
	"upstream": {
		parents: map[string]bool{"http": true, "<root>": true},
	},
}

var getNginxScopeContextValidators = sync.OnceValue(func() map[string]func(*nginxDirective) bool {
	return map[string]func(*nginxDirective) bool{
		"upstream": func(d *nginxDirective) bool {
			return len(d.words) == 2 && nginxStaticName.MatchString(d.words[1])
		},
	}
})

func nginxBlockContext(words []string, parent string) string {
	rule, ok := nginxBlockContextRules[words[0]]
	if !ok || !rule.parents[parent] {
		return ""
	}
	if rule.valid != nil && !rule.valid(words) {
		return ""
	}
	return words[0]
}

var nginxScopeTokenRe = regexp.MustCompile(nginxTokenStart + `\$\{[a-zA-Z0-9_]+\}|` + nginxTokenEnd)

type nginxParseState struct {
	root        *nginxDirective
	blocks      []*nginxDirective
	scope       *nginxDirective
	words       []string
	line, start int
	col, sCol   int
	snippet     string
	separated   bool
}

func (ps *nginxParseState) handleCloseBrace() {
	if len(ps.words) != 0 || ps.scope.parent == nil {
		ps.scope.problem = "unexpected closing brace at line " + strconv.Itoa(ps.line)
	}
	if ps.scope.parent != nil {
		ps.scope.end = ps.line
		ps.scope = ps.scope.parent
	}
	ps.words = nil
}

func (ps *nginxParseState) handleDirectiveEnd(token string) {
	if len(ps.words) == 0 || ps.words[0] == "" {
		ps.scope.problem = "missing directive name at line " + strconv.Itoa(ps.line)
		return
	}
	d := &nginxDirective{
		words: ps.words, start: ps.start, end: ps.line, column: ps.sCol,
		snippet: ps.snippet, parent: ps.scope, block: token == "{",
	}
	ps.scope.children = append(ps.scope.children, d)
	if d.block {
		d.context = nginxBlockContext(ps.words, ps.scope.context)
		ps.blocks = append(ps.blocks, d)
		ps.scope = d
	}
	ps.words = nil
}

func (ps *nginxParseState) handleWordToken(token, text string) {
	if len(ps.words) == 0 {
		ps.start = ps.line
		ps.sCol = ps.col
		ps.snippet, _, _ = strings.Cut(text, "\n")
		ps.snippet = strings.TrimSpace(ps.snippet)
	} else if !ps.separated {
		ps.scope.problem = "unsupported adjacent nginx tokens at line " + strconv.Itoa(ps.line)
	}
	word := token
	if token[0] == '\'' || token[0] == '"' {
		word = token[1 : len(token)-1]
	}
	ps.words = append(ps.words, word)
	ps.separated = false
}

func (ps *nginxParseState) advanceCursor(token string) {
	ps.line += strings.Count(token, "\n")
	if newline := strings.LastIndexByte(token, '\n'); newline >= 0 {
		ps.col = len(token) - newline
	} else {
		ps.col += len(token)
	}
}

func (ps *nginxParseState) finalize() []*nginxDirective {
	if len(ps.words) != 0 && ps.scope.problem == "" {
		ps.scope.problem = "unfinished nginx directive at line " + strconv.Itoa(ps.start)
	}
	for ps.scope.parent != nil {
		ps.scope.end = ps.line
		if ps.scope.problem == "" {
			ps.scope.problem = "unclosed nginx block at line " + strconv.Itoa(ps.scope.start)
		}
		ps.scope = ps.scope.parent
	}
	ps.root.end = ps.line
	return ps.blocks
}

func parseNginxScopes(text string) []*nginxDirective {
	root := &nginxDirective{words: []string{"<root>"}, context: "<root>", start: 1, end: 1}
	ps := &nginxParseState{
		root: root, blocks: []*nginxDirective{root}, scope: root,
		line: 1, start: 1, col: 1, sCol: 1, separated: true,
	}
	for len(text) > 0 {
		token := nginxScopeTokenRe.FindString(text)
		if token == "" {
			ps.scope.problem = "unsupported nginx token at line " + strconv.Itoa(ps.line)
			break
		}
		tail := text[len(token):]
		switch {
		case strings.TrimSpace(token) == "" || token[0] == '#':
			ps.separated = true
		case token == "}":
			ps.handleCloseBrace()
		case token == ";" || token == "{":
			ps.handleDirectiveEnd(token)
		default:
			ps.handleWordToken(token, text)
		}
		ps.advanceCursor(token)
		text = tail
	}
	return ps.finalize()
}

// Effective scalar directives are inherited individually along supported HTTP scopes.
func (d *nginxDirective) effective(name string) []*nginxDirective {
	for scope := d; scope != nil && scope.context != "<root>"; scope = scope.parent {
		if local := scope.directives(name); len(local) != 0 {
			return local
		}
	}
	return nil
}

var nginxStaticName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
var nginxStaticTimeout = regexp.MustCompile(`^[0-9]+(?:ms|[yMwdhms])?$`)

func nginxStaticProxyName(pass *nginxDirective) (string, string) {
	if len(pass.words) == 2 && strings.Contains(pass.words[1], "$") {
		return "", fmt.Sprintf("dynamic proxy_pass at line %d", pass.start)
	}
	if pass.staticArg() && !strings.Contains(pass.words[1], "#") {
		target, err := url.Parse(pass.words[1])
		if err == nil && (target.Scheme == "http" || target.Scheme == "https") && target.User == nil &&
			(nginxStaticName.MatchString(target.Hostname()) || net.ParseIP(target.Hostname()) != nil) {
			return strings.ToLower(target.Host), ""
		}
	}
	return "", fmt.Sprintf("unsupported static proxy_pass target at line %d", pass.start)
}

func nginxPool(d *nginxDirective) (bool, string) {
	settings := d.directives("keepalive")
	if len(settings) == 0 {
		return false, ""
	}
	if len(settings) == 1 && settings[0].staticArg() {
		if n, err := strconv.ParseUint(settings[0].words[1], 10, 64); err == nil && n > 0 {
			return true, ""
		}
	}
	return false, fmt.Sprintf("unsupported upstream keepalive at line %d", settings[0].start)
}

func findScopeConnectionHeader(headers []*nginxDirective) (*nginxDirective, string) {
	var conn *nginxDirective
	for _, h := range headers {
		if h.block || len(h.words) != 3 || !nginxStaticName.MatchString(h.words[1]) {
			return nil, "unsupported proxy_set_header at line " + strconv.Itoa(h.start)
		}
		if strings.EqualFold(h.words[1], "Connection") {
			if conn != nil {
				return nil, "multiple Connection headers at lines " + strconv.Itoa(conn.start) + " and " + strconv.Itoa(h.start)
			}
			conn = h
		}
	}
	if conn == nil {
		return nil, "no explicit Connection header in proxy_set_header list at line " + strconv.Itoa(headers[0].start)
	}
	return conn, ""
}

func nginxConnection(d *nginxDirective) (string, string) {
	for scope := d; scope != nil && scope.context != "<root>"; scope = scope.parent {
		headers := scope.directives("proxy_set_header")
		if len(headers) == 0 {
			continue
		}
		conn, reason := findScopeConnectionHeader(headers)
		if reason != "" {
			return "", reason
		}
		if conn.words[2] == "" {
			return "clear", ""
		}
		if strings.EqualFold(strings.TrimSpace(conn.words[2]), "close") {
			return "close", "Connection close at line " + strconv.Itoa(conn.start)
		}
		return "", "unsupported explicit Connection value at line " + strconv.Itoa(conn.start)
	}
	return "", "no explicit Connection header"
}

func nginxMissingTimeout(d *nginxDirective, seenHTTP bool) (bool, string) {
	found := false
	for _, name := range []string{"proxy_connect_timeout", "proxy_read_timeout"} {
		settings := d.effective(name)
		if len(settings) == 0 {
			continue
		}
		if len(settings) != 1 || !settings[0].staticArg() || !nginxStaticTimeout.MatchString(settings[0].words[1]) {
			return false, "unsupported " + name + " at line " + strconv.Itoa(settings[0].start)
		}
		found = true
	}
	if !found && !seenHTTP {
		return false, "no explicit proxy timeout in the fragment; HTTP ancestors are unknown"
	}
	return !found, ""
}

func nginxKeepaliveMismatch(d *nginxDirective) (mismatch, reason string) {
	versions := d.effective("proxy_http_version")
	connection, connReason := nginxConnection(d)
	var version string
	if len(versions) == 1 && versions[0].staticArg() {
		version = versions[0].words[1]
	}
	if connection == "close" {
		switch version {
		case "1.0":
			return fmt.Sprintf("proxy_http_version 1.0 at line %d and %s", versions[0].start, connReason), ""
		case "1.1":
			return connReason, ""
		}
	}
	switch {
	case version == "1.1":
	case version == "1.0":
		reason = fmt.Sprintf("unproven keepalive compatibility for proxy_http_version 1.0 at line %d", versions[0].start)
	case len(versions) == 0:
		reason = "no explicit proxy_http_version"
	default:
		reason = fmt.Sprintf("unsupported proxy_http_version at line %d", versions[0].start)
	}
	if connReason != "" {
		if reason != "" {
			reason += "; "
		}
		reason += connReason
	}
	return "", reason
}

func lastChildNginxDirective(b *nginxDirective, name string) *nginxDirective {
	var found *nginxDirective
	for _, d := range b.children {
		if !d.block && d.words[0] == name && len(d.words) == 2 {
			found = d
		}
	}
	return found
}

func findLastNginxDirective(blocks []*nginxDirective, name string) *nginxDirective {
	var found *nginxDirective
	for _, b := range blocks {
		if hit := lastChildNginxDirective(b, name); hit != nil {
			found = hit
		}
	}
	return found
}

func scopeProblemReason(d *nginxDirective) string {
	for scope := d; scope != nil; scope = scope.parent {
		if scope.problem != "" {
			return scope.problem
		}
	}
	return ""
}

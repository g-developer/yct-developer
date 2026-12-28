package archgraph

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
)

func TestGoHTTPTransportConstructionSources(t *testing.T) {
	root := t.TempDir()
	const src = `package clients
import web "net/http"
type Alias = web.Client
var Implicit = &Alias{}
var Nil = &web.Client{Transport: (nil)}
var InterfaceNil = &web.Client{Transport: (web.RoundTripper(nil))}
var Explicit = &web.Client{Transport: (web.DefaultTransport)}
var Own = &web.Client{Transport: (&web.Transport{MaxIdleConnsPerHost: 6 * 2})}
var TypedNil = &web.Client{Transport: ((*web.Transport)(nil))}
var New = new(Alias)
type exampleTransport struct{}
func (*exampleTransport) RoundTrip(*web.Request) (*web.Response, error) {
	return nil, web.ErrNotSupported
}

type transportPointer interface {
	*exampleTransport
	web.RoundTripper
}
func genericNil[T transportPointer]() *web.Client {
	return &web.Client{Transport: T(nil)}
}
func injected(rt web.RoundTripper) *web.Client {
	return &web.Client{Transport: rt}
}
func rebound(rt web.RoundTripper) *web.Client {
	p := web.DefaultTransport
	p = rt
	return &web.Client{Transport: p}
}
func shadowed(nil web.RoundTripper) *web.Client {
	return &web.Client{Transport: nil}
}
type Client struct{ Transport any }
var Custom = &Client{}
type Defined web.Client
var Lookalike = &Defined{}
`
	writeFiles(t, root, map[string]string{
		"go.mod":           "module example.test/httptransport\n\ngo 1.26.0\n",
		"client.go":        src,
		"broken/client.go": "package broken\nimport web \"net/http\"\nvar _ = web.Client{nil, nil, nil, 0}\n",
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != httpTransportGraphVersion || len(graph.AuditCandidates) != 0 {
		t.Fatalf("graph version %q, candidates %+v", graph.Version, graph.AuditCandidates)
	}
	type expected struct {
		selection, state, target, reason string
	}
	const defaultVariable = "Resource:net/http.DefaultTransport"
	want := map[string]expected{
		"var Implicit":      {"omitted_field_fallback", "resolved", defaultVariable, ""},
		"var Nil":           {"nil_interface_fallback", "resolved", defaultVariable, ""},
		"var InterfaceNil":  {"nil_interface_fallback", "resolved", defaultVariable, ""},
		"var Explicit":      {"explicit_default_variable", "resolved", defaultVariable, ""},
		"var Own":           {"local_transport_literal", "resolved", "Resource:net/http.Transport@client.go:", ""},
		"var TypedNil":      {"typed_nil_pointer", "unknown", "", "typed_nil_http_transport_has_no_instance"},
		"var New":           {"omitted_field_fallback", "resolved", defaultVariable, ""},
		"Transport: T(nil)": {"unknown", "unknown", "", "dynamic_http_transport_source"},
		"Transport: rt":     {"unknown", "unknown", "", "dynamic_http_transport_source"},
		"Transport: p":      {"unknown", "unknown", "", "dynamic_http_transport_source"},
		"Transport: nil}":   {"unknown", "unknown", "", "dynamic_http_transport_source"},
		"positional":        {"unknown", "unknown", "", "unsupported_http_client_literal_fields"},
	}
	lines := strings.Split(src, "\n")
	for _, edge := range graph.Edges {
		d := edge.HTTPTransport
		if d == nil {
			continue
		}
		if edge.Kind != "DependsOn" || edge.FrameworkOrigin != "net/http" || edge.EvidenceVersion != httpTransportEvidenceVersion ||
			edge.AnalysisScope != "go-http-client-construction" || len(edge.EvidenceAnchors) == 0 {
			t.Fatalf("invalid HTTP edge: %+v", edge)
		}
		at := edge.EvidenceAnchors[0]
		key := "positional"
		if at.File == "client.go" {
			key = ""
			line := lines[at.Line-1]
			for prefix := range want {
				if strings.Contains(line, prefix) {
					key = prefix
					break
				}
			}
		} else if at.File != "broken/client.go" || at.Line != 3 {
			t.Fatalf("unexpected construction anchor: %+v", at)
		}
		expected, ok := want[key]
		if !ok || d.Selection != expected.selection || edge.ResolutionState != expected.state || edge.Reason != expected.reason ||
			(edge.Target != expected.target && !(key == "var Own" && strings.HasPrefix(edge.Target, expected.target))) {
			t.Fatalf("%s at %+v: edge = %+v, evidence = %+v", key, at, edge, d)
		}
		if key == "var TypedNil" || key == "Transport: T(nil)" {
			if len(edge.EvidenceAnchors) != 2 || edge.EvidenceAnchors[1].Line != at.Line || edge.EvidenceAnchors[1].Column <= at.Column {
				t.Fatalf("%s: missing transport expression anchor: %+v", key, edge.EvidenceAnchors)
			}
		}
		for _, anchor := range edge.EvidenceAnchors {
			if anchor.File != at.File || anchor.Line < 1 || anchor.Column < 1 {
				t.Fatalf("%s: invalid evidence anchor %+v", key, anchor)
			}
		}
		if expected.target == defaultVariable {
			if d.StandardIdleDefault == nil || d.StandardIdleDefault.Symbol != "net/http.DefaultMaxIdleConnsPerHost" ||
				d.StandardIdleDefault.Value <= 0 {
				t.Fatalf("%s: missing standard constant: %+v", key, d)
			}
		} else if d.StandardIdleDefault != nil {
			t.Fatalf("%s: standard default leaked: %+v", key, d)
		}
		if key == "var Own" {
			if d.DeclaredMaxIdleConnsPerHost == nil || *d.DeclaredMaxIdleConnsPerHost != 12 {
				t.Fatalf("own declaration = %+v", d)
			}
		} else if d.DeclaredMaxIdleConnsPerHost != nil {
			t.Fatalf("%s: declared configuration leaked: %+v", key, d)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing HTTP evidence: %v", want)
	}
}
func TestGoHTTPClientRequestOrigins(t *testing.T) {
	root := t.TempDir()
	const src = `package clients
import web "net/http"
import "example.test/requests/targets"
type Alias = web.Client
func local() (*web.Response, error) {
	c := &Alias{Transport: &web.Transport{MaxIdleConnsPerHost: 12}}
	return c.Get(managementURL)
}
type caller struct{}
func (caller) head() (*web.Response, error) {
	return new(Alias).Head(targets.Origin)
}
func dynamic(raw string) {
	c := web.Client{}
	c.Get(raw)
}
func relative() {
	_, _ = (&web.Client{}).Get("//status.example.test/path")
}
func rebound(other *web.Client) {
	c := &web.Client{}
	c = other
	c.Get(managementURL)
}
func overridden(rt web.RoundTripper) {
	c := &web.Client{}
	c.Transport = rt
	c.Get(managementURL)
}
func different(c *web.Client) {
	other := &web.Client{}
	_, _ = c.Get(managementURL)
	_ = other
}
func nested() {
	if true { (&web.Client{}).Get(managementURL) }
}
func late() {
	_ = 0
	(&web.Client{}).Get(managementURL)
}
func escape(use func(**web.Client)) {
	c := new(web.Client)
	use(&c)
	c.Get(managementURL)
}
func assignment(use func(**web.Client) []*web.Response, err error) {
	c := new(web.Client)
	use(&c)[0], err = c.Get(managementURL)
	_ = err
}
func changeTransportInArgument(rt web.RoundTripper) (*web.Response, error) {
	c := &web.Client{}
	return c.Get(func() string {
		c.Transport = rt
		return managementURL
	}())
}
func shadowedArgument(raw string) (*web.Response, error) {
	c := &web.Client{}
	resp, err := c.Head(func() string {
		c := raw
		return c
	}())
	return resp, err
}
func externalConst() { (&web.Client{}).Get(web.MethodGet) }
type lookalike struct{}
func (lookalike) Get(string) {}
func sameName() { lookalike{}.Get(managementURL) }
func packageGet() { web.Get(managementURL) }
func methodExpr(c *web.Client) { (*web.Client).Get(c, managementURL) }
func methodAlias(c *web.Client) { get := c.Get; get(managementURL) }
`
	writeFiles(t, root, map[string]string{
		"go.mod":            "module example.test/requests\n\ngo 1.26.0\n",
		"client.go":         src,
		"urls.go":           "package clients\nconst managementURL string = \"https://url-user:url-pass@status.example.test:8443/private-path?private-query#private-fragment\"\n",
		"targets/origin.go": "package targets\nconst Origin string = \"http://status.example.test/health\"\n",
	})
	_, graph, err := GenerateWithSemanticGraph(context.Background(), root, ".", nil, policy.RuntimeConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if graph.Version != "semantic-graph/8" || len(graph.AuditCandidates) != 0 {
		t.Fatalf("graph version = %q, candidates = %+v", graph.Version, graph.AuditCandidates)
	}
	constructions := make(map[string]SemanticEdge)
	for _, edge := range graph.Edges {
		if edge.HTTPTransport != nil {
			constructions[edge.Source] = edge
		}
	}
	management := &archfacts.HTTPInitialOrigin{Scheme: "https", Hostname: "status.example.test", Port: "8443"}
	plain := &archfacts.HTTPInitialOrigin{Scheme: "http", Hostname: "status.example.test"}
	type expected struct {
		proven    bool
		method    string
		origin    *archfacts.HTTPInitialOrigin
		gap       string
		constFile string
	}
	want := map[string]expected{
		"local":                     {true, "Get", management, "", "urls.go"},
		"head":                      {true, "Head", plain, "", "targets/origin.go"},
		"dynamic":                   {true, "Get", nil, "non_constant_http_url", ""},
		"relative":                  {true, "Get", nil, "missing_absolute_http_origin", ""},
		"rebound":                   {false, "Get", management, "", "urls.go"},
		"overridden":                {false, "Get", management, "", "urls.go"},
		"different":                 {false, "Get", management, "", "urls.go"},
		"nested":                    {false, "Get", management, "", "urls.go"},
		"late":                      {false, "Get", management, "", "urls.go"},
		"escape":                    {false, "Get", management, "", "urls.go"},
		"assignment":                {false, "Get", management, "", "urls.go"},
		"changeTransportInArgument": {false, "Get", nil, "non_constant_http_url", ""},
		"shadowedArgument":          {true, "Head", nil, "non_constant_http_url", ""},
		"externalConst":             {true, "Get", nil, "missing_absolute_http_origin", ""},
	}
	lines := strings.Split(src, "\n")
	for _, edge := range graph.Edges {
		detail := edge.HTTPRequest
		if detail == nil {
			continue
		}
		name := edge.Source[strings.LastIndex(edge.Source, ".")+1:]
		expect, ok := want[name]
		if !ok || edge.Kind != "DependsOn" || edge.EvidenceVersion != "go-http-request-origin/1" ||
			edge.FrameworkOrigin != "net/http" || detail.Method != "(*net/http.Client)."+expect.method || detail.OriginGap != expect.gap ||
			(detail.InitialOrigin == nil) != (expect.origin == nil) || (expect.origin != nil && *detail.InitialOrigin != *expect.origin) {
			t.Fatalf("%s: edge = %+v, evidence = %+v", name, edge, detail)
		}
		if name == "head" && edge.Source != "Method:(example.test/requests.caller).head" {
			t.Fatalf("head caller = %s", edge.Source)
		}
		anchors := edge.EvidenceAnchors
		if len(anchors) < 2 || anchors[0].File != "client.go" || anchors[1].File != "client.go" ||
			anchors[0].Line != anchors[1].Line || anchors[1].Column <= anchors[0].Column ||
			!strings.Contains(lines[anchors[0].Line-1], "."+expect.method+"(") {
			t.Fatalf("%s: missing call and argument anchors: %+v", name, anchors)
		}
		extra := anchors[2:]
		if expect.proven {
			construction, found := constructions[edge.Target]
			if edge.ResolutionState != "resolved" || edge.Reason != "" || !found || len(extra) == 0 ||
				extra[0] != construction.EvidenceAnchors[0] || construction.EvidenceVersion != "go-http-transport-source/1" {
				t.Fatalf("%s: receiver = %+v, construction = %+v", name, edge, construction)
			}
			if name == "local" {
				maxIdle := construction.HTTPTransport.DeclaredMaxIdleConnsPerHost
				if maxIdle == nil || *maxIdle != 12 {
					t.Fatalf("local construction = %+v", construction.HTTPTransport)
				}
			}
			extra = extra[1:]
		} else if edge.Target != "" || edge.ResolutionState != "unknown" || edge.Reason != "unproven_http_client_receiver" {
			t.Fatalf("%s: expected unproven receiver, got %+v", name, edge)
		}
		var constAnchors []archfacts.Anchor
		if expect.constFile != "" {
			constAnchors = []archfacts.Anchor{{File: expect.constFile, Line: 2, Column: 7}}
		}
		if !slices.Equal(extra, constAnchors) {
			t.Fatalf("%s: const anchors = %+v, want %+v", name, extra, constAnchors)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Fatalf("missing request evidence: %v", want)
	}
	raw, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	for _, redacted := range []string{"url-user", "url-pass", "private-path", "private-query", "private-fragment"} {
		if strings.Contains(string(raw), redacted) {
			t.Fatalf("graph contains %q", redacted)
		}
	}
}

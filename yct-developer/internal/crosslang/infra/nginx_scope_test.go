package infra_test

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

func TestNginxProxyScopeLocalEvidence(t *testing.T) {
	const file = "deploy/nginx.conf"
	src := `http {
    upstream api {
        server 127.0.0.1:80 max_conns=4 max_fails=1;
        keepalive
            8;
    }
    upstream apix {
        server 127.0.0.1:81 max_conns=4 max_fails=1;
        # keepalive 8;
    }
    proxy_http_version 1.1;
    proxy_set_header conNecTion "";
    server {
        proxy_read_timeout 2s;
        location /shared { # known scoped settings
            add_header X-Witness 'proxy_pass https://apix; }';
            proxy_pass
                "https://api/version?name=apix";
        }
        location /old-http {
            proxy_http_version 1.0;
            proxy_set_header Connection close;
            proxy_pass http://api;
        }
        location /close {
            proxy_set_header CONNECTION
                "Close";
            proxy_pass http://api;
        }
        location /mirror {
            proxy_http_version 1.0;
            proxy_set_header Connection close;
            proxy_pass http://apix;
        }
        location /parent {
            proxy_set_header Host $host;
            location /parent/child {
                proxy_pass http://api;
            }
        }
        location /comment-only {
            # proxy_pass http://api;
            add_header X-Witness 'proxy_pass http://api; }';
        }
    }
    server {
        location /shared { # unknown scoped settings
            include missing.conf;
            proxy_pass http://api;
        }
        location /missing-timeout {
            # proxy_connect_timeout 5s;
            add_header X-Witness "proxy_read_timeout";
            proxy_pass http://api;
        }
    }
}`
	line := func(marker string) int {
		t.Helper()
		index := strings.Index(src, marker)
		if index < 0 {
			t.Fatalf("marker %q not found", marker)
		}
		return strings.Count(src[:index], "\n") + 1
	}
	type signalKey struct {
		id, subject string
		line        int
	}
	wantSignals := map[signalKey]string{
		{crosslang.SigNetConnPoolOrKeepAliveMissing, "upstream:apix", line("upstream apix")}:             "has no keepalive pool",
		{crosslang.SigNetConnPoolOrKeepAliveMissing, "location:/old-http", line("location /old-http")}:   "Connection close at line",
		{crosslang.SigNetConnPoolOrKeepAliveMissing, "location:/close", line("location /close")}:         "Connection close at line",
		{crosslang.SigNetMissingTimeout, "location:/missing-timeout", line("location /missing-timeout")}: "omits explicit",
	}
	type gapKey struct {
		subject string
		start   int
		end     int
	}
	childLine := line("location /parent/child")
	unknownLine := line("location /shared { # unknown scoped settings")
	wantGaps := map[gapKey]string{
		{"location:/parent/child", childLine, childLine + 2}: "proxy_set_header list",
		{"location:/shared", unknownLine, unknownLine + 3}:   "unresolved include",
	}
	observed, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage(t.TempDir(), file, []byte(src), func(gap crosslang.InfraScopeGap) {
		key := gapKey{gap.Subject, gap.LineStart, gap.LineEnd}
		want, ok := wantGaps[key]
		if !ok || gap.File != file || gap.State != archfacts.Partial || !strings.Contains(gap.Reason, want) {
			t.Errorf("unexpected scope evidence: %+v", gap)
		}
		delete(wantGaps, key)
	})
	for _, got := range observed {
		if got.SignalID != crosslang.SigNetConnPoolOrKeepAliveMissing && got.SignalID != crosslang.SigNetMissingTimeout {
			continue
		}
		key := signalKey{got.SignalID, got.SectionOrSymbol, got.LineStart}
		want, ok := wantSignals[key]
		if !ok || got.File != file || got.LineEnd <= got.LineStart || got.Severity != "audit_required" || !strings.Contains(got.Detail, want) {
			t.Errorf("unexpected native signal: %+v", got)
		}
		delete(wantSignals, key)
	}
	if len(wantSignals)+len(wantGaps) != 0 {
		t.Fatalf("missing native signals %v or scope evidence %v", wantSignals, wantGaps)
	}
}

func TestNginxProxyScopeInsufficientEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, location string
		reasons        []string
	}{
		{"settings absent", `proxy_pass http://pool;`, []string{"no explicit proxy_http_version; no explicit Connection header"}},
		{"only header", `proxy_pass http://pool; proxy_set_header Connection "";`, []string{"no explicit proxy_http_version"}},
		{"close without version", `proxy_pass http://pool; proxy_set_header Connection close;`, []string{"no explicit proxy_http_version"}},
		{"close with unknown version", `proxy_pass http://pool; proxy_http_version future; proxy_set_header Connection close;`, []string{"unsupported proxy_http_version"}},
		{"HTTP 1.0 with keep-alive", `proxy_pass http://pool; proxy_http_version 1.0; proxy_set_header Connection Keep-Alive;`, []string{"unproven keepalive compatibility", "unsupported explicit Connection"}},
		{"target name only", `proxy_pass http://pool-other; proxy_http_version 1.0;`, []string{"no unique local upstream declaration"}},
		{"braced variable", `proxy_pass http://${backend}/v1;`, []string{"dynamic proxy_pass"}},
		{"unsupported directives", `proxy_pass http://pool; proxy_http_version "future"; proxy_set_header Connection $mode;`, []string{"unsupported proxy_http_version", "unsupported explicit Connection"}},
		{"unsupported timeout", `proxy_pass http://pool; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_read_timeout $duration;`, []string{"unsupported proxy_read_timeout"}},
		{"unsupported conditional scope", `if ($flag) { proxy_pass http://pool; }`, []string{"unsupported proxy_pass scope"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "http {\n upstream pool { server 127.0.0.1:80; keepalive 8; }\n proxy_read_timeout 2s;\n server {\n  location /probe {\n   " + tc.location + "\n  }\n }\n}\n"
			var gaps []crosslang.InfraScopeGap
			signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "nginx.conf", []byte(src), func(gap crosslang.InfraScopeGap) {
				gaps = append(gaps, gap)
			})
			for _, id := range []string{crosslang.SigNetConnPoolOrKeepAliveMissing, crosslang.SigNetMissingTimeout} {
				if slices.ContainsFunc(signals, func(sig crosslang.HighLevelSignal) bool { return sig.SignalID == id }) {
					t.Fatalf("inconclusive config emitted %s: %+v", id, signals)
				}
			}
			if len(gaps) != 1 || gaps[0].State != archfacts.Partial || gaps[0].LineStart < 5 || gaps[0].LineEnd > 7 {
				t.Fatalf("expected one partial scope finding at /probe or its nested scope: %+v", gaps)
			}
			for _, reason := range tc.reasons {
				if !strings.Contains(gaps[0].Reason, reason) {
					t.Errorf("missing reason %q in %+v", reason, gaps[0])
				}
			}
		})
	}
}

func TestNginxConditionalIncludeHTTPAnchor(t *testing.T) {
	const src = `events { include events.inc; }
stream { server { include stream.inc; } }
http {
    server {
        location /probe {
            if ($flag) {
                include
                    route.inc;
            }
        }
    }
}`
	var gaps []crosslang.InfraScopeGap
	signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage("", "nginx.conf", []byte(src), func(gap crosslang.InfraScopeGap) {
		gaps = append(gaps, gap)
	})
	if len(signals) != 0 || len(gaps) != 1 {
		t.Fatalf("expected only the conditional HTTP include gap: %+v / %+v", signals, gaps)
	}
	gap := gaps[0]
	if gap.Subject != "location:/probe" || gap.State != archfacts.Partial || gap.LineStart != 7 || gap.LineEnd != 8 {
		t.Fatalf("expected the location subject and include directive anchor: %+v", gap)
	}
}

func TestNginxLegacyCoverageRequiresUniqueLocation(t *testing.T) {
	const src = `http {
    server {
        location /shared {
            proxy_pass http://service.example;
            proxy_next_upstream off;
        }
        location /unique {
            proxy_pass http://service.example;
            proxy_next_upstream off;
        }
    }
    server {
        location /shared {
            return 204;
        }
    }
}`
	capability, _, covered := crosslang.ObserveLegacyConfig("", "nginx.conf", []byte(src))
	if capability != "nginx-location-directives" || len(covered) != 1 || covered["location:/unique"] != 1 {
		t.Fatalf("expected only the uniquely identified location to be covered: %q / %v", capability, covered)
	}
}

func TestNginxProxyScopeUpstreamInclude(t *testing.T) {
	src := `http {
    upstream api {
        server 127.0.0.1:80 max_conns=4 max_fails=1;
        include not-read.conf;
    }
    server {
        proxy_read_timeout 1s;
        location /api {
            proxy_pass http://api;
            proxy_http_version 1.0;
        }
    }
}`
	var gaps []crosslang.InfraScopeGap
	signals, _ := crosslang.ObserveWorkspaceFileWithInfraCoverage(t.TempDir(), "nginx.conf", []byte(src), func(gap crosslang.InfraScopeGap) {
		gaps = append(gaps, gap)
	})
	if len(signals) != 0 || len(gaps) != 2 {
		t.Fatalf("expected an unknown pool and linkage: %+v / %+v", signals, gaps)
	}
	if gaps[0].Subject != "upstream:api" || gaps[0].LineStart != 2 || gaps[1].Subject != "location:/api" || gaps[1].LineStart != 8 {
		t.Fatalf("wrong coverage anchors: %+v", gaps)
	}
	for _, gap := range gaps {
		if gap.State != archfacts.Partial || !strings.Contains(gap.Reason, "unresolved include at line 4") {
			t.Errorf("expected include evidence: %+v", gap)
		}
	}
}

package crosslang

import "testing"

func TestB12NginxKeepaliveTypedContracts(t *testing.T) {
	missingPool := []byte(`http {
    upstream api { server 127.0.0.1:80; }
    server { location / { proxy_pass http://api; } }
}`)
	signals := AnalyzeInfraFile("nginx.conf", missingPool)
	var missing *HighLevelSignal
	for i := range signals {
		if signals[i].Capability == NginxKeepaliveLinkCapability {
			missing = &signals[i]
			break
		}
	}
	if missing == nil || missing.NginxKeepalive == nil || missing.NginxKeepalive.FailureKind != "missing_pool" ||
		missing.NginxKeepalive.PoolObserved || missing.NginxKeepalive.UpstreamName != "api" ||
		missing.NginxKeepalive.UpstreamAnchor.Line == 0 || missing.NginxKeepalive.ScopeAnchor.Line == 0 {
		t.Fatalf("missing typed Nginx pool evidence: %+v", signals)
	}

	brokenLink := []byte(`http {
    upstream api { server 127.0.0.1:80; keepalive 8; }
    server { location / { proxy_pass http://api; proxy_http_version 1.0; proxy_set_header Connection close; } }
}`)
	signals = AnalyzeInfraFile("nginx.conf", brokenLink)
	var linkage *HighLevelSignal
	for i := range signals {
		if signals[i].Capability == NginxKeepaliveLinkCapability {
			linkage = &signals[i]
			break
		}
	}
	if linkage == nil || linkage.NginxKeepalive == nil || linkage.NginxKeepalive.FailureKind != "http_linkage" ||
		!linkage.NginxKeepalive.PoolObserved || linkage.NginxKeepalive.HTTPVersion != "1.0" ||
		linkage.NginxKeepalive.HeaderLinkage != "close" || linkage.NginxKeepalive.ProxyPassAnchor.Line == 0 {
		t.Fatalf("broken Nginx linkage lacked typed evidence: %+v", signals)
	}

	unknown := []byte(`http {
    upstream api { server 127.0.0.1:80; keepalive 8; }
    server { location / { include route.conf; proxy_pass http://api; } }
}`)
	for _, sig := range AnalyzeInfraFile("nginx.conf", unknown) {
		if sig.SignalID == SigNetConnPoolOrKeepAliveMissing && (sig.Capability != "" || sig.NginxKeepalive != nil) {
			t.Fatalf("unknown Nginx scope must remain raw-only: %+v", sig)
		}
	}
}

func TestB12GoDomainInfraDependencyTypedContract(t *testing.T) {
	positive := []byte(`package domain
import _ "net/http"
func Run() {}
`)
	signals := AnalyzeGoFile("internal/orders/domain/service.go", positive)
	var typed *HighLevelSignal
	for i := range signals {
		if signals[i].Capability == GoDomainInfraDependencyCapability {
			typed = &signals[i]
			break
		}
	}
	if typed == nil || typed.GoArchitectureBoundary == nil || !typed.GoArchitectureBoundary.Concrete ||
		typed.GoArchitectureBoundary.ImportPackage != "net/http" || typed.GoArchitectureBoundary.DomainPath != "internal/orders/domain/service.go" ||
		typed.GoArchitectureBoundary.DependencyKind != "forbidden_infra_import" || typed.GoArchitectureBoundary.ImportAnchor.Line == 0 {
		t.Fatalf("missing typed Go architecture boundary evidence: %+v", signals)
	}

	foreignStorage := []byte(`package domain
import _ "example.invalid/internal/payments/repository"
func Run() {}
`)
	for _, sig := range AnalyzeGoFile("internal/orders/domain/service.go", foreignStorage) {
		if sig.SignalID == SigArchCrossLayerCoupling && (sig.Capability != "" || sig.GoArchitectureBoundary != nil) {
			t.Fatalf("foreign storage import must remain raw-only: %+v", sig)
		}
	}
}

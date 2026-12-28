package findings

import (
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
)

func TestB12TypedContractsBindAndClearWithoutEvidence(t *testing.T) {
	signal := crosslang.HighLevelSignal{
		SignalID: crosslang.SigNetConnPoolOrKeepAliveMissing, Domain: crosslang.DomainNetworkLB,
		AdapterKind: "nginx", File: "nginx.conf", SectionOrSymbol: "location:/", LineStart: 3, LineEnd: 3,
		Severity: "audit_required", Confidence: "high", Capability: crosslang.NginxKeepaliveLinkCapability,
		NginxKeepalive: &crosslang.NginxKeepaliveDeclaration{
			ScopeAnchor:    archfacts.Anchor{File: "nginx.conf", Line: 3, Column: 1},
			UpstreamAnchor: archfacts.Anchor{File: "nginx.conf", Line: 2, Column: 1}, UpstreamName: "api",
			FailureKind: "missing_pool", FailureReason: "upstream has no keepalive pool",
		},
	}
	rows := Signals([]crosslang.HighLevelSignal{signal})
	if len(rows) != 1 || rows[0].Binding == nil || rows[0].Binding.Predicate != "infra.nginx.keepalive_link_broken" ||
		rows[0].EvidenceVersion != "nginx-keepalive-link/1" || rows[0].NginxKeepalive == nil {
		t.Fatalf("Nginx typed contract did not bind: %+v", rows)
	}

	signal = crosslang.HighLevelSignal{
		SignalID: crosslang.SigArchCrossLayerCoupling, Domain: crosslang.DomainArchitecture,
		AdapterKind: "go", File: "internal/orders/domain/service.go", SectionOrSymbol: "import:net/http", LineStart: 2, LineEnd: 2,
		Severity: "audit_required", Confidence: "high", Capability: crosslang.GoDomainInfraDependencyCapability,
		GoArchitectureBoundary: &crosslang.GoArchitectureBoundaryDeclaration{
			ImportAnchor:  archfacts.Anchor{File: "internal/orders/domain/service.go", Line: 2, Column: 8},
			ImportPackage: "net/http", DomainPath: "internal/orders/domain/service.go", DependencyKind: "forbidden_infra_import", Concrete: true,
		},
	}
	rows = Signals([]crosslang.HighLevelSignal{signal})
	if len(rows) != 1 || rows[0].Binding == nil || rows[0].Binding.Predicate != "arch.boundary.dip_concrete_infra_dep" ||
		rows[0].EvidenceVersion != "go-architecture-boundary/1" || rows[0].GoArchitectureBoundary == nil {
		t.Fatalf("Go architecture typed contract did not bind: %+v", rows)
	}

	signal.NginxKeepalive = nil
	signal.GoArchitectureBoundary = nil
	rows = Signals([]crosslang.HighLevelSignal{signal})
	if len(rows) != 1 || rows[0].Binding != nil || rows[0].EvidenceVersion != "" || rows[0].Capability != "" || rows[0].Signal == nil || rows[0].Signal.Capability != "" {
		t.Fatalf("missing architecture evidence must clear typed binding: %+v", rows)
	}
}

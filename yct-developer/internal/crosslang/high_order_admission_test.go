package crosslang

import "testing"

func TestP0HighOrderAdmissionAndDedupRanking(t *testing.T) {
	k8sSigs := AnalyzeInfraFile("deploy.yaml", []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: api
          image: nginx:1.25
          lifecycle:
            preStop:
              exec:
                command: ["sh", "-c", "sleep 45"]
`))
	issues := ProjectHighOrderIssues(k8sSigs)
	foundDrain := false
	for _, iss := range issues {
		if iss.ID == SigNetLBHealthcheckOrDrainRisk && iss.Severity == "block" {
			foundDrain = true
		}
	}
	if !foundDrain {
		t.Fatalf("expected block %s to be admitted into ProjectHighOrderIssues, got %+v", SigNetLBHealthcheckOrDrainRisk, issues)
	}

	goSrc := []byte(`package sample
import (
	"net/http"
	"time"
)
func buildClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        10,
			MaxIdleConnsPerHost: 50,
			TLSHandshakeTimeout: 3 * time.Second,
		},
	}
}
`)
	goSigs := AnalyzeGoFile("sample.go", goSrc)
	hasPoolInversion := false
	for _, s := range goSigs {
		if s.SignalID == SigNetConnPoolOrKeepAliveMissing && s.Capability == "go-http-transport-reuse" && s.GoHTTPTransport != nil {
			hasPoolInversion = true
		}
	}
	if !hasPoolInversion {
		t.Fatalf("expected Go Transport pool inversion to route as go-http-transport-reuse, got %+v", goSigs)
	}

	// Structured witness must outrank generic signal at same (SignalID, Capability, File, Sym, Line),
	// and distinct capabilities must not overwrite one another.
	dedup := DeduplicateSignals([]HighLevelSignal{
		{SignalID: SigNetConnPoolOrKeepAliveMissing, File: "a.go", SectionOrSymbol: "fn", LineStart: 10, Severity: "audit_required", Confidence: "high", Detail: "generic", Capability: "go-db-acquire-wait-unbounded"},
		{SignalID: SigNetConnPoolOrKeepAliveMissing, File: "a.go", SectionOrSymbol: "fn", LineStart: 10, Severity: "audit_required", Confidence: "high", Detail: "structured", Capability: "go-db-acquire-wait-unbounded", GoDBPoolContract: &GoDBPoolContractDeclaration{Operation: "acquire_wait_unbounded"}},
		{SignalID: SigNetConnPoolOrKeepAliveMissing, File: "a.go", SectionOrSymbol: "fn", LineStart: 10, Severity: "audit_required", Confidence: "high", Detail: "other", Capability: "go-db-idle-lifetime-mismatch"},
	})
	if len(dedup) != 2 {
		t.Fatalf("dedup collapsed distinct capabilities or failed to fold matching capability: %+v", dedup)
	}
	if dedup[0].GoDBPoolContract == nil && dedup[1].GoDBPoolContract == nil {
		t.Fatalf("dedup dropped structured witness: %+v", dedup)
	}

	// Empty-capability fallback signal must fold into a non-empty capability sibling at the identical anchor.
	collapsed := DeduplicateSignals([]HighLevelSignal{
		{SignalID: SigNetMissingCircuitOrBackpressure, File: "h.go", SectionOrSymbol: "HandleSync", LineStart: 4, Severity: "audit_required", Confidence: "high", Detail: "generic", Capability: ""},
		{SignalID: SigNetMissingCircuitOrBackpressure, File: "h.go", SectionOrSymbol: "HandleSync", LineStart: 4, Severity: "audit_required", Confidence: "high", Detail: "typed", Capability: "go-downstream-breaker-state", GoCircuitBreaker: &GoCircuitBreakerDeclaration{DownstreamCall: "client.Do"}},
	})
	if len(collapsed) != 1 || collapsed[0].GoCircuitBreaker == nil {
		t.Fatalf("expected empty-capability signal to fold into typed capability sibling, got %+v", collapsed)
	}
}

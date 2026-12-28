package crosslang

import (
	"testing"
)

func TestB8GoTypedContractsAndNearNegatives(t *testing.T) {
	src := []byte(`package sample
import (
    "context"
    "io"
    "net/http"
    "os/exec"
)
func bad(ctx context.Context, r io.Reader) {
    exec.Command("worker")
    io.ReadAll(r)
    http.Get("https://example.test")
    http.NewRequest("GET", "https://example.test", nil)
    http.NewRequestWithContext(context.Background(), "GET", "https://example.test", nil)
}

func good(ctx context.Context, r io.Reader) {
    exec.CommandContext(ctx, "worker")
    io.ReadAll(io.LimitReader(r, 1024))
    http.NewRequestWithContext(ctx, "GET", "https://example.test", nil)
}

`)
	signals := AnalyzeGoFile("sample.go", src)
	want := map[string]bool{
		"go-subprocess-command":      false,
		"go-unbounded-payload-read":  false,
		"go-outbound-deadline":       false,
		"go-detached-caller-context": false,
	}
	for _, sig := range signals {
		if _, ok := want[sig.Capability]; !ok {
			continue
		}
		want[sig.Capability] = true
		if sig.Capability == "go-subprocess-command" && sig.GoSubprocessDeclaration == nil {
			t.Fatalf("subprocess signal lacks typed evidence: %+v", sig)
		}
		if sig.Capability == "go-unbounded-payload-read" && sig.GoPayloadReadDeclaration == nil {
			t.Fatalf("payload signal lacks typed evidence: %+v", sig)
		}
		if (sig.Capability == "go-outbound-deadline" || sig.Capability == "go-detached-caller-context") && sig.GoOutboundDeclaration == nil {
			t.Fatalf("outbound signal lacks typed evidence: %+v", sig)
		}
	}
	for capability, seen := range want {
		if !seen {
			t.Fatalf("missing B8 capability %s in adapter output: %+v", capability, signals)
		}
	}
	for _, sig := range signals {
		if sig.SectionOrSymbol == "good" || sig.Capability == "" {
			continue
		}
		if sig.Capability == "go-detached-caller-context" && sig.GoOutboundDeclaration.ContextSource != "context.Background()" {
			t.Fatalf("unexpected detached context source: %+v", sig.GoOutboundDeclaration)
		}
	}

}

func TestB8GoReadAllContractsAreCallLocal(t *testing.T) {
	src := []byte(`package sample
import "io"
func consume(any) {}
func mixed(r io.Reader) {
    io.ReadAll(io.LimitReader(r, 1024))
    io.ReadAll(r)
    consume(io.ReadAll(r))
}
`)
	var reads []HighLevelSignal
	for _, sig := range AnalyzeGoFile("sample.go", src) {
		if sig.Capability == "go-unbounded-payload-read" {
			reads = append(reads, sig)
		}
	}
	if len(reads) != 2 {
		t.Fatalf("expected one signal for each unbounded io.ReadAll, got %d: %+v", len(reads), reads)
	}
	lines := map[int]bool{6: true, 7: true}
	for _, sig := range reads {
		if !lines[sig.LineStart] || sig.LineEnd != sig.LineStart {
			t.Fatalf("unbounded signal anchored to wrong call: %+v", sig)
		}
	}
	if reads[0].LineStart != 6 || reads[0].GoPayloadReadDeclaration.CallAnchor.Column != 5 ||
		reads[1].LineStart != 7 || reads[1].GoPayloadReadDeclaration.CallAnchor.Column != 13 {
		t.Fatalf("unexpected io.ReadAll anchors: %+v", reads)
	}
}

func TestB8KubernetesIngressAdmissionEvidence(t *testing.T) {
	unsafe := []byte(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public
spec: {}
`)
	safe := []byte(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
spec: {}
`)
	got := AnalyzeInfraFile("ingress.yaml", unsafe)
	var found bool
	for _, sig := range got {
		if sig.Capability == "k8s-ingress-admission" {
			found = true
			if sig.K8sIngressAdmission == nil || sig.K8sIngressAdmission.APIVersion != "networking.k8s.io/v1" ||
				sig.K8sIngressAdmission.Kind != "Ingress" || sig.K8sIngressAdmission.Name != "public" ||
				sig.K8sIngressAdmission.LimitAnnotationCount != 0 {
				t.Fatalf("unexpected ingress evidence: %+v", sig)
			}
		}
	}
	if !found {
		t.Fatalf("missing ingress admission capability: %+v", got)
	}
	for _, sig := range AnalyzeInfraFile("ingress.yaml", safe) {
		if sig.Capability == "k8s-ingress-admission" {
			t.Fatalf("limit annotation should suppress ingress capability: %+v", sig)
		}
	}
	for _, sig := range AnalyzeInfraFile("ingress.yaml", []byte("apiVersion: v1\nkind: Ingress\nmetadata: [\n")) {
		if sig.Capability == "k8s-ingress-admission" {
			t.Fatalf("malformed ingress must not receive structural contract evidence: %+v", sig)
		}
	}
}

func TestB8KubernetesIngressSequenceDoesNotCreateTypedEvidence(t *testing.T) {
	sequence := []byte(`- apiVersion: networking.k8s.io/v1
  kind: Ingress
  metadata:
    name: nested
  spec: {}
`)
	var raw bool
	for _, sig := range AnalyzeInfraFile("ingress.yaml", sequence) {
		if sig.SignalID == SigNetMissingCircuitOrBackpressure {
			raw = true
		}
		if sig.Capability == "k8s-ingress-admission" || sig.K8sIngressAdmission != nil {
			t.Fatalf("non-mapping ingress must not receive typed evidence: %+v", sig)
		}
	}
	if !raw {
		t.Fatalf("sequence ingress must retain legacy raw signal")
	}
}

func TestB8NginxRetryBudgetEvidence(t *testing.T) {
	unsafe := []byte(`http {
  server {
    location /api {
      proxy_pass http://api;
      proxy_next_upstream error timeout;
    }
  }
}`)
	safe := []byte(`http {
  server {
    location /api {
      proxy_pass http://api;
      proxy_next_upstream error timeout;
      proxy_next_upstream_tries 2;
    }
  }
}`)
	got := AnalyzeInfraFile("nginx.conf", unsafe)
	var found bool
	for _, sig := range got {
		if sig.Capability == "nginx-retry-budget" {
			found = true
			if sig.NginxRetryBudget == nil || sig.NginxRetryBudget.Scope != "location:/api" ||
				sig.NginxRetryBudget.TriesPresent || sig.NginxRetryBudget.TimeoutPresent {
				t.Fatalf("unexpected nginx budget evidence: %+v", sig)
			}
		}
	}
	if !found {
		t.Fatalf("missing nginx retry budget capability: %+v", got)
	}
	for _, sig := range AnalyzeInfraFile("nginx.conf", safe) {
		if sig.Capability == "nginx-retry-budget" {
			t.Fatalf("bounded retry should suppress budget capability: %+v", sig)
		}
	}
}

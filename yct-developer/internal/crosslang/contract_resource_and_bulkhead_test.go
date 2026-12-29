package crosslang

import "testing"

func TestB10GoResourceDeclarationBindsOnlyRealOpenCalls(t *testing.T) {
	positive := []byte(`package sample
import "os"
func run() { f, _ := os.Open("x"); _ = f }
`)
	signals := AnalyzeGoFile("resource.go", positive)
	var typed *HighLevelSignal
	for i := range signals {
		if signals[i].SignalID == SigLinuxFDOrResourceLeak && signals[i].Capability == "go-unclosed-handle" {
			typed = &signals[i]
			break
		}
	}
	if typed == nil || typed.GoResource == nil || typed.GoResource.CallKind != "os.Open" || typed.GoResource.CloseGuardObserved {
		t.Fatalf("expected typed resource evidence, got %+v", AnalyzeGoFile("resource.go", positive))
	}

	otherHandleClosed := []byte(`package sample
import "os"
func run() { f, _ := os.Open("x"); c, _ := os.Open("y"); defer c.Close(); _ = f }
`)
	var unclosedF int
	for _, s := range AnalyzeGoFile("resource.go", otherHandleClosed) {
		if s.SignalID == SigLinuxFDOrResourceLeak && s.Capability == "go-unclosed-handle" && s.GoResource != nil {
			unclosedF++
		}
	}
	if unclosedF != 1 {
		t.Fatalf("closing c must not suppress unclosed f: %+v", AnalyzeGoFile("resource.go", otherHandleClosed))
	}

	reassigned := []byte(`package sample
import "os"
func run() { f, _ := os.Open("x"); f, _ = os.Open("y"); defer f.Close() }
`)
	for _, s := range AnalyzeGoFile("resource.go", reassigned) {
		if s.SignalID == SigLinuxFDOrResourceLeak && s.Capability != "" {
			t.Fatalf("same-name reassignment must keep resource evidence raw-only: %+v", s)
		}
	}

	assigned := []byte(`package sample
import "os"
func run(f *os.File) { f, _ = os.Open("x"); defer f.Close() }
`)
	for _, s := range AnalyzeGoFile("resource.go", assigned) {
		if s.SignalID == SigLinuxFDOrResourceLeak && s.Capability != "" {
			t.Fatalf("non-declaration open assignment must keep resource evidence raw-only: %+v", s)
		}
	}

	parameterShortDecl := []byte(`package sample
import "os"
func run(f *os.File) { f, err := os.Open("x"); defer f.Close(); _ = err }
`)
	for _, s := range AnalyzeGoFile("resource.go", parameterShortDecl) {
		if s.SignalID == SigLinuxFDOrResourceLeak && s.Capability != "" {
			t.Fatalf("parameter short declaration must keep resource evidence raw-only: %+v", s)
		}
	}

	for _, kind := range []string{"OpenFile", "Create"} {
		source := []byte("package sample\nimport \"os\"\nfunc run() { f, _ := os." + kind + "(\"x\"); _ = f }\n")
		found := false
		for _, s := range AnalyzeGoFile("resource.go", source) {
			if s.SignalID == SigLinuxFDOrResourceLeak && s.Capability == "go-unclosed-handle" && s.GoResource != nil && s.GoResource.CallKind == "os."+kind {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected typed %s evidence", kind)
		}
	}

	closed := []byte(`package sample
import "os"
func run() { f, _ := os.Open("x"); defer f.Close() }
`)
	for _, s := range AnalyzeGoFile("resource.go", closed) {
		if s.SignalID == SigLinuxFDOrResourceLeak {
			t.Fatalf("closed handle must not report raw resource leak: %+v", s)
		}
	}

	rawOnly := []byte(`package sample
type opener struct{}
func (opener) Open(string) {}
func run() { var os opener; os.Open("x") }
`)
	for _, s := range AnalyzeGoFile("resource.go", rawOnly) {
		if s.SignalID == SigLinuxFDOrResourceLeak && (s.Capability != "" || s.GoResource != nil) {
			t.Fatalf("non-os open must remain raw-only: %+v", s)
		}
	}
}

func TestB10GoHTTPTransportReuseUsesOnlyExactBranches(t *testing.T) {
	positive := []byte(`package sample
import "net/http"
func build() { _ = &http.Transport{DisableKeepAlives: true} }
`)
	signals := AnalyzeGoFile("transport.go", positive)
	var typed *HighLevelSignal
	for i := range signals {
		if signals[i].SignalID == SigNetConnPoolOrKeepAliveMissing && signals[i].Capability == "go-http-transport-reuse" {
			typed = &signals[i]
		}
	}
	if typed == nil || typed.GoHTTPTransport == nil || !typed.GoHTTPTransport.DisableKeepAlives {
		t.Fatalf("expected DisableKeepAlives transport evidence: %+v", signals)
	}

	nearMiss := []byte(`package sample
import "net/http"
func build() { _ = &http.Transport{MaxIdleConnsPerHost: 10} }
`)
	for _, s := range AnalyzeGoFile("transport.go", nearMiss) {
		if s.SignalID == SigNetConnPoolOrKeepAliveMissing && s.Capability == "go-http-transport-reuse" {
			t.Fatalf("partial transport tuning must not bind reuse contract: %+v", s)
		}
	}
}

func TestB10GoDownstreamBulkheadBindsLoopOnly(t *testing.T) {
	positive := []byte(`package sample
import "net/http"
func fanout(urls []string) {
		for _, url := range urls { _, _ = http.Get(url) }
}
`)
	signals := AnalyzeGoFile("bulkhead.go", positive)
	var typed *HighLevelSignal
	for i := range signals {
		if signals[i].SignalID == SigNetMissingCircuitOrBackpressure && signals[i].Capability == "go-downstream-bulkhead" {
			typed = &signals[i]
		}
	}
	if typed == nil || typed.GoDownstreamBulkhead == nil || typed.GoDownstreamBulkhead.LoopKind != "range" || typed.GoDownstreamBulkhead.GuardObserved {
		t.Fatalf("expected loop bulkhead evidence: %+v", signals)
	}

	nameNearMisses := []struct {
		name string
		src  []byte
	}{
		{name: "fakeClient", src: []byte(`package sample
type fakeClient struct{}
func (fakeClient) Do(*Request) {}
type Request struct{}
func fanout(client fakeClient, urls []string) { for _, url := range urls { _ = url; client.Do(nil) } }
`)},
		{name: "httpClient", src: []byte(`package sample
type httpClient struct{}
func (httpClient) Do(*Request) {}
type Request struct{}
func fanout(client httpClient, urls []string) { for _, url := range urls { _ = url; client.Do(nil) } }
`)},
	}
	for _, tc := range nameNearMisses {
		for _, s := range AnalyzeGoFile("bulkhead.go", tc.src) {
			if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
				t.Fatalf("%s receiver name must not create typed bulkhead evidence: %+v", tc.name, s)
			}
		}
	}

	handler := []byte(`package sample
import "net/http"
func handle(httpClient *http.Client, req *http.Request, urls []string) {
		for _, url := range urls { _ = url; _, _ = httpClient.Do(req) }
}
`)
	for _, s := range AnalyzeGoFile("bulkhead.go", handler) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			t.Fatalf("handler/consumer branch must remain raw-only: %+v", s)
		}
	}

	dbNearMiss := []byte(`package sample
type db struct{}
func (db) Do() {}
func fanout(database db, urls []string) {
		for _, url := range urls { _ = url; database.Do() }
}
`)
	for _, s := range AnalyzeGoFile("bulkhead.go", dbNearMiss) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			t.Fatalf("db.Do must remain raw-only: %+v", s)
		}
	}

	otherFunctionGuard := []byte(`package sample
import "net/http"
func guarded(sem chan struct{}) { for range sem { _ = 1 } }
func fanout(urls []string) {
		for _, url := range urls { _, _ = http.Get(url) }
}
`)
	var typedLoop *HighLevelSignal
	otherSignals := AnalyzeGoFile("bulkhead.go", otherFunctionGuard)
	for i := range otherSignals {
		s := otherSignals[i]
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			typedLoop = &s
			break
		}
	}
	if typedLoop == nil {
		t.Fatalf("guard in another function must not suppress current loop: %+v", AnalyzeGoFile("bulkhead.go", otherFunctionGuard))
	}

	currentLoopGuard := []byte(`package sample
import "net/http"
func fanout(httpClient *http.Client, req *http.Request, urls []string, sem chan struct{}) {
		for _, url := range urls { sem <- struct{}{}; _ = url; _, _ = httpClient.Do(req) }
}
`)
	for _, s := range AnalyzeGoFile("bulkhead.go", currentLoopGuard) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			t.Fatalf("current loop guard must suppress bulkhead finding: %+v", s)
		}
	}

	anyNamedChannel := []byte(`package sample
import "net/http"
func fanout(httpClient *http.Client, req *http.Request, urls []string, slots chan struct{}) {
		for _, url := range urls { slots <- struct{}{}; _ = url; _, _ = httpClient.Do(req) }
}
`)
	for _, s := range AnalyzeGoFile("bulkhead.go", anyNamedChannel) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			t.Fatalf("an arbitrary named channel send must suppress loop bulkhead finding: %+v", s)
		}
	}

	errgroupGoWithoutLimit := []byte(`package sample
import (
	"net/http"
	"golang.org/x/sync/errgroup"
)
func fanout(g *errgroup.Group, urls []string) {
		for _, url := range urls { g.Go(func() {}); _, _ = http.Get(url) }
}
`)
	var errgroupFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", errgroupGoWithoutLimit) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure {
			errgroupFinding = true
		}
	}
	if !errgroupFinding {
		t.Fatalf("errgroup.Group.Go without SetLimit must not suppress loop bulkhead finding: %+v", AnalyzeGoFile("bulkhead.go", errgroupGoWithoutLimit))
	}

	currentFunctionOnly := []byte(`package sample
import "net/http"
func guarded(sem chan struct{}) { sem <- struct{}{} }
func handle(httpClient *http.Client, req *http.Request) { _, _ = httpClient.Do(req) }
`)
	var rawHandlerFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", currentFunctionOnly) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" {
			rawHandlerFinding = true
			if s.Capability == "go-downstream-bulkhead" {
				t.Fatalf("guard in another function must not add typed or suppress current handler evidence: %+v", s)
			}
		}
	}
	if !rawHandlerFinding {
		t.Fatalf("handler downstream call must remain reported despite unrelated guard: %+v", AnalyzeGoFile("bulkhead.go", currentFunctionOnly))
	}

	nestedHandlerGuard := []byte(`package sample
import "net/http"
func handle(httpClient *http.Client, req *http.Request, slots chan struct{}) {
		for _, url := range []string{"x"} {
			slots <- struct{}{}
			_ = url
		}
		_, _ = httpClient.Do(req)
}
`)
	var nestedHandlerFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", nestedHandlerGuard) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" {
			nestedHandlerFinding = true
			if s.Capability == "go-downstream-bulkhead" {
				t.Fatalf("nested-loop guard must not suppress direct handler call or create typed evidence: %+v", s)
			}
		}
	}
	if !nestedHandlerFinding {
		t.Fatalf("nested-loop guard must not suppress direct handler call: %+v", AnalyzeGoFile("bulkhead.go", nestedHandlerGuard))
	}

	methodNearMisses := []struct {
		name string
		src  []byte
	}{
		{name: "waitgroup", src: []byte(`package sample
import (
	"net/http"
	"sync"
)
func handle(httpClient *http.Client, req *http.Request) {
	var wg sync.WaitGroup
	wg.Wait()
	_, _ = httpClient.Do(req)
}
`)},
		{name: "arbitrary receiver", src: []byte(`package sample
import "net/http"
type foo struct{}
func (foo) Wait() {}
func handle(httpClient *http.Client, req *http.Request, f foo) {
	f.Wait()
	_, _ = httpClient.Do(req)
}
`)},
	}
	for _, tc := range methodNearMisses {
		var finding bool
		for _, s := range AnalyzeGoFile("bulkhead.go", tc.src) {
			if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" {
				finding = true
			}
		}
		if !finding {
			t.Fatalf("%s must not suppress handler bulkhead finding: %+v", tc.name, AnalyzeGoFile("bulkhead.go", tc.src))
		}
	}

	handlerPseudoGuard := []byte(`package sample
import "net/http"
func handle(httpClient *http.Client, req *http.Request) {
		semaphore := 1
		_ = semaphore
		_, _ = httpClient.Do(req)
}
`)
	var pseudoGuardFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", handlerPseudoGuard) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" {
			pseudoGuardFinding = true
		}
	}
	if !pseudoGuardFinding {
		t.Fatalf("a plain semaphore value must not suppress handler bulkhead finding: %+v", AnalyzeGoFile("bulkhead.go", handlerPseudoGuard))
	}

	handlerUnusedChannelDeclaration := []byte(`package sample
import "net/http"
func handle(client *http.Client, req *http.Request) {
	var unused chan struct{}
	_, _ = client.Do(req)
}
`)
	var unusedChannelFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", handlerUnusedChannelDeclaration) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" {
			unusedChannelFinding = true
			if s.Capability == "go-downstream-bulkhead" {
				t.Fatalf("a ChanType-only declaration must remain raw-only and must not suppress handler finding: %+v", s)
			}
		}
	}
	if !unusedChannelFinding {
		t.Fatalf("an unused channel declaration must not suppress handler bulkhead finding: %+v", AnalyzeGoFile("bulkhead.go", handlerUnusedChannelDeclaration))
	}

	handlerNamedChannel := []byte(`package sample
import "net/http"
func handle(httpClient *http.Client, req *http.Request, slots chan struct{}) {
		slots <- struct{}{}
		_, _ = httpClient.Do(req)
}
`)
	for _, s := range AnalyzeGoFile("bulkhead.go", handlerNamedChannel) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.SectionOrSymbol == "handle" && s.Capability == "go-downstream-bulkhead" {
			t.Fatalf("an arbitrary named channel send must suppress handler bulkhead finding: %+v", s)
		}
	}

	semValue := []byte(`package sample
import "net/http"
func fanout(urls []string, semValue int) {
		for _, url := range urls { _ = semValue; _, _ = http.Get(url) }
}
`)
	var semValueFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", semValue) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure {
			semValueFinding = true
		}
	}
	if !semValueFinding {
		t.Fatalf("semValue must not suppress loop bulkhead finding: %+v", AnalyzeGoFile("bulkhead.go", semValue))
	}

	semValueInLoop := []byte(`package sample
import "net/http"
func fanout(urls []string) {
		for _, url := range urls { sem := 1; _ = sem; _, _ = http.Get(url) }
}
`)
	var semValueInLoopFinding bool
	for _, s := range AnalyzeGoFile("bulkhead.go", semValueInLoop) {
		if s.SignalID == SigNetMissingCircuitOrBackpressure {
			semValueInLoopFinding = true
		}
	}
	if !semValueInLoopFinding {
		t.Fatalf("sem := 1 must not suppress loop bulkhead finding: %+v", AnalyzeGoFile("bulkhead.go", semValueInLoop))
	}

	nestedLoop := []byte(`package sample
import "net/http"
func fanout(urls []string) {
		for i := 0; i < 1; i++ {
			for _, url := range urls { _, _ = http.Get(url) }
		}
}
`)
	var nestedTyped *HighLevelSignal
	nestedSignals := AnalyzeGoFile("bulkhead.go", nestedLoop)
	for i := range nestedSignals {
		s := nestedSignals[i]
		if s.SignalID == SigNetMissingCircuitOrBackpressure && s.Capability == "go-downstream-bulkhead" {
			nestedTyped = &s
			break
		}
	}
	if nestedTyped == nil || nestedTyped.GoDownstreamBulkhead == nil || nestedTyped.GoDownstreamBulkhead.LoopAnchor.Line != 5 || nestedTyped.GoDownstreamBulkhead.DownstreamCallAnchor.Line != 5 {
		t.Fatalf("nested loop must anchor the inner loop call, not the outer loop: %+v", AnalyzeGoFile("bulkhead.go", nestedLoop))
	}
}

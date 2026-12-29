package crosslang

import "testing"

func signalWithCapability(signals []HighLevelSignal, id, capability string) *HighLevelSignal {
	for i := range signals {
		if signals[i].SignalID == id && signals[i].Capability == capability {
			return &signals[i]
		}
	}
	return nil
}

func TestB9KubernetesTypedContractsRequireStructuredMappings(t *testing.T) {
	workload := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
        - name: sidecar
`)
	s := AnalyzeInfraFile("deploy.yaml", workload)
	limits := signalWithCapability(s, SigLinuxContainerCgroupOOM, "k8s-resource-limits")
	if limits == nil || limits.K8sResourceLimits == nil || len(limits.K8sResourceLimits.Containers) != 2 || limits.K8sResourceLimits.Containers[0].CPULimit || limits.K8sResourceLimits.Containers[1].MemoryLimit {
		t.Fatalf("missing resource-limit evidence: %+v", s)
	}
	mixedLimits := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: mixed
spec:
  template:
    spec:
      containers:
        - name: bounded
          resources:
            limits:
              cpu: 500m
              memory: 256Mi
        - name: unbounded
          resources:
            limits:
              cpu: 500m
`)
	mixedSignal := signalWithCapability(AnalyzeInfraFile("deploy.yaml", mixedLimits), SigLinuxContainerCgroupOOM, "k8s-resource-limits")
	if mixedSignal == nil || mixedSignal.K8sResourceLimits == nil || len(mixedSignal.K8sResourceLimits.Containers) != 2 || !mixedSignal.K8sResourceLimits.Containers[0].CPULimit || !mixedSignal.K8sResourceLimits.Containers[0].MemoryLimit || mixedSignal.K8sResourceLimits.Containers[1].MemoryLimit {
		t.Fatalf("mixed resource-limit evidence must identify the missing container budget: %+v", mixedSignal)
	}
	malformed := []byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec: *pod
`)
	for name, src := range map[string][]byte{
		"malformed": malformed,
		"sequence": []byte(`- apiVersion: apps/v1
  kind: Deployment
  metadata: {name: api}
  spec: "limits: cpu: memory:"
`),
		"comment": []byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec: *pod # limits: cpu: memory:
`),
		"string": []byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: api}
spec: "limits: cpu: memory:"
`),
	} {
		signals := AnalyzeInfraFile("deploy.yaml", src)
		var raw int
		for _, signal := range signals {
			if signal.SignalID == SigLinuxContainerCgroupOOM {
				raw++
				if signal.Capability != "" || signal.K8sResourceLimits != nil {
					t.Fatalf("%s workload must keep raw-only resource-limit signal: %+v", name, signal)
				}
			}
		}
		if raw != 1 {
			t.Fatalf("%s workload must retain one raw resource-limit signal: %+v", name, signals)
		}
	}
	complete := []byte(`apiVersion: apps/v1
kind: Deployment
metadata: {name: complete}
spec: {template: {spec: {containers: [{name: api, resources: {limits: {cpu: 500m, memory: 256Mi}}}]}}}
`)
	for _, signal := range AnalyzeInfraFile("deploy.yaml", complete) {
		if signal.SignalID == SigLinuxContainerCgroupOOM {
			t.Fatalf("complete container limits must not report a signal: %+v", signal)
		}
	}
	rule := []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: api
spec: {}
`)
	if got := signalWithCapability(AnalyzeInfraFile("rule.yaml", rule), SigNetMissingCircuitOrBackpressure, "k8s-outlier-policy"); got == nil || got.K8sOutlierPolicy == nil || got.K8sOutlierPolicy.OutlierDetection || got.K8sOutlierPolicy.ConnectionPool {
		t.Fatalf("missing DestinationRule evidence: %+v", got)
	}
	nearMisses := map[string][]byte{
		"ordinary": []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: api
spec:
  trafficPolicy:
    outlierDetection:
      consecutive5xxErrors: 5
    connectionPool:
      http:
        http1MaxPendingRequests: 10
`),
		"flow": []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata: {name: api}
spec: {trafficPolicy: {outlierDetection: {consecutive5xxErrors: 5}, connectionPool: {http: {http1MaxPendingRequests: 10}}}}
`),
		"flow-one-line": []byte(`{apiVersion: networking.istio.io/v1beta1, kind: DestinationRule, metadata: {name: flow-complete}, spec: {trafficPolicy: {outlierDetection: {consecutive5xxErrors: 5}, connectionPool: {http: {http1MaxPendingRequests: 10}}}}}`),
		"quoted": []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: api
spec:
  trafficPolicy:
    "outlierDetection": {consecutive5xxErrors: 5}
    'connectionPool': {http: {http1MaxPendingRequests: 10}}
`),
		"flow-missing": []byte(`{apiVersion: networking.istio.io/v1beta1, kind: DestinationRule, metadata: {name: flow-missing}, spec: {}}`),
	}
	for name, src := range nearMisses {
		if name == "flow-missing" {
			got := signalWithCapability(AnalyzeInfraFile("rule.yaml", src), SigNetMissingCircuitOrBackpressure, "k8s-outlier-policy")
			if got == nil || got.K8sOutlierPolicy == nil || got.K8sOutlierPolicy.Name != "flow-missing" || got.K8sOutlierPolicy.DeclarationAnchor.Line != 1 {
				t.Fatalf("flow-style missing DestinationRule must expose structured raw+typed evidence: %+v", got)
			}
			continue
		}
		if got := signalWithCapability(AnalyzeInfraFile("rule.yaml", src), SigNetMissingCircuitOrBackpressure, "k8s-outlier-policy"); got != nil {
			t.Fatalf("%s DestinationRule with structured policy must not bind missing-policy capability: %+v", name, got)
		}
	}
	scalarTrafficPolicy := []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: scalar
spec:
  trafficPolicy: "outlierDetection: connectionPool:"
`)
	var scalarSignal *HighLevelSignal
	scalarSignals := AnalyzeInfraFile("rule.yaml", scalarTrafficPolicy)
	for i := range scalarSignals {
		candidate := scalarSignals[i]
		if candidate.SignalID == SigNetMissingCircuitOrBackpressure {
			scalarSignal = &candidate
			break
		}
	}
	if scalarSignal == nil || scalarSignal.Capability != "" || scalarSignal.K8sOutlierPolicy != nil {
		t.Fatalf("scalar DestinationRule trafficPolicy must keep legacy raw signal only: %+v", scalarSignal)
	}
	malformedChildFields := map[string][]byte{
		"outlier-string": []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata: {name: malformed-outlier}
spec: {trafficPolicy: {outlierDetection: invalid}}`),
		"connection-pool-sequence": []byte(`apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata: {name: malformed-pool}
spec: {trafficPolicy: {connectionPool: [invalid]}}`),
	}
	for name, src := range malformedChildFields {
		signals := AnalyzeInfraFile("rule.yaml", src)
		var raw int
		for _, signal := range signals {
			if signal.SignalID != SigNetMissingCircuitOrBackpressure {
				continue
			}
			raw++
			if signal.Capability != "" || signal.K8sOutlierPolicy != nil {
				t.Fatalf("%s malformed DestinationRule child must keep raw-only evidence: %+v", name, signal)
			}
		}
		if raw != 1 {
			t.Fatalf("%s malformed DestinationRule child must retain one raw signal: %+v", name, signals)
		}
	}
}

func TestB9GoTypedContractsKeepBranchSpecificEvidence(t *testing.T) {
	src := []byte(`package sample
import ("net/http"; "time"; "encoding/json"; "sync")
func retry() { for { _, _ = http.Get("http://example"); time.Sleep(time.Second) } }
func spawn(xs []int) { for range xs { go func() {}() } }
func worker() { go func() { for { time.Sleep(time.Second) } }() }
func locked(mu *sync.Mutex, v any) { mu.Lock(); _, _ = json.Marshal(v); mu.Unlock() }
`)
	s := AnalyzeGoFile("sample.go", src)
	if got := signalWithCapability(s, SigNetRetryStormOrNoBackoff, "go-retry-backoff"); got == nil || got.GoRetryBackoff == nil || got.GoRetryBackoff.BlockingCallAnchor.Line == 0 {
		t.Fatalf("missing retry evidence: %+v", s)
	}
	if got := signalWithCapability(s, SigConcUnboundedQueueOrTasks, GoDirectLoopSpawnCapability); got == nil || got.GoLoopSpawn == nil || got.GoLoopSpawn.BoundGuardObserved {
		t.Fatalf("missing direct loop-spawn evidence: %+v", s)
	}
	if got := signalWithCapability(s, SigConcTaskLeakOrNoCancel, "go-background-loop-no-cancel"); got == nil || got.GoTaskLifecycle == nil || got.GoTaskLifecycle.CancellationExitObserved {
		t.Fatalf("missing task lifecycle evidence: %+v", s)
	}
	if got := signalWithCapability(s, SigConcIOUnderLock, "go-heavy-work-under-lock"); got == nil || got.GoHeavyWork == nil || got.GoHeavyWork.HeldLockName != "mu" {
		t.Fatalf("missing heavy-work evidence: %+v", s)
	}
	blocking := AnalyzeGoFile("sample.go", []byte(`package sample
import ("net/http"; "sync")
func locked(mu *sync.Mutex) { mu.Lock(); _, _ = http.Get("http://example"); mu.Unlock() }
`))
	if got := signalWithCapability(blocking, SigConcIOUnderLock, "go-heavy-work-under-lock"); got != nil {
		t.Fatalf("blocking I/O must not bind heavy-work predicate: %+v", got)
	}
	mixed := []byte(`package sample
func mixed(xs []int) {
	for range xs {
		sem := make(chan struct{}, 2)
		sem <- struct{}{}
		go func() { _ = "worker" }()
	}
	for range xs {
		group.SetLimit(2)
		go func() {}()
	}
	for range xs {
		go func() {}()
	}
	}
`)

	mixedSignals := AnalyzeGoFile("mixed.go", mixed)
	var directLoopEvidence []*HighLevelSignal
	for i := range mixedSignals {
		if mixedSignals[i].SignalID == SigConcUnboundedQueueOrTasks && mixedSignals[i].Capability == GoDirectLoopSpawnCapability {
			directLoopEvidence = append(directLoopEvidence, &mixedSignals[i])
		}
	}
	if len(directLoopEvidence) != 1 || directLoopEvidence[0].GoLoopSpawn == nil {
		t.Fatalf("only the unbounded loop should receive direct-loop typed evidence: %+v", mixedSignals)
	}
	if directLoopEvidence[0].GoLoopSpawn.BoundGuardObserved {
		t.Fatalf("unbounded loop must not report an observed bound: %+v", directLoopEvidence[0])
	}
	nestedGuards := []byte(`package sample
func nestedGuards(xs []int) {
	for range xs {
		go func() {}()
		for range xs {
			group.SetLimit(2)
			go func() {}()
		}
		go func() {
			worker := "worker"
			_ = worker
		}()
	}
}
`)
	nestedSignals := AnalyzeGoFile("nested.go", nestedGuards)
	if got := signalWithCapability(nestedSignals, SigConcUnboundedQueueOrTasks, GoDirectLoopSpawnCapability); got == nil || got.GoLoopSpawn == nil {
		t.Fatalf("nested loop or closure guards must not screen outer direct spawn: %+v", nestedSignals)
	}
	legal := []byte(`package sample
import ("context"; "math/rand"; "net/http"; "time")
func jitteredRetry(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil { return err }
	delay := 100 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := client.Do(req); err == nil { return nil }
		jitter := time.Duration(rand.Int63n(int64(delay)))
		select {
		case <-ctx.Done(): return ctx.Err()
		case <-time.After(delay + jitter):
		}
		delay *= 2
	}
	return nil
}
func background(ctx context.Context, stop <-chan struct{}) {
	go func() {
		for {
			select {
			case <-ctx.Done(): return
			case <-stop: return
			default:
			}
		}
	}()
}
`)
	legalSignals := AnalyzeGoFile("legal.go", legal)
	if got := signalWithCapability(legalSignals, SigNetRetryStormOrNoBackoff, "go-retry-backoff"); got != nil {
		t.Fatalf("cancellable jittered retry must not bind retry evidence: %+v", got)
	}
	if got := signalWithCapability(legalSignals, SigConcTaskLeakOrNoCancel, "go-background-loop-no-cancel"); got != nil {
		t.Fatalf("background loop with ctx.Done/stop channel must not bind lifecycle evidence: %+v", got)
	}
}
func TestB9GoLoopScopeDoesNotInheritNestedGuards(t *testing.T) {
	src := []byte(`package sample
func nested(xs []int) {
	for range xs {
		go func() { sem := make(chan struct{}); _ = sem }()
		for range xs {
			group.SetLimit(2)
			go func() {}()
		}
		for range xs {
			worker := make(chan struct{})
			_ = worker
			go func() {}()
		}
	}
}
`)
	signals := AnalyzeGoFile("nested.go", src)
	var direct []*HighLevelSignal
	for i := range signals {
		if signals[i].SignalID != SigConcUnboundedQueueOrTasks || signals[i].Capability != GoDirectLoopSpawnCapability {
			continue
		}
		direct = append(direct, &signals[i])
	}
	if len(direct) != 1 || direct[0].Capability != GoDirectLoopSpawnCapability {
		t.Fatalf("only the outer direct spawn should produce one raw signal with typed evidence: direct=%d signals=%+v", len(direct), signals)
	}
	if direct[0].LineStart != 4 || direct[0].GoLoopSpawn == nil || direct[0].GoLoopSpawn.LoopAnchor.Line != 3 || direct[0].GoLoopSpawn.GoroutineSpawnAnchor.Line != 4 {
		t.Fatalf("outer direct spawn anchors are wrong: signal=%+v", direct[0])
	}
}

func TestB9GoLoopSpawnEvidenceCoversNestedDirectBlocks(t *testing.T) {
	src := []byte(`package sample
func nestedBlocks(xs []int, value int) {
	for range xs {
		if value > 0 {
			go func() {}()
		}
		switch value {
		case 1:
			go func() {}()
		}
	}
}
`)
	var typed []*HighLevelSignal
	signals := AnalyzeGoFile("nested_blocks.go", src)
	for i := range signals {
		if signals[i].SignalID == SigConcUnboundedQueueOrTasks && signals[i].Capability == GoDirectLoopSpawnCapability {
			typed = append(typed, &signals[i])
		}
	}
	if len(typed) != 2 {
		t.Fatalf("if and switch direct loop spawns must both receive typed evidence: %+v", typed)
	}
	wantSpawnLines := []int{5, 9}
	for i, signal := range typed {
		if signal.GoLoopSpawn == nil || signal.GoLoopSpawn.LoopKind != "range" || signal.GoLoopSpawn.LoopAnchor.Line != 3 || signal.GoLoopSpawn.GoroutineSpawnAnchor.File != "nested_blocks.go" || signal.GoLoopSpawn.GoroutineSpawnAnchor.Line != wantSpawnLines[i] {
			t.Fatalf("nested direct loop spawn evidence has wrong anchors: %+v", signal)
		}
	}
}

func TestB9GoLoopGuardRequiresASTEvidence(t *testing.T) {
	src := []byte(`package sample
// semaphore worker chan struct{} SetLimit(2)
func names(xs []int) {
	workerName := "worker"
	_ = workerName
	for range xs {
		go func() { _ = "semaphore worker chan struct{} SetLimit(2)" }()
	}
}
func realSetLimit(xs []int) {
	for range xs {
		group.SetLimit(2)
		go func() {}()
	}
}
func realChan(xs []int) {
	for range xs {
		sem := make(chan struct{}, 2)
		sem <- struct{}{}
		go func() {}()
	}
}
`)
	signals := AnalyzeGoFile("guards.go", src)
	var namesRaw, realRaw int
	for _, signal := range signals {
		if signal.SignalID != SigConcUnboundedQueueOrTasks || signal.Capability != GoDirectLoopSpawnCapability {
			continue
		}
		if signal.SectionOrSymbol == "names" {
			namesRaw++
		} else {
			realRaw++
		}
	}
	if namesRaw != 1 || realRaw != 0 {
		t.Fatalf("only exact AST guards should suppress loop signals: namesRaw=%d realRaw=%d signals=%+v", namesRaw, realRaw, signals)
	}
}

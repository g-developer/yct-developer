package crosslang

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func hasSignal(signals []HighLevelSignal, sigID string) bool {
	for _, s := range signals {
		if s.SignalID == sigID {
			return true
		}
	}
	return false
}

func countSignal(signals []HighLevelSignal, sigID string) int {
	n := 0
	for _, s := range signals {
		if s.SignalID == sigID {
			n++
		}
	}
	return n
}

func TestGoKnownLengthPreallocPaired(t *testing.T) {
	bad := []byte(`package sample

func mapItems(items []string) []int {
	var out []int
	for _, it := range items {
		out = append(out, len(it))
	}
	return out
}

func indexItems(items []string) map[string]int {
	idx := make(map[string]int)
	for i := 0; i < len(items); i++ {
		idx[items[i]] = i
	}
	return idx
}
`)
	badSigs := AnalyzeFile("prealloc_bad.go", bad)
	checkSignalSymbols(t, badSigs, SigAlgoRepeatedAllocInHotLoop, "mapItems", "indexItems")

	good := []byte(`package sample

func preallocatedSlice(items []string) []int {
	out := make([]int, 0, len(items))
	for _, it := range items {
		out = append(out, len(it))
	}
	return out
}

func preallocatedMap(items []string) map[string]int {
	idx := make(map[string]int, len(items))
	for i := 0; i < len(items); i++ {
		idx[items[i]] = i
	}
	return idx
}

func sparseFilter(items []string) []string {
	var out []string
	for _, it := range items {
		if len(it) > 3 {
			out = append(out, it)
		}
	}
	return out
}

func earlyContinueAndBreak(items []string) []string {
	out := []string{}
	for _, it := range items {
		if it == "" {
			continue
		}
		if it == "STOP" {
			break
		}
		out = append(out, it)
	}
	return out
}
`)
	goodSigs := AnalyzeFile("prealloc_good.go", good)
	if countSignal(goodSigs, SigAlgoRepeatedAllocInHotLoop) != 0 {
		t.Fatalf("expected 0 prealloc false positives, got %+v", goodSigs)
	}
}

func TestGoConnPoolAndTimeoutInversionPaired(t *testing.T) {
	bad := []byte(`package netpool

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"time"
)

func badSQLOpen() {
	db, _ := sql.Open("pgx", "dsn")
	_ = db
}

func badSQLInversion(db *sql.DB) {
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(20)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(10 * time.Minute)
}

func badPgx(ctx context.Context) {
	_, _ = pgxpool.New(ctx, "dsn")
}

func badPgxInversion(ctx context.Context) {
	cfg, _ := pgxpool.ParseConfig("dsn")
	cfg.MaxConns = 10
	cfg.MinConns = 16
	cfg.MaxConnLifetime = 5 * time.Minute
	cfg.MaxConnIdleTime = 15 * time.Minute
}

func badRedis() {
	_ = redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
}

func badRedisInversion() {
	_ = redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:6379",
		PoolSize:     8,
		MinIdleConns: 16,
		DialTimeout:  time.Second,
	})
}

func badHTTPTransportPool() {
	_ = &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{},
	}
}

func badHTTPTimeoutInversion() {
	_ = &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 4 * time.Second,
			MaxIdleConnsPerHost:   20,
			MaxConnsPerHost:       50,
			IdleConnTimeout:       60 * time.Second,
		},
	}
}
`)
	badSigs := AnalyzeFile("pools_bad.go", bad)
	checkSignalSymbols(t, badSigs, SigNetConnPoolOrKeepAliveMissing,
		"badSQLOpen", "badSQLInversion", "badPgx", "badPgxInversion",
		"badRedis", "badRedisInversion", "badHTTPTransportPool", "badHTTPTimeoutInversion")

	good := []byte(`package netpool

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"time"
)

func goodSQL() {
	db, _ := sql.Open("pgx", "dsn")
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
}

func goodPgx(ctx context.Context) {
	cfg, _ := pgxpool.ParseConfig("dsn")
	cfg.MaxConns = 25
	cfg.MinConns = 5
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	_, _ = pgxpool.NewWithConfig(ctx, cfg)
}

func goodRedis() {
	_ = redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:6379",
		PoolSize:     32,
		MinIdleConns: 8,
		DialTimeout:  time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
}

func goodHTTP() {
	_ = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			TLSHandshakeTimeout:   2 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   20,
			MaxConnsPerHost:       50,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}
`)
	goodSigs := AnalyzeFile("pools_good.go", good)
	if countSignal(goodSigs, SigNetConnPoolOrKeepAliveMissing) != 0 || countSignal(goodSigs, SigNetMissingTimeout) != 0 {
		t.Fatalf("expected 0 pool/timeout false positives on tuned pools, got %+v", goodSigs)
	}
}

func TestGoHotLoopAllocsAndContainerDegradePaired(t *testing.T) {
	bad := []byte(`package hot

import (
	"bytes"
	"encoding/json"
	"fmt"
)

func allocInLoop(rows []string) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		var buf bytes.Buffer
		buf.WriteString(fmt.Sprintf("k:%s", r))
		raw, _ := json.Marshal(r)
		out = append(out, buf.String()+string(raw))
	}
	return out
}

func headShiftQueue(q []int) int {
	sum := 0
	for len(q) > 0 {
		sum += q[0]
		q = q[1:]
	}
	return sum
}
`)
	badSigs := AnalyzeFile("hot_bad.go", bad)
	if countSignal(badSigs, SigAlgoRepeatedAllocInHotLoop) < 3 {
		t.Fatalf("expected buffer + fmt.Sprintf + json.Marshal hot-loop signals, got %+v", badSigs)
	}
	checkSignalSymbols(t, badSigs, SigAlgoLargeContainerDegrade, "headShiftQueue")

	good := []byte(`package hot

import (
	"bytes"
	"fmt"
	"strconv"
)

func reusedBuffer(rows []int) ([]string, error) {
	out := make([]string, 0, len(rows))
	var buf bytes.Buffer
	for _, r := range rows {
		if r < 0 {
			return nil, fmt.Errorf("negative %d", r)
		}
		buf.Reset()
		buf.WriteString("k:")
		buf.WriteString(strconv.Itoa(r))
		out = append(out, buf.String())
	}
	return out, nil
}

func cursorQueue(q []int) int {
	sum := 0
	for i := 0; i < len(q); i++ {
		sum += q[i]
	}
	return sum
}
`)
	goodSigs := AnalyzeFile("hot_good.go", good)
	if len(goodSigs) != 0 {
		t.Fatalf("expected 0 signals on optimized loop, got %+v", goodSigs)
	}
}

func TestCircuitBreakerAndBackpressureAllAdaptersPaired(t *testing.T) {
	// 1. Go
	goBad := []byte(`package svc
import "net/http"
func HandleBatch(w http.ResponseWriter, r *http.Request, client *http.Client, reqs []*http.Request) {
	for _, req := range reqs {
		client.Do(req)
	}
}
`)
	goGood := []byte(`package svc
import "net/http"
func HandleBatch(w http.ResponseWriter, r *http.Request, client *http.Client, breaker *gobreaker.CircuitBreaker, reqs []*http.Request) {
	for _, req := range reqs {
		_, _ = breaker.Execute(func() (any, error) { return client.Do(req) })
	}
}
`)
	checkSignalSymbols(t, AnalyzeFile("handler_bad.go", goBad), SigNetMissingCircuitOrBackpressure, "HandleBatch")
	if hasSignal(AnalyzeFile("handler_good.go", goGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected Go circuit-breaker FP")
	}

	// 2. Java
	javaBad := []byte(`class Controller {
	@GetMapping("/sync")
	public String syncAll(List<String> urls) {
		for (String u : urls) {
			restTemplate.getForObject(u, String.class);
		}
		return "ok";
	}
}`)
	javaGood := []byte(`class Controller {
	@CircuitBreaker(name = "downstream")
	@GetMapping("/sync")
	public String syncAll(List<String> urls) {
		for (String u : urls) {
			restTemplate.getForObject(u, String.class);
		}
		return "ok";
	}
}`)
	checkSignalSymbols(t, AnalyzeFile("Controller.java", javaBad), SigNetMissingCircuitOrBackpressure, "syncAll")
	if hasSignal(AnalyzeFile("ControllerGood.java", javaGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected Java circuit-breaker FP")
	}

	// 3. Python
	pyBad := []byte(`@app.get("/fanout")
def handle_fanout(urls):
    out = []
    for u in urls:
        out.append(httpx.get(u, timeout=2.0).text)
    return out
`)
	pyGood := []byte(`@app.get("/fanout")
async def handle_fanout(urls):
    sem = asyncio.Semaphore(8)
    async with sem:
        return [httpx.get(u, timeout=2.0).text for u in urls]
`)
	checkSignalSymbols(t, AnalyzeFile("routes.py", pyBad), SigNetMissingCircuitOrBackpressure, "handle_fanout")
	if hasSignal(AnalyzeFile("routes_good.py", pyGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected Python circuit-breaker FP")
	}

	// 4. TypeScript
	tsBad := []byte(`export async function handleFanout(urls: string[]) {
  for (const url of urls) {
    await fetch(url, { signal: AbortSignal.timeout(2000) });
  }
}
`)
	tsGood := []byte(`export async function handleFanout(urls: string[], limiter: ReturnType<typeof pLimit>) {
  for (const url of urls) {
    await limiter(() => fetch(url, { signal: AbortSignal.timeout(2000) }));
  }
}
`)
	checkSignalSymbols(t, AnalyzeFile("fanout.ts", tsBad), SigNetMissingCircuitOrBackpressure, "handleFanout")
	if hasSignal(AnalyzeFile("fanout_good.ts", tsGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected TS circuit-breaker FP")
	}

	// 5. Infra (Nginx, Kubernetes Ingress/DestinationRule, Compose restart_policy)
	nginxBad := []byte(`events {}
http {
  upstream backend {
    server 10.0.0.1:8080 max_fails=3 fail_timeout=10s;
    keepalive 32;
  }
}
`)
	nginxGood := []byte(`events {}
http {
  upstream backend {
    server 10.0.0.1:8080 max_fails=3 fail_timeout=10s max_conns=64;
    keepalive 32;
  }
}
`)
	if !hasSignal(AnalyzeFile("nginx.conf", nginxBad), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("expected nginx backpressure signal")
	}
	if hasSignal(AnalyzeFile("nginx.conf", nginxGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected nginx backpressure FP")
	}

	k8sBad := []byte(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-gw
spec:
  rules: []
`)
	k8sGood := []byte(`apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-gw
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "50"
spec:
  rules: []
`)
	if !hasSignal(AnalyzeFile("ingress.yaml", k8sBad), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("expected k8s Ingress backpressure signal")
	}
	if hasSignal(AnalyzeFile("ingress.yaml", k8sGood), SigNetMissingCircuitOrBackpressure) {
		t.Fatalf("unexpected k8s Ingress backpressure FP")
	}
}

func TestRetryStormAndCtxPropagationCrossLangPaired(t *testing.T) {
	// Go: fixed constant wait & deterministic backoff without jitter + NewRequest / context.Background() ctx drop
	goBad := []byte(`package retry
import (
	"context"
	"net/http"
	"time"
)
func fixedRetry(ctx context.Context, client *http.Client, req *http.Request) {
	for retry := 0; retry < 3; retry++ {
		if _, err := client.Do(req); err == nil { return }
		select {
		case <-ctx.Done(): return
		case <-time.After(time.Second):
		}
	}
}
func detBackoffNoJitter(ctx context.Context, client *http.Client, req *http.Request) {
	delay := 100 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := client.Do(req); err == nil { return }
		delay *= 2
		select {
		case <-ctx.Done(): return
		case <-time.After(delay):
		}
	}
}
func dropContext(ctx context.Context, client *http.Client, db *sqlDB) {
	req, _ := http.NewRequest("GET", "https://example.invalid", nil)
	_, _ = client.Do(req)
	_, _ = db.QueryContext(context.Background(), "SELECT 1")
}
`)
	badSigs := AnalyzeFile("retry_bad.go", goBad)
	checkSignalSymbols(t, badSigs, SigNetRetryStormOrNoBackoff, "fixedRetry", "detBackoffNoJitter")
	if countSignal(badSigs, SigNetMissingTimeout) != 2 {
		t.Fatalf("expected 2 ctx propagation signals (NewRequest + context.Background), got %+v", badSigs)
	}

	goGood := []byte(`package retry
import (
	"context"
	"math/rand"
	"net/http"
	"time"
)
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
`)
	for _, signal := range AnalyzeFile("retry_good.go", goGood) {
		if signal.SignalID == SigNetRetryStormOrNoBackoff || signal.SignalID == SigNetMissingTimeout {
			t.Fatalf("unexpected retry/timeout signal on jittered retry with ctx propagation: %+v", signal)
		}
	}

	// Java retry & HttpRequest timeout
	javaBad := []byte(`class RetryClient {
	public void fetchNoJitter(HttpClient client, HttpRequest req) throws Exception {
		HttpRequest built = HttpRequest.newBuilder().uri(uri).build();
		long delay = 100;
		for (int attempt = 0; attempt < 3; attempt++) {
			client.send(built, handler);
			delay *= 2;
			Thread.sleep(delay);
		}
	}
}`)
	javaGood := []byte(`class RetryClient {
	public void fetchWithJitter(HttpClient client, URI uri) throws Exception {
		HttpRequest built = HttpRequest.newBuilder().uri(uri).timeout(Duration.ofSeconds(3)).build();
		long delay = 100;
		for (int attempt = 0; attempt < 3; attempt++) {
			client.send(built, handler);
			long jitter = ThreadLocalRandom.current().nextLong(delay);
			Thread.sleep(delay + jitter);
			delay *= 2;
		}
	}
}`)
	jBad := AnalyzeFile("RetryClient.java", javaBad)
	if !hasSignal(jBad, SigNetRetryStormOrNoBackoff) || !hasSignal(jBad, SigNetMissingTimeout) {
		t.Fatalf("expected Java retry & missing HttpRequest timeout signals, got %+v", jBad)
	}
	if jGood := AnalyzeFile("RetryClientGood.java", javaGood); hasSignal(jGood, SigNetRetryStormOrNoBackoff) || hasSignal(jGood, SigNetMissingTimeout) {
		t.Fatalf("unexpected Java retry/timeout FP: %+v", jGood)
	}

	// Python retry without jitter vs with random jitter
	pyBad := []byte(`def retry_fetch(url):
    for attempt in range(4):
        resp = httpx.get(url, timeout=2.0)
        if resp.status_code == 200:
            return resp
        time.sleep(2 ** attempt)
`)
	pyGood := []byte(`def retry_fetch(url):
    for attempt in range(4):
        resp = httpx.get(url, timeout=2.0)
        if resp.status_code == 200:
            return resp
        time.sleep((2 ** attempt) + random.uniform(0, 0.5))
`)
	checkSignalSymbols(t, AnalyzeFile("retry_py.py", pyBad), SigNetRetryStormOrNoBackoff, "retry_fetch")
	if hasSignal(AnalyzeFile("retry_py_good.py", pyGood), SigNetRetryStormOrNoBackoff) {
		t.Fatalf("unexpected Python jittered retry FP")
	}

	// TS retry without jitter + dropped AbortSignal param
	tsBad := []byte(`export async function fetchWithRetry(url: string, signal: AbortSignal) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch(url);
    if (res.ok) return res;
    await new Promise((r) => setTimeout(r, 1000));
  }
}
`)
	tsGood := []byte(`export async function fetchWithRetry(url: string, signal: AbortSignal) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch(url, { signal });
    if (res.ok) return res;
    const wait = (1 << attempt) * 100 + Math.random() * 50;
    await new Promise((r) => setTimeout(r, wait));
  }
}
`)
	tBad := AnalyzeFile("retry.ts", tsBad)
	if !hasSignal(tBad, SigNetRetryStormOrNoBackoff) || !hasSignal(tBad, SigNetMissingTimeout) {
		t.Fatalf("expected TS retry & dropped AbortSignal signals, got %+v", tBad)
	}
	if tGood := AnalyzeFile("retry_good.ts", tsGood); hasSignal(tGood, SigNetRetryStormOrNoBackoff) || hasSignal(tGood, SigNetMissingTimeout) {
		t.Fatalf("unexpected TS retry/signal FP: %+v", tGood)
	}
}

func TestInfraHealthcheckAndDrainLinkagePaired(t *testing.T) {
	// Nginx: max_fails=0 + broken keepalive linkage + unbounded proxy_next_upstream + worker_shutdown_timeout 0
	nginxBad := []byte(`worker_shutdown_timeout 0;
events {}
http {
  upstream api {
    server 10.0.0.1:8080 max_fails=0 max_conns=64;
    keepalive 32;
  }
  server {
    location /api/ {
      proxy_connect_timeout 1s;
      proxy_read_timeout 2s;
      proxy_http_version 1.0;
      proxy_set_header Connection close;
      proxy_next_upstream error timeout;
      proxy_pass http://api;
    }
  }
}
`)
	nBad := AnalyzeFile("nginx.conf", nginxBad)
	if !hasSignal(nBad, SigNetLBHealthcheckOrDrainRisk) || !hasSignal(nBad, SigNetConnPoolOrKeepAliveMissing) || !hasSignal(nBad, SigNetRetryStormOrNoBackoff) {
		t.Fatalf("expected nginx drain/keepalive/retry linkage signals, got %+v", nBad)
	}
	nginxGood := []byte(`worker_shutdown_timeout 30s;
events {}
http {
  upstream api {
    server 10.0.0.1:8080 max_fails=3 fail_timeout=10s max_conns=64;
    keepalive 32;
  }
  server {
    location /api/ {
      proxy_connect_timeout 1s;
      proxy_read_timeout 2s;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_next_upstream error timeout;
      proxy_next_upstream_tries 2;
      proxy_next_upstream_timeout 3s;
      proxy_pass http://api;
    }
  }
}
`)
	if nGood := AnalyzeFile("nginx.conf", nginxGood); len(nGood) != 0 {
		t.Fatalf("expected 0 signals on clean nginx config, got %+v", nGood)
	}

	// K8s: Deployment missing preStop/grace + drain budget inversion (preStop sleep 45 >= grace 30)
	k8sBad := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 30
      containers:
        - name: api
          image: example/api:1.2.3
          ports:
            - containerPort: 8080
          resources:
            limits:
              memory: 256Mi
              cpu: 500m
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
          lifecycle:
            preStop:
              exec:
                command: ["sh", "-c", "sleep 45"]
`)
	k8sGood := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      terminationGracePeriodSeconds: 45
      containers:
        - name: api
          image: example/api:1.2.3
          ports:
            - containerPort: 8080
          resources:
            limits:
              memory: 256Mi
              cpu: 500m
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
          lifecycle:
            preStop:
              exec:
                command: ["sh", "-c", "sleep 10"]
`)
	if !hasSignal(AnalyzeFile("deploy.yaml", k8sBad), SigNetLBHealthcheckOrDrainRisk) {
		t.Fatalf("expected k8s drain budget inversion signal")
	}
	if kGood := AnalyzeFile("deploy.yaml", k8sGood); len(kGood) != 0 {
		t.Fatalf("expected 0 signals on clean k8s Deployment, got %+v", kGood)
	}

	// Docker Compose: SIGKILL + healthcheck timeout>=interval + depends_on without service_healthy
	composeBad := []byte(`services:
  db:
    image: postgres:16
    mem_limit: 512m
    healthcheck:
      test: ["CMD", "pg_isready"]
      interval: 5s
      timeout: 10s
  api:
    image: example/api:1.2
    mem_limit: 256m
    stop_signal: SIGKILL
    ports:
      - "8080:8080"
    depends_on:
      - db
    healthcheck:
      test: ["CMD", "/app/health"]
`)
	composeGood := []byte(`services:
  db:
    image: postgres:16
    mem_limit: 512m
    healthcheck:
      test: ["CMD", "pg_isready"]
      interval: 10s
      timeout: 3s
  api:
    image: example/api:1.2
    mem_limit: 256m
    stop_signal: SIGTERM
    stop_grace_period: 30s
    ports:
      - "8080:8080"
    depends_on:
      db:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "/app/health"]
      interval: 10s
      timeout: 3s
`)
	cBad := AnalyzeFile("docker-compose.yml", composeBad)
	if countSignal(cBad, SigNetLBHealthcheckOrDrainRisk) < 3 {
		t.Fatalf("expected compose drain/healthcheck linkage signals, got %+v", cBad)
	}
	if cGood := AnalyzeFile("docker-compose.yml", composeGood); len(cGood) != 0 {
		t.Fatalf("expected 0 signals on clean compose config, got %+v", cGood)
	}
}

func TestGoPackageLockOrderGraphPaired(t *testing.T) {
	// 1. Cross-file helper call cycle: f1 (a.go) holds muA -> helperB (b.go locks muB); f2 (b.go) holds muB -> helperA (a.go locks muA).
	crossBad := []GoPackageFile{
		{
			RelPath: "pkg/cache/a.go",
			Src: []byte(`package cache
import "sync"
var muA, muB sync.Mutex
func f1() {
	muA.Lock()
	defer muA.Unlock()
	helperB()
}
func helperA() {
	muA.Lock()
	defer muA.Unlock()
}
`),
		},
		{
			RelPath: "pkg/cache/b.go",
			Src: []byte(`package cache
func f2() {
	muB.Lock()
	defer muB.Unlock()
	helperA()
}
func helperB() {
	muB.Lock()
	defer muB.Unlock()
}
`),
		},
	}
	crossSigs := AnalyzeGoPackageLockOrder(crossBad)
	if countSignal(crossSigs, SigConcLockOrderInversion) != 1 {
		t.Fatalf("expected 1 cross-file lock cycle, got %+v", crossSigs)
	}
	if !strings.Contains(crossSigs[0].Detail, "helperA()") || !strings.Contains(crossSigs[0].Detail, "helperB()") {
		t.Fatalf("expected call-graph helper provenance in detail, got %q", crossSigs[0].Detail)
	}

	// 2. Three-node cycle A -> B -> C -> A across 3 files.
	triCycle := []GoPackageFile{
		{RelPath: "pkg/tri/a.go", Src: []byte(`package tri
import "sync"
var muA, muB, muC sync.Mutex
func stepAB() { muA.Lock(); defer muA.Unlock(); muB.Lock(); defer muB.Unlock() }
`)},
		{RelPath: "pkg/tri/b.go", Src: []byte(`package tri
func stepBC() { muB.Lock(); defer muB.Unlock(); muC.Lock(); defer muC.Unlock() }
`)},
		{RelPath: "pkg/tri/c.go", Src: []byte(`package tri
func stepCA() { muC.Lock(); defer muC.Unlock(); muA.Lock(); defer muA.Unlock() }
`)},
	}
	triSigs := AnalyzeGoPackageLockOrder(triCycle)
	if countSignal(triSigs, SigConcLockOrderInversion) != 1 || !strings.Contains(triSigs[0].Detail, "muA -> muB -> muC -> muA") {
		t.Fatalf("expected 3-node lock cycle A->B->C->A, got %+v", triSigs)
	}

	// 3. Struct receiver methods with different receiver variable names (a vs b).
	recvCycle := []GoPackageFile{
		{RelPath: "pkg/store/a.go", Src: []byte(`package store
import "sync"
type Store struct { muA, muB sync.Mutex }
func (a *Store) Put() { a.muA.Lock(); defer a.muA.Unlock(); a.touchB() }
func (a *Store) touchA() { a.muA.Lock(); defer a.muA.Unlock() }
`)},
		{RelPath: "pkg/store/b.go", Src: []byte(`package store
func (b *Store) Delete() { b.muB.Lock(); defer b.muB.Unlock(); b.touchA() }
func (b *Store) touchB() { b.muB.Lock(); defer b.muB.Unlock() }
`)},
	}
	if countSignal(AnalyzeGoPackageLockOrder(recvCycle), SigConcLockOrderInversion) != 1 {
		t.Fatalf("expected receiver lock cycle across files")
	}

	// 4. Positive safe cases: consistent global order AND unlock before calling helper -> 0 FP!
	safeFiles := []GoPackageFile{
		{RelPath: "pkg/safe/a.go", Src: []byte(`package safe
import "sync"
var muA, muB sync.Mutex
func f1() {
	muA.Lock()
	defer muA.Unlock()
	helperB()
}
func helperA() {
	muA.Lock()
	defer muA.Unlock()
}
`)},
		{RelPath: "pkg/safe/b.go", Src: []byte(`package safe
func f2UnlockFirst() {
	muB.Lock()
	muB.Unlock()
	helperA()
}
func f3ConsistentOrder() {
	muA.Lock()
	defer muA.Unlock()
	muB.Lock()
	defer muB.Unlock()
}
func helperB() {
	muB.Lock()
	defer muB.Unlock()
}
`)},
	}
	if safeSigs := AnalyzeGoPackageLockOrder(safeFiles); len(safeSigs) != 0 {
		t.Fatalf("expected 0 lock-order false positives on consistent order & unlock-before-call, got %+v", safeSigs)
	}
}

func TestGoHeavyWorkUnderLockPaired(t *testing.T) {
	bad := []byte(`package crit
import (
	"encoding/json"
	"sort"
	"sync"
)
var mu sync.Mutex
func marshalLocked(v any) []byte {
	mu.Lock()
	defer mu.Unlock()
	b, _ := json.Marshal(v)
	return b
}
func sortLocked(xs []int) {
	mu.Lock()
	defer mu.Unlock()
	sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
}
`)
	checkSignalSymbols(t, AnalyzeFile("crit_bad.go", bad), SigConcIOUnderLock, "marshalLocked", "sortLocked")

	good := []byte(`package crit
import (
	"encoding/json"
	"sync"
)
var mu sync.Mutex
func snapshotThenMarshal(src map[string]int) []byte {
	mu.Lock()
	val := src["k"]
	mu.Unlock()
	b, _ := json.Marshal(val)
	return b
}
`)
	if got := AnalyzeFile("crit_good.go", good); len(got) != 0 {
		t.Fatalf("expected 0 signals when unlocked before serialization, got %+v", got)
	}
}

func TestCrossLangConcurrencyLocksAndSubprocessPaired(t *testing.T) {
	// Java: ReentrantLock inter-proc cycle, ObjectMapper under lock, LinkedBlockingQueue, Executor leak, ProcessBuilder no timeout
	javaBad := []byte(`import java.util.concurrent.*;
import java.util.concurrent.locks.*;
class ConcBad {
	private final ReentrantLock lockA = new ReentrantLock();
	private final ReentrantLock lockB = new ReentrantLock();
	public void first() {
		lockA.lock();
		try { acquireB(); } finally { lockA.unlock(); }
	}
	public void second() {
		lockB.lock();
		try { acquireA(); } finally { lockB.unlock(); }
	}
	private void acquireA() { lockA.lock(); lockA.unlock(); }
	private void acquireB() { lockB.lock(); lockB.unlock(); }
	public void heavyUnderLock(Object obj) {
		synchronized (lockA) {
			mapper.writeValueAsString(obj);
		}
	}
	public void leakAndPipe() throws Exception {
		ExecutorService es = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>());
		Process p = new ProcessBuilder("ls").start();
		p.waitFor();
	}
}`)
	jBad := AnalyzeFile("ConcBad.java", javaBad)
	for _, want := range []string{SigConcLockOrderInversion, SigConcIOUnderLock, SigConcUnboundedQueueOrTasks, SigConcTaskLeakOrNoCancel, SigLinuxUnboundedPipeProcess} {
		if !hasSignal(jBad, want) {
			t.Fatalf("expected Java signal %s, got %+v", want, jBad)
		}
	}

	javaGood := []byte(`import java.util.concurrent.*;
import java.util.concurrent.locks.*;
class ConcGood {
	private final ReentrantLock lockA = new ReentrantLock();
	private final ReentrantLock lockB = new ReentrantLock();
	public void first() {
		lockA.lock();
		lockA.unlock();
		acquireB();
	}
	public void second() {
		lockB.lock();
		lockB.unlock();
		acquireA();
	}
	private void acquireA() { lockA.lock(); lockA.unlock(); }
	private void acquireB() { lockB.lock(); lockB.unlock(); }
	public void cleanPoolAndPipe() throws Exception {
		ExecutorService es = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(16));
		try {
			Process p = new ProcessBuilder("ls").inheritIO().start();
			p.waitFor(5, TimeUnit.SECONDS);
		} finally {
			es.shutdown();
		}
	}
}`)
	if jGood := AnalyzeFile("ConcGood.java", javaGood); len(jGood) != 0 {
		t.Fatalf("expected 0 Java concurrency FPs, got %+v", jGood)
	}

	// Python: asyncio.Lock heavy work + inter-proc cycle + ThreadPoolExecutor unbounded/leak
	pyBad := []byte(`import threading, json
from concurrent.futures import ThreadPoolExecutor
mu_a = threading.Lock()
mu_b = threading.Lock()

def step_one():
    with mu_a:
        helper_b()

def step_two():
    with mu_b:
        helper_a()

def helper_a():
    with mu_a:
        pass

def helper_b():
    with mu_b:
        json.dumps({"k": 1})

def run_pool(items):
    pool = ThreadPoolExecutor()
    for it in items:
        pool.submit(work, it)
`)
	pBad := AnalyzeFile("conc_bad.py", pyBad)
	for _, want := range []string{SigConcLockOrderInversion, SigConcIOUnderLock, SigConcUnboundedQueueOrTasks, SigConcTaskLeakOrNoCancel} {
		if !hasSignal(pBad, want) {
			t.Fatalf("expected Python signal %s, got %+v", want, pBad)
		}
	}

	pyGood := []byte(`from concurrent.futures import ThreadPoolExecutor
def run_pool(items):
    sem = threading.Semaphore(4)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for it in items:
            with sem:
                pool.submit(work, it)
`)
	if pGood := AnalyzeFile("conc_good.py", pyGood); len(pGood) != 0 {
		t.Fatalf("expected 0 Python concurrency FPs, got %+v", pGood)
	}

	// TS: Promise.allSettled, uncancelled AbortController, child_process without timeout
	tsBad := []byte(`import { exec } from 'child_process';
export async function badTS(items: string[], fn: (s: string) => Promise<void>) {
  const ac = new AbortController();
  exec('ls -la');
  return Promise.allSettled(items.map(fn));
}
`)
	tBad := AnalyzeFile("conc_bad.ts", tsBad)
	for _, want := range []string{SigConcUnboundedQueueOrTasks, SigConcTaskLeakOrNoCancel, SigLinuxUnboundedPipeProcess} {
		if !hasSignal(tBad, want) {
			t.Fatalf("expected TS signal %s, got %+v", want, tBad)
		}
	}
	tsGood := []byte(`import { exec } from 'child_process';
export async function goodTS(items: string[], limiter: any) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 1000);
  exec('ls -la', { timeout: 2000, maxBuffer: 65536, signal: ac.signal });
  clearTimeout(timer);
  return items;
}
`)
	if tGood := AnalyzeFile("conc_good.ts", tsGood); len(tGood) != 0 {
		t.Fatalf("expected 0 TS concurrency FPs, got %+v", tGood)
	}
}

func TestArchitectureCrossLayerForeignStorageAndPkgCyclesPaired(t *testing.T) {
	// 1. Cross-module foreign storage import + foreign schema SQL DML in Go
	foreignBad := []byte(`package billing
import "example.invalid/app/internal/inventory/repository"
func charge(db any) {
	_ = repository.Store{}
	q := "UPDATE inventory.stock_items SET qty = qty - 1 WHERE id = $1"
	_ = q
}
`)
	fBad := AnalyzeFile("internal/billing/service.go", foreignBad)
	if countSignal(fBad, SigArchCrossLayerCoupling) != 2 {
		t.Fatalf("expected 2 cross-module storage coupling signals (import + foreign SQL schema), got %+v", fBad)
	}

	foreignGood := []byte(`package billing
import (
	"example.invalid/app/internal/billing/repository"
	"example.invalid/app/internal/inventory"
)
func charge() {
	_ = repository.Store{}
	_ = inventory.PublicFacade{}
	q := "UPDATE billing.invoices SET status = 'paid' WHERE id = $1"
	_ = q
}
`)
	if fGood := AnalyzeFile("internal/billing/service.go", foreignGood); len(fGood) != 0 {
		t.Fatalf("expected 0 FPs on own-module repo + public facade + own schema, got %+v", fGood)
	}

	// 2. Package edges can run in both module directions without forming a cycle.
	goEdges := []WorkspaceSourceFile{
		{
			RelPath:  "internal/orders/service/svc.go",
			LangKind: "go",
			Content:  []byte("package service\nimport _ \"example.invalid/repo/internal/billing/model\"\n"),
		},
		{
			RelPath:  "internal/billing/service/svc.go",
			LangKind: "go",
			Content:  []byte("package service\nimport _ \"example.invalid/repo/internal/orders/model\"\n"),
		},
		{
			RelPath:  "internal/billing/model/m.go",
			LangKind: "go",
			Content:  []byte("package model\n"),
		},
		{
			RelPath:  "internal/orders/model/m.go",
			LangKind: "go",
			Content:  []byte("package model\n"),
		},
	}
	if got := AnalyzeWorkspacePackageGraph("", goEdges); countSignal(got, SigArchCrossLayerCoupling) != 0 {
		t.Fatalf("opposed but disconnected package edges are acyclic: %+v", got)
	}

	// Close the Go package cycle and keep real cycle fixtures for the other languages.
	goEdges[0].Content = []byte("package service\nimport _ \"example.invalid/repo/internal/billing/service\"\n")
	goEdges[1].Content = []byte("package service\nimport _ \"example.invalid/repo/internal/orders/service\"\n")
	wsBad := append(goEdges, []WorkspaceSourceFile{
		{
			RelPath:  "web/a.ts",
			LangKind: "typescript",
			Content:  []byte("import { b } from './b';\nexport const a = b;\n"),
		},
		{
			RelPath:  "web/b.ts",
			LangKind: "typescript",
			Content:  []byte("import { a } from './a';\nexport const b = a;\n"),
		},
		{
			RelPath:  "py/mod_a.py",
			LangKind: "python",
			Content:  []byte("import mod_b\n"),
		},
		{
			RelPath:  "py/mod_b.py",
			LangKind: "python",
			Content:  []byte("import mod_a\n"),
		},
		{
			RelPath:  "java/com/acme/a/A.java",
			LangKind: "java",
			Content:  []byte("package com.acme.a;\nimport com.acme.b.B;\nclass A {}\n"),
		},
		{
			RelPath:  "java/com/acme/b/B.java",
			LangKind: "java",
			Content:  []byte("package com.acme.b;\nimport com.acme.a.A;\nclass B {}\n"),
		},
	}...)
	pkgSigs := AnalyzeWorkspacePackageGraph("", wsBad)
	byLang := make(map[string]int)
	for _, s := range pkgSigs {
		if s.SignalID == SigArchCrossLayerCoupling {
			byLang[s.AdapterKind]++
		}
	}
	for _, lang := range []string{"go", "typescript", "python", "java"} {
		if byLang[lang] == 0 {
			t.Fatalf("expected package cycle/bidirectional coupling for %s, got %+v", lang, pkgSigs)
		}
	}

	// Clean acyclic DAG across all 4 languages -> 0 FP!
	wsGood := []WorkspaceSourceFile{
		{RelPath: "internal/orders/service/svc.go", LangKind: "go", Content: []byte("package service\nimport _ \"example.invalid/repo/internal/billing/model\"\n")},
		{RelPath: "internal/billing/model/m.go", LangKind: "go", Content: []byte("package model\n")},
		{RelPath: "web/a.ts", LangKind: "typescript", Content: []byte("import { b } from './b';\n")},
		{RelPath: "web/b.ts", LangKind: "typescript", Content: []byte("export const b = 1;\n")},
		{RelPath: "py/mod_a.py", LangKind: "python", Content: []byte("import mod_b\n")},
		{RelPath: "py/mod_b.py", LangKind: "python", Content: []byte("X = 1\n")},
		{RelPath: "java/com/acme/a/A.java", LangKind: "java", Content: []byte("package com.acme.a;\nimport com.acme.b.B;\nclass A {}\n")},
		{RelPath: "java/com/acme/b/B.java", LangKind: "java", Content: []byte("package com.acme.b;\nclass B {}\n")},
	}
	if clean := AnalyzeWorkspacePackageGraph("", wsGood); len(clean) != 0 {
		t.Fatalf("expected 0 package graph FPs on acyclic DAG, got %+v", clean)
	}
}

func TestCanonicalRuleFamilyAndCrossTrackDeduplication(t *testing.T) {
	// 1. Within-deep-audit stacked complexity folding: one function >80 lines AND CC>=12 -> 1 signal, not 2!
	var b strings.Builder
	b.WriteString("package complex\nfunc Mega(x int) int {\n\tsum := 0\n")
	for i := 0; i < 14; i++ {
		b.WriteString("\tif x > 0 {\n\t\tsum++\n\t}\n")
	}
	for i := 0; i < 45; i++ {
		b.WriteString("\tsum += 1\n")
	}
	b.WriteString("\treturn sum\n}\n")
	sigs := AnalyzeFile("complex.go", []byte(b.String()))
	if len(sigs) != 1 {
		t.Fatalf("expected overlong+high_cc to fold into 1 signal, got %d: %+v", len(sigs), sigs)
	}
	if sigs[0].SignalID != SigArchHighCyclomaticComplexity || sigs[0].Severity != "audit_required" {
		t.Fatalf("expected highest-severity signal arch_high_cyclomatic_complexity, got %+v", sigs[0])
	}
	if sigs[0].CanonicalFamily != string(policy.FamilyFunctionComplexity) || len(sigs[0].FoldedSignals) != 1 || sigs[0].FoldedSignals[0] != SigArchOverlongFunction {
		t.Fatalf("expected folded arch_overlong_function metadata, got %+v", sigs[0])
	}

	// 2. Cross-track merge (Track A post + Track B deep-audit):
	// Same function complexity, same 6-method interface, same 5-branch switch, same domain->infra import.
	trackA := []TrackAFindingView{
		{RuleID: policy.RuleFunctionComplexityWarn, Severity: "advisory", File: "pkg/domain/svc.go", Line: 10, Symbol: "(*Svc).Mega", Message: "spans 92 lines"},
		{RuleID: policy.RuleLargeInterfaceISP, Severity: "advisory", File: "pkg/domain/svc.go", Line: 4, Symbol: "FatPort", Message: "6 methods (>5)"},
		{RuleID: policy.RuleStrategyBranchSmell, Severity: "advisory", File: "pkg/domain/svc.go", Line: 30, Symbol: "Mega", Message: "5-case switch"},
		{RuleID: policy.RuleDependencyLayerRisk, Severity: "block", File: "pkg/domain/svc.go", Line: 3, Symbol: "net/http", Message: "forbidden import net/http"},
	}
	trackB := []HighLevelSignal{
		{SignalID: SigArchOverlongFunction, Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/domain/svc.go", SectionOrSymbol: "Svc.Mega", LineStart: 10, LineEnd: 102, Severity: "advisory", Detail: "spans 92 lines"},
		{SignalID: SigArchHighCyclomaticComplexity, Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/domain/svc.go", SectionOrSymbol: "Svc.Mega", LineStart: 10, LineEnd: 102, Severity: "audit_required", Detail: "CC 15"},
		{SignalID: SigArchInterfaceBloat, Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/domain/svc.go", SectionOrSymbol: "FatPort", LineStart: 4, LineEnd: 12, Severity: "audit_required", Detail: "6 methods (>5)"},
		{SignalID: SigArchLargeBranchChain, Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/domain/svc.go", SectionOrSymbol: "Svc.Mega", LineStart: 30, LineEnd: 30, Severity: "advisory", Detail: "5-branch switch"},
		{SignalID: SigArchCrossLayerCoupling, Domain: DomainArchitecture, AdapterKind: "go", File: "pkg/domain/svc.go", SectionOrSymbol: "import:net/http", LineStart: 3, LineEnd: 3, Severity: "audit_required", Detail: "domain imports net/http"},
	}
	merged := MergeTrackAAndTrackB(trackA, trackB)
	if len(merged) != 4 {
		t.Fatalf("expected 4 deduplicated unified findings across 4 families (no double/triple reporting), got %d: %+v", len(merged), merged)
	}
	byFam := make(map[string]UnifiedFinding, len(merged))
	for _, u := range merged {
		byFam[u.CanonicalFamily] = u
	}
	if byFam[string(policy.FamilyDependencyBoundary)].Severity != "block" {
		t.Fatalf("expected max severity block preserved on dependency_boundary, got %+v", byFam[string(policy.FamilyDependencyBoundary)])
	}
	if byFam[string(policy.FamilyFunctionComplexity)].Severity != "audit_required" || len(byFam[string(policy.FamilyFunctionComplexity)].TrackARules) != 1 || len(byFam[string(policy.FamilyFunctionComplexity)].TrackBSignals) != 2 {
		t.Fatalf("expected function_complexity to fold 1 Track A + 2 Track B signals at audit_required, got %+v", byFam[string(policy.FamilyFunctionComplexity)])
	}
	if byFam[string(policy.FamilyInterfaceISP)].Severity != "audit_required" {
		t.Fatalf("expected interface_isp to retain audit_required, got %+v", byFam[string(policy.FamilyInterfaceISP)])
	}
	if len(byFam[string(policy.FamilyStrategyBranch)].TrackARules) != 1 || len(byFam[string(policy.FamilyStrategyBranch)].TrackBSignals) != 1 {
		t.Fatalf("expected strategy_branch to merge Track A + Track B cleanly, got %+v", byFam[string(policy.FamilyStrategyBranch)])
	}
}

func TestTrackBBindsExactSignalToActiveStacks(t *testing.T) {
	signal := HighLevelSignal{
		SignalID: SigConcIOUnderLock, AdapterKind: "go", File: "main.go",
		SectionOrSymbol: "run", LineStart: 7, Severity: "block",
	}
	cards := []tokenize.CardV2{
		{CardID: "card.same", Stack: "go", Status: "active", CrossLangSignals: []string{signal.SignalID}},
		{CardID: "card.other", Stack: "java", Status: "active", CrossLangSignals: []string{signal.SignalID}},
		{CardID: "card.retired", Stack: "go", Status: "retired", CrossLangSignals: []string{signal.SignalID}},
		{CardID: "card.universal", Stack: "lang_agnostic", Status: "active", SeverityHint: "advisory", CrossLangSignals: []string{signal.SignalID}},
		{CardID: "card.inexact", Stack: "go", Status: "active", CrossLangSignals: []string{signal.SignalID + "_extra"}},
	}
	obligations := BindSignalsToLangAgnosticCards([]HighLevelSignal{signal, signal}, cards)
	if len(obligations) != 2 || obligations[0].CardID != "card.same" || obligations[0].CardStack != "go" {
		t.Fatalf("expected only same-stack and universal bindings, got %+v", obligations)
	}
	universal := obligations[1]
	if universal.CardID != "card.universal" || universal.CardStack != "lang_agnostic" ||
		universal.ObligationID != "ob_ce0b30da29901e51be14719a23040f7d1c76caa548dd08547313a3c893662445" ||
		universal.SignalID != signal.SignalID || universal.Anchor != "main.go:run:7" || universal.Severity != "block" ||
		!slices.Equal(universal.RequiredVerdicts, []string{"SAFE", "VIOLATED", "DEFERRED"}) {
		t.Fatalf("universal obligation changed: %+v", universal)
	}
}

func TestAllCanonicalSignalsLiveAndBindToV2Phase2G1Snapshot(t *testing.T) {
	snapPath := filepath.Join("..", "..", "..", "catalog", "cards-v2.snapshot.json")
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read v2-phase2-g1 snapshot: %v", err)
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snap.GenerationID != "v2-phase2-g1" {
		t.Fatalf("expected snapshot v2-phase2-g1, got %q", snap.GenerationID)
	}

	// Build a compact multi-language corpus exercising every canonical signal.
	var longFn strings.Builder
	longFn.WriteString("package archlong\nfunc LongOnly() int {\n\tx := 0\n")
	for i := 0; i < 82; i++ {
		longFn.WriteString("\tx++\n")
	}
	longFn.WriteString("\treturn x\n}\n")

	var highCC strings.Builder
	highCC.WriteString("package archcc\nfunc HighCC(x int) int {\n\tif x == 1 || x == 2 || x == 3 || x == 4 || x == 5 || x == 6 || x == 7 || x == 8 || x == 9 || x == 10 || x == 11 || x == 12 { return 1 }\n\treturn 0\n}\n")

	var manyImp strings.Builder
	manyImp.WriteString("package fanout\nimport (\n")
	for _, p := range []string{"bytes", "context", "errors", "fmt", "io", "math", "net", "os", "path", "regexp", "sort", "strconv", "strings", "sync", "time", "unicode"} {
		manyImp.WriteString("\t_ \"" + p + "\"\n")
	}
	manyImp.WriteString(")\n")

	corpus := []struct {
		rel string
		src string
	}{
		{"long.go", longFn.String()},
		{"cc.go", highCC.String()},
		{"fanout.go", manyImp.String()},
		{"pkg/domain/bad.go", `package domain
import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"time"
)
type Bloated interface {
	A(); B(); C(); D(); E(); F()
}
var mu1, mu2 sync.Mutex
func copyLock(mu sync.Mutex) { copied := mu; _ = copied }
func lockA() { mu1.Lock(); defer mu1.Unlock(); mu2.Lock(); defer mu2.Unlock() }
func lockB() { mu2.Lock(); defer mu2.Unlock(); mu1.Lock(); defer mu1.Unlock() }
func HandleAll(w http.ResponseWriter, r *http.Request, items []string, client *http.Client, req *http.Request, db *sql.DB, watermark time.Time) (int, error) {
	switch len(items) {
	case 1: return 1, nil
	case 2: return 2, nil
	case 3: return 3, nil
	case 4: return 4, nil
	case 5: return 5, nil
	}
	_, _ = os.Open("a.txt")
	_ = exec.Command("ls")
	_, _ = io.ReadAll(r.Body)
	_, _ = http.Get("https://example.invalid")
	_, _ = sql.Open("pgx", "dsn")
	for retry := 0; retry < 3; retry++ { client.Do(req) }
	mu1.Lock()
	client.Do(req)
	mu1.Unlock()
	for _, it := range items {
		go func(v string) { _ = v }(it)
		_ = regexp.MustCompile("^x")
		for _, other := range items { if it == other { break } }
		client.Do(req)
	}
	go func() { for { println("bg") } }()
	q := items
	for len(q) > 0 { q = q[1:] }
	var err error
	if err != nil { return 0, nil }
	primaryVal := 0
	secondaryVal := 1
	if primaryVal == 0 { primaryVal = secondaryVal }
	if r.Header.Get("t") != "" && watermark.After(time.Now()) {}
	eventTime := time.Now()
	if eventTime.Before(watermark) { return 0, err }
	_, _ = db.Exec("INSERT INTO t(k,v) VALUES($1,$2) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v")
	_, _ = db.Exec("UPDATE t SET v = 1")
	return primaryVal, nil
}
`},
		{"Dockerfile", "FROM alpine:latest\nENTRYPOINT [\"/app\"]\n"},
		{"Dockerfile.healthcheck", "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\nENTRYPOINT [\"/app\"]\n"},
		{"sysctl.conf", "net.ipv4.tcp_tw_recycle = 1\n"},
	}

	var allSigs []HighLevelSignal
	for _, c := range corpus {
		allSigs = append(allSigs, AnalyzeFile(c.rel, []byte(c.src))...)
	}
	allSigs = DeduplicateSignals(allSigs)
	emitted := make(map[string]bool)
	for _, s := range allSigs {
		emitted[s.SignalID] = true
	}
	for _, sigID := range AllCanonicalSignals {
		if !emitted[sigID] {
			t.Errorf("canonical signal %q was NOT emitted in live corpus", sigID)
		}
	}

	obligations := BindSignalsToLangAgnosticCards(allSigs, snap.L1Cards)
	boundSigs := make(map[string]string)
	for _, ob := range obligations {
		if ob.CardStack == "lang_agnostic" {
			boundSigs[ob.SignalID] = ob.CardID
		}
		if ob.CardID == "" || ob.Anchor == "" || ob.FalsifierQuestion == "" {
			t.Errorf("incomplete TrackBAnchorObligation: %+v", ob)
		}
	}
	for _, sigID := range AllCanonicalSignals {
		// The new typed P3 mutex signal is intentionally outside the legacy
		// v2-phase2-g1 snapshot binding contract.
		if sigID == SigGoMutexCopyOrDeferLeak {
			continue
		}
		if boundSigs[sigID] == "" {
			t.Errorf("canonical signal %q did NOT bind to any active lang_agnostic L1 card in v2-phase2-g1", sigID)
		}
	}
}

func TestGoKnownLengthSlicePreallocObjectIdentity(t *testing.T) {
	src := []byte(`package sliceproof

func Genuine(items []string) []string {
	var out []string
	for _, item := range items {
		out = append(out, item)
	}
	return out
}

func Preallocated(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item)
	}
	return out
}

func LocalAppend(items []string) []string {
	append := func(slice []string, _ string) []string { return slice }
	var out []string
	for _, item := range items {
		out = append(out, item)
	}
	return out
}

func ShadowedDestination(items, existing []string) []string {
	var out []string
	for _, item := range items {
		out := existing
		out = append(out, item)
		_ = out
	}
	return out
}
`)
	signals := AnalyzeFile("slice.go", src)
	checkSignalSymbols(t, signals, SigAlgoRepeatedAllocInHotLoop, "Genuine")
	if got := countSignal(signals, SigAlgoRepeatedAllocInHotLoop); got != 1 {
		t.Errorf("expected one slice preallocation advisory, got %d", got)
	}
}

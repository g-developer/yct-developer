package crosslang

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkSignalSymbols(t *testing.T, signals []HighLevelSignal, signalID string, want ...string) {
	t.Helper()
	got := make(map[string]int)
	for _, s := range signals {
		if s.SignalID == signalID {
			got[s.SectionOrSymbol]++
		}
	}
	for _, sym := range want {
		if got[sym] == 0 {
			t.Errorf("missing %s at %s; got %v", signalID, sym, got)
		}
		delete(got, sym)
	}
	if len(got) != 0 {
		t.Errorf("unexpected %s: %v", signalID, got)
	}
}

func TestGoLockSignalsRequireCalls(t *testing.T) {
	src := []byte(`package fixture
import (
  "crypto/hmac"
  alias "net/http"
  "net"
  "os"
  "io"
  "os/exec"
  "time"
)
func localOnly() {
  mu.Lock()
  defer mu.Unlock()
  _ = alias.StatusOK
  _ = alias.Header{}
  _ = hmac.Equal(left, right)
  _ = now.Before(expiry)
  _ = "mu.Lock() http.Get() db.Query()"
  // time.Sleep(1)
  _ = func() { alias.Get(url) }
}
func network() {
  mu.Lock()
  defer mu.Unlock()
  alias.Get(url)
  alias.Post(url, contentType, body)
  alias.Head(url)
  alias.PostForm(url, values)
  client.Do(req)
  net.DialTimeout(proto, address, delay)
}
func external() {
  mu.Lock()
  defer mu.Unlock()
  db.QueryContext(ctx, query)
  db.Exec(query)
  db.PingContext(ctx)
  os.ReadFile(path)
  io.ReadAll(reader)
  exec.CommandContext(ctx, name)
  time.Sleep(delay)
}
func afterUnlock() {
  mu.Lock()
  mu.Unlock()
  alias.Get(url)
}
`)
	signals := AnalyzeFile("fixture.go", src)
	checkSignalSymbols(t, signals, SigConcIOUnderLock, "network", "external")
	counts := map[string]int{"network": 6, "external": 7}
	for _, s := range signals {
		if s.SignalID == SigConcIOUnderLock {
			counts[s.SectionOrSymbol]--
		}
	}
	for name, missing := range counts {
		if missing != 0 {
			t.Errorf("%s: differing call count by %d", name, missing)
		}
	}
}

func TestThinAdaptersDoNotTreatReferencesAsIO(t *testing.T) {
	java := []byte(`class Fixture {
  public void localOnly() {
    synchronized (stateLock) {
      HttpClient shared = cachedHttpClient;
      String text = "client.send(req) }";
      /* statement.executeQuery(sql); */
      int code = HttpURLConnection.HTTP_OK;
    }
  }
  public void external() {
    synchronized (stateLock) {
      client.send (req);
      statement.executeQuery(sql);
    }
  }
}`)
	checkSignalSymbols(t, AnalyzeFile("Fixture.java", java), SigConcIOUnderLock, "external")
	py := []byte(`def local_only():
    with state_lock:
        code = requests.codes.ok
        text = "httpx.get(url)"
        """
        time.sleep(10)
        """
        # session.execute(query)

def external():
    with state_lock:
        requests.get (url)
        cursor.execute(query)
`)
	checkSignalSymbols(t, AnalyzeFile("worker.py", py), SigConcIOUnderLock, "external")
}

func TestPythonExceptOnlyFlagsSilentFallback(t *testing.T) {
	py := []byte(`def structured():
    try:
        return read()
    except OSError as err:
        return 0, {"status": "error", "reason": str(err)}

def reported_exit():
    try:
        return read()
    except OSError as err:
        print(str(err), file=sys.stderr)
        return 1

def raised():
    try:
        return read()
    except OSError:
        raise
    return 0

def handler_scope():
    try:
        return read()
    except OSError:
        report()
    return 0

def swallowed():
    try:
        return read()
    except OSError:
        # do not raise
        return 0

def empty():
    try:
        return read()
    except OSError:
        return ""
`)
	checkSignalSymbols(t, AnalyzeFile("worker.py", py), SigPipeSilentNullFallback, "swallowed", "empty")
}

func TestGoRetryAndBackgroundExitEvidence(t *testing.T) {
	src := []byte(`package fixture
import "time"
const retryLimit = 3
func safeRetry() {
  for retry := 0; retry < retryLimit; retry++ {
    _, err := client.Do(req)
    if err == nil { return }
    select {
    case <-requestCtx.Done(): return
    case <-time.After(delay):
    }
  }
}
func tightRetry() {
  for retry := 0; retry < retryLimit; retry++ {
    client.Do(req)
  }
}
func cancellationDoesNotExit() {
  for retry := 0; retry < retryLimit; retry++ {
    client.Do(req)
    select {
    case <-requestCtx.Done(): continue
    case <-time.After(delay):
    }
  }
}
func unboundedRetry() {
  for {
    client.Do(req)
    select {
    case <-requestCtx.Done(): return
    case <-time.After(delay):
    }
  }
}
func maintenanceLoop() {
  for {
    time.Sleep(delay)
  }
}
func watchCtx() {
  go func() {
    for {
      select {
      case <-watchdogContext.Done(): return
      case <-tick: doWork()
      }
    }
  }()
}
func watchStop() {
  go func() {
    loop:
    for {
      select {
      case <-w.stopCh: break loop
      case <-tick: doWork()
      }
    }
  }()
}
func badWatch() {
  go func() {
    for {
      select {
      case <-stopCh: break // only exits the select
      case <-tick: doWork()
      }
    }
  }()
}
func fakeStop() {
  go func() {
    for {
      // select { case <-watchdogContext.Done(): return }
      println("stop")
    }
  }()
}
`)
	signals := AnalyzeFile("worker.go", src)
	checkSignalSymbols(t, signals, SigNetRetryStormOrNoBackoff, "tightRetry", "cancellationDoesNotExit", "unboundedRetry")
	checkSignalSymbols(t, signals, SigConcTaskLeakOrNoCancel, "badWatch", "fakeStop")
}

func TestComposeOverlayResolvesByService(t *testing.T) {
	const overlay = `services:
  inherited:
    environment: {MODE: secondary}
  nested:
    deploy: {replicas: 2}
    healthcheck: {interval: 30s}
  explicitly_disabled:
    mem_limit: 0
    healthcheck: {disable: true}
  none:
    healthcheck: {test: [NONE]}
  new_service:
    image: alpine:3.20
    privileged: true
  already_missing:
    image: alpine:3.20
`
	const base = `services:
  inherited:
    mem_limit: 256m
    healthcheck: {test: [CMD, 'true']}
  nested:
    deploy: {resources: {limits: {memory: 512M}}}
    healthcheck: {test: [CMD, 'true']}
  explicitly_disabled:
    mem_limit: 256m
    healthcheck: {test: [CMD, 'true']}
  none:
    mem_limit: 256m
    healthcheck: {test: [CMD, 'true']}
  already_missing:
    image: alpine:3.20
`
	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			full := filepath.Join(root, "deploy", name)
			if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(base), 0600); err != nil {
				t.Fatal(err)
			}
			signals := AnalyzeWorkspaceFile(root, "deploy/compose.extra.yaml", []byte(overlay))
			checkSignalSymbols(t, signals, SigLinuxContainerCgroupOOM, "service:explicitly_disabled", "service:new_service", "service:already_missing")
			checkSignalSymbols(t, signals, SigNetLBHealthcheckOrDrainRisk, "service:explicitly_disabled", "service:none", "service:new_service", "service:already_missing")
			var block, missing int
			for _, s := range signals {
				if s.SignalID != SigLinuxContainerCgroupOOM {
					continue
				}
				switch s.Severity {
				case "block":
					block++
				case "audit_required":
					missing++
				}
			}
			if block != 1 || missing != 3 {
				t.Fatalf("expected 1 privileged block and 3 missing limits: %+v", signals)
			}
		})
	}
}

func TestComposeDistinguishesAbsentAndUnreadableBase(t *testing.T) {
	root := t.TempDir()
	const overlay = "services: {unlimited: {image: alpine:3.20}}\n"
	check := func(reason string) {
		t.Helper()
		signals := AnalyzeWorkspaceFile(root, "compose.extra.yaml", []byte(overlay))
		if len(signals) != 2 {
			t.Fatalf("expected two advisory clues: %+v", signals)
		}
		for _, s := range signals {
			if s.Severity != "advisory" || !strings.HasPrefix(s.Detail, reason+":") {
				t.Errorf("wrong classification: %+v", s)
			}
		}
	}
	check("overlay_without_base")
	if err := os.WriteFile(filepath.Join(root, "compose.yaml"), []byte("services: [oops"), 0600); err != nil {
		t.Fatal(err)
	}
	check("overlay_base_unavailable")
	standalone := AnalyzeWorkspaceFile(root, "docker-compose.yml", []byte(overlay))
	for _, s := range standalone {
		if s.SignalID == SigLinuxContainerCgroupOOM && s.Severity == "audit_required" {
			return
		}
	}
	t.Fatalf("a standalone base must report missing limits: %+v", standalone)
}

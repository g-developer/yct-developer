package crosslang

import (
	"fmt"
	"strings"
	"testing"
)

func TestCrossLangPreallocPoolsContainersAndFanoutPaired(t *testing.T) {
	// 1. Java: unpreallocated ArrayList/HashMap, Hikari/RestTemplate/HttpClient/Jedis/Lettuce,
	//    ArrayList.remove(0) & LinkedList.get(i), excessive fan-out, else-if chain, readAllBytes.
	var javaManyImp strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&javaManyImp, "import com.acme.dep%d.Svc%d;\n", i, i)
	}
	javaBad := javaManyImp.String() + `class JavaBad {
	public void poolsAndPrealloc(List<String> src, LinkedList<String> linked, InputStream in) throws Exception {
		List<String> out = new ArrayList<>();
		Map<String, Integer> idx = new HashMap<>();
		for (String s : src) {
			out.add(s);
			idx.put(s, s.length());
		}
		for (int i = 0; i < src.size(); i++) {
			out.remove(0);
			linked.get(i);
			new ObjectMapper();
		}
		HikariConfig hc = new HikariConfig();
		hc.setMaximumPoolSize(5);
		hc.setMinimumIdle(10);
		hc.setMaxLifetime(1000);
		hc.setIdleTimeout(5000);
		RestTemplate rt = new RestTemplate();
		HttpClients.createDefault();
		Jedis jedis = new Jedis("127.0.0.1", 6379);
		RedisClient.create("redis://127.0.0.1");
		byte[] all = in.readAllBytes();
		if (src.size() == 1) { return; }
		else if (src.size() == 2) { return; }
		else if (src.size() == 3) { return; }
		else if (src.size() == 4) { return; }
		else if (src.size() == 5) { return; }
	}
}`
	jBad := AnalyzeFile("JavaBad.java", []byte(javaBad))
	for _, want := range []string{
		SigArchExcessiveFanOut,
		SigArchLargeBranchChain,
		SigAlgoRepeatedAllocInHotLoop,
		SigAlgoLargeContainerDegrade,
		SigNetConnPoolOrKeepAliveMissing,
		SigLinuxUnboundedMemoryOrIO,
	} {
		if !hasSignal(jBad, want) {
			t.Fatalf("Java parity missing %s; got %+v", want, jBad)
		}
	}

	javaGood := `import java.util.*;
class JavaGood {
	public void clean(List<String> src) {
		List<String> out = new ArrayList<>(src.size());
		Map<String, Integer> idx = new HashMap<>(src.size());
		for (String s : src) {
			out.add(s);
			idx.put(s, s.length());
		}
		List<String> filtered = new ArrayList<>();
		for (String s : src) {
			if (!s.isEmpty()) {
				filtered.add(s);
			}
		}
		HikariConfig hc = new HikariConfig();
		hc.setMaximumPoolSize(20);
		hc.setMinimumIdle(5);
		hc.setConnectionTimeout(3000);
		hc.setMaxLifetime(1800000);
		hc.setIdleTimeout(600000);
		JedisPoolConfig pc = new JedisPoolConfig();
		pc.setMaxTotal(32);
		JedisPool jp = new JedisPool(pc, "127.0.0.1", 6379);
	}
}`
	if jGood := AnalyzeFile("JavaGood.java", []byte(javaGood)); len(jGood) != 0 {
		t.Fatalf("expected 0 Java parity FPs, got %+v", jGood)
	}

	// 2. Python: aiohttp/httpx/SQLAlchemy/Redis/psycopg pool + timeout inversion, Protocol bloat,
	//    list.pop(0), match/case chain, excessive fan-out, unbounded .read().
	var pyManyImp strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&pyManyImp, "import dep_%d\n", i)
	}
	pyBad := pyManyImp.String() + `from typing import Protocol

class FatProto(Protocol):
    def a(self): ...
    def b(self): ...
    def c(self): ...
    def d(self): ...
    def e(self): ...
    def f(self): ...

def handle_bad(items, stream, kind):
    eng = create_engine("postgresql://localhost/db")
    r = redis.Redis(host="127.0.0.1")
    conn = psycopg2.connect("dbname=test")
    t = aiohttp.ClientTimeout(total=2.0, connect=5.0)
    cli = httpx.Client(timeout=2.0)
    data = stream.read()
    q = list(items)
    for it in items:
        q.pop(0)
        requests.get("https://example.invalid", timeout=1.0)
    match kind:
        case "a": return 1
        case "b": return 2
        case "c": return 3
        case "d": return 4
        case "e": return 5
`
	pBad := AnalyzeFile("py_bad.py", []byte(pyBad))
	for _, want := range []string{
		SigArchExcessiveFanOut,
		SigArchInterfaceBloat,
		SigArchLargeBranchChain,
		SigNetConnPoolOrKeepAliveMissing,
		SigLinuxUnboundedMemoryOrIO,
		SigAlgoLargeContainerDegrade,
	} {
		if !hasSignal(pBad, want) {
			t.Fatalf("Python parity missing %s; got %+v", want, pBad)
		}
	}

	pyGood := `from collections import deque
def clean_py(items, stream):
    eng = create_engine("postgresql://localhost/db", pool_size=10, max_overflow=5, pool_timeout=5, pool_pre_ping=True)
    pool = redis.ConnectionPool(max_connections=16, socket_timeout=2.0)
    r = redis.Redis(connection_pool=pool)
    t = aiohttp.ClientTimeout(total=5.0, connect=1.0)
    cli = httpx.Client(timeout=5.0, limits=httpx.Limits(max_connections=20))
    data = stream.read(4096)
    q = deque(items)
    for _ in items:
        q.popleft()
`
	if pGood := AnalyzeFile("py_good.py", []byte(pyGood)); len(pGood) != 0 {
		t.Fatalf("expected 0 Python parity FPs, got %+v", pGood)
	}

	// 3. TypeScript: pg.Pool / http.Agent / pg.Client / axios.create, array.shift(), else-if chain,
	//    excessive fan-out, fs.openSync FD leak, Buffer.concat unbounded stream.
	var tsManyImp strings.Builder
	for i := 0; i < 16; i++ {
		fmt.Fprintf(&tsManyImp, "import { d%d } from './dep%d';\n", i, i)
	}
	tsBad := tsManyImp.String() + `export async function badTS(items: string[], stream: any, kind: string) {
  const pool = new Pool({ connectionString: 'postgres://localhost/db' });
  const agent = new http.Agent({ keepAlive: false });
  const api = axios.create({ baseURL: 'https://example.invalid' });
  const fd = fs.openSync('/tmp/x', 'r');
  const chunks: Buffer[] = [];
  stream.on('data', (c: Buffer) => chunks.push(c));
  const raw = Buffer.concat(chunks);
  for (const it of items) {
    items.shift();
  }
  if (kind === 'a') { return 1; }
  else if (kind === 'b') { return 2; }
  else if (kind === 'c') { return 3; }
  else if (kind === 'd') { return 4; }
  else if (kind === 'e') { return 5; }
  return raw;
}
`
	tBad := AnalyzeFile("ts_bad.ts", []byte(tsBad))
	for _, want := range []string{
		SigArchExcessiveFanOut,
		SigArchLargeBranchChain,
		SigNetConnPoolOrKeepAliveMissing,
		SigNetMissingTimeout,
		SigLinuxFDOrResourceLeak,
		SigLinuxUnboundedMemoryOrIO,
		SigAlgoLargeContainerDegrade,
	} {
		if !hasSignal(tBad, want) {
			t.Fatalf("TypeScript parity missing %s; got %+v", want, tBad)
		}
	}

	tsGood := `export async function goodTS(items: string[]) {
  const pool = new Pool({ connectionString: 'postgres://localhost/db', max: 20, idleTimeoutMillis: 30000, connectionTimeoutMillis: 2000 });
  const agent = new https.Agent({ keepAlive: true, maxSockets: 50 });
  const api = axios.create({ baseURL: 'https://example.invalid', timeout: 3000 });
  const fd = fs.openSync('/tmp/x', 'r');
  try {
    for (let i = 0; i < items.length; i++) {
      void items[i];
    }
  } finally {
    fs.closeSync(fd);
  }
  return { pool, agent, api };
}
`
	if tGood := AnalyzeFile("ts_good.ts", []byte(tsGood)); len(tGood) != 0 {
		t.Fatalf("expected 0 TypeScript parity FPs, got %+v", tGood)
	}
}

func TestPipelineMetricDriftAndLateDataCrossLangPaired(t *testing.T) {
	// Go
	goBad := []byte(`package pipe
import "time"
func mergeAndDrop(primaryVal, secondaryVal int, eventTime, watermark time.Time) int {
	val := primaryVal
	if val == 0 {
		val = secondaryVal
	}
	if eventTime.Before(watermark) {
		return 0
	}
	return val
}
`)
	goGood := []byte(`package pipe
import "time"
func mergeAndHandleLate(primaryVal, secondaryVal int, eventTime, watermark time.Time) int {
	val := normalizeUnit(primaryVal)
	if val == 0 {
		recordDrift(primaryVal, secondaryVal)
		val = normalizeUnit(secondaryVal)
	}
	if eventTime.Before(watermark) {
		sendToDLQ(eventTime)
		return 0
	}
	return val
}
`)
	gBad := AnalyzeFile("pipe_bad.go", goBad)
	if !hasSignal(gBad, SigPipeMultiSourceMetricDrift) || !hasSignal(gBad, SigPipeLateOutOfOrderData) {
		t.Fatalf("expected Go metric drift + late data signals, got %+v", gBad)
	}
	if gGood := AnalyzeFile("pipe_good.go", goGood); len(gGood) != 0 {
		t.Fatalf("expected 0 Go pipeline FPs, got %+v", gGood)
	}

	// Python
	pyBad := []byte(`def sync_records(primary_val, secondary_val, events, watermark):
    val = primary_val or secondary_val
    for ev in events:
        if ev.event_time < watermark:
            continue
    return val
`)
	pyGood := []byte(`def sync_records(primary_val, secondary_val, events, watermark):
    val = reconcile_sources(primary_val, secondary_val)
    for ev in events:
        if ev.event_time < watermark:
            send_dead_letter(ev)
            continue
    return val
`)
	pBad := AnalyzeFile("pipe_bad.py", pyBad)
	if !hasSignal(pBad, SigPipeMultiSourceMetricDrift) || !hasSignal(pBad, SigPipeLateOutOfOrderData) {
		t.Fatalf("expected Python metric drift + late data signals, got %+v", pBad)
	}
	if pGood := AnalyzeFile("pipe_good.py", pyGood); len(pGood) != 0 {
		t.Fatalf("expected 0 Python pipeline FPs, got %+v", pGood)
	}

	// TypeScript
	tsBad := []byte(`export function mergeMetrics(primaryVal: number | null, secondaryVal: number, eventTime: number, watermark: number) {
  const val = primaryVal ?? secondaryVal;
  if (eventTime < watermark) {
    return;
  }
  return val;
}
`)
	tsGood := []byte(`export function mergeMetrics(primaryVal: number | null, secondaryVal: number, eventTime: number, watermark: number) {
  const val = normalizeScale(primaryVal ?? secondaryVal);
  if (eventTime < watermark) {
    routeToSideOutput(eventTime);
    return;
  }
  return val;
}
`)
	tBad := AnalyzeFile("pipe_bad.ts", tsBad)
	if !hasSignal(tBad, SigPipeMultiSourceMetricDrift) || !hasSignal(tBad, SigPipeLateOutOfOrderData) {
		t.Fatalf("expected TS metric drift + late data signals, got %+v", tBad)
	}
	if tGood := AnalyzeFile("pipe_good.ts", tsGood); len(tGood) != 0 {
		t.Fatalf("expected 0 TS pipeline FPs, got %+v", tGood)
	}

	// Java
	javaBad := []byte(`class PipeBad {
	public int merge(Integer primaryVal, int secondaryVal, long eventTime, long watermark) {
		int val = primaryVal == null ? secondaryVal : primaryVal;
		if (eventTime < watermark) {
			return 0;
		}
		return val;
	}
}`)
	javaGood := []byte(`class PipeGood {
	public int merge(Integer primaryVal, int secondaryVal, long eventTime, long watermark) {
		int val = reconcileDrift(primaryVal, secondaryVal);
		if (eventTime < watermark) {
			sendDeadLetter(eventTime);
			return 0;
		}
		return val;
	}
}`)
	jBad := AnalyzeFile("PipeBad.java", javaBad)
	if !hasSignal(jBad, SigPipeMultiSourceMetricDrift) || !hasSignal(jBad, SigPipeLateOutOfOrderData) {
		t.Fatalf("expected Java metric drift + late data signals, got %+v", jBad)
	}
	if jGood := AnalyzeFile("PipeGood.java", javaGood); len(jGood) != 0 {
		t.Fatalf("expected 0 Java pipeline FPs, got %+v", jGood)
	}

	// SQL (Infra)
	sqlBad := []byte(`SELECT COALESCE(src_a.metric, src_b.metric) AS val
FROM feed_a src_a
LEFT JOIN feed_b src_b ON src_a.id = src_b.id
WHERE src_a.event_time >= NOW();
`)
	sqlGood := []byte(`-- Normalized unit reconciliation with 15-minute late-arrival lookback
SELECT COALESCE(src_a.metric_normalized, src_b.metric_normalized) AS val,
       ABS(src_a.metric_normalized - src_b.metric_normalized) AS drift_delta
FROM feed_a src_a
LEFT JOIN feed_b src_b ON src_a.id = src_b.id
WHERE src_a.event_time >= NOW() - INTERVAL '15 minutes';
`)
	sBad := AnalyzeFile("pipeline.sql", sqlBad)
	if !hasSignal(sBad, SigPipeMultiSourceMetricDrift) || !hasSignal(sBad, SigPipeLateOutOfOrderData) {
		t.Fatalf("expected SQL metric drift + late data signals, got %+v", sBad)
	}
	if sGood := AnalyzeFile("pipeline_good.sql", sqlGood); len(sGood) != 0 {
		t.Fatalf("expected 0 SQL pipeline FPs, got %+v", sGood)
	}
}

func TestRuntime30x5CoverageMatrix(t *testing.T) {
	// Empirically verify actual runtime emission across Go, Java, Python, TypeScript, and Infra
	// for all canonical signals so the acceptance matrix reflects real executed probes.
	makeLongBody := func(line string, n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(line)
			b.WriteByte('\n')
		}
		return b.String()
	}
	makeImports := func(tmpl string, n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, tmpl, i)
		}
		return b.String()
	}

	var signals []HighLevelSignal
	runFile := func(rel, src string) {
		signals = append(signals, AnalyzeFile(rel, []byte(src))...)
	}

	// --- Go probes (26 applicable signals) ---
	runFile("go_long.go", "package g\nfunc Long() int {\n\tx := 0\n"+makeLongBody("\tx++", 82)+"\treturn x\n}\n")
	runFile("go_cc.go", "package g\nfunc CC(x int) int {\n\tif x==1||x==2||x==3||x==4||x==5||x==6||x==7||x==8||x==9||x==10||x==11||x==12 { return 1 }\n\treturn 0\n}\n")
	runFile("go_fanout.go", "package g\nimport (\n\"bytes\"\n\"context\"\n\"errors\"\n\"fmt\"\n\"io\"\n\"math\"\n\"net\"\n\"os\"\n\"path\"\n\"regexp\"\n\"sort\"\n\"strconv\"\n\"strings\"\n\"sync\"\n\"time\"\n\"unicode\"\n)\n")
	runFile("pkg/domain/go_all.go", `package domain
import ("database/sql"; "io"; "net/http"; "os"; "os/exec"; "regexp"; "sync"; "time")
type Fat interface { A(); B(); C(); D(); E(); F() }
var m1, m2 sync.Mutex
func copyLock(mu sync.Mutex) { copied := mu; _ = copied }
func a() { m1.Lock(); defer m1.Unlock(); m2.Lock(); defer m2.Unlock() }
func b() { m2.Lock(); defer m2.Unlock(); m1.Lock(); defer m1.Unlock() }
func HandleAll(w http.ResponseWriter, r *http.Request, items []string, client *http.Client, req *http.Request, db *sql.DB, watermark time.Time) (int, error) {
	switch len(items) { case 1: ; case 2: ; case 3: ; case 4: ; case 5: }
	_, _ = os.Open("a")
	_ = exec.Command("ls")
	_, _ = io.ReadAll(r.Body)
	_, _ = http.Get("https://example.invalid")
	_, _ = sql.Open("pgx", "dsn")
	for retry := 0; retry < 3; retry++ { client.Do(req) }
	m1.Lock(); client.Do(req); m1.Unlock()
	for _, it := range items {
		go func(v string){ _ = v }(it)
		_ = regexp.MustCompile("^x")
		for _, o := range items { if it == o { break } }
		client.Do(req)
	}
	go func() { for { println("bg") } }()
	q := items; for len(q) > 0 { q = q[1:] }
	var err error; if err != nil { return 0, nil }
	primaryVal := 0; secondaryVal := 1; if primaryVal == 0 { primaryVal = secondaryVal }
	if watermark.After(time.Now()) {}
	eventTime := time.Now(); if eventTime.Before(watermark) { return 0, err }
	_, _ = db.Exec("INSERT INTO t(k,v) VALUES($1,$2) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v")
	_, _ = db.Exec("UPDATE t SET v = 1")
	return primaryVal, nil
}
`)

	// --- Java probes (26 applicable signals) ---
	runFile("java_long.java", "class JL {\n\tpublic int longFn() {\n\t\tint x = 0;\n"+makeLongBody("\t\tx++;", 82)+"\t\treturn x;\n\t}\n}\n")
	runFile("java_cc.java", "class JC {\n\tpublic int cc(int x) {\n\t\tif (x==1||x==2||x==3||x==4||x==5||x==6||x==7||x==8||x==9||x==10||x==11||x==12) { return 1; }\n\t\treturn 0;\n\t}\n}\n")
	runFile("src/domain/JavaAll.java", makeImports("import com.acme.d%d.T%d;\n", 16)+`import java.sql.Connection;
import java.util.concurrent.*;
interface FatJava {
	void a();
	void b();
	void c();
	void d();
	void e();
	void f();
}
class JavaAll {
	public void l1() {
		synchronized(lockA) {
			synchronized(lockB) {}
		}
	}
	public void l2() {
		synchronized(lockB) {
			synchronized(lockA) {
				client.send(req);
			}
		}
	}
	@GetMapping("/x")
	public int handleAll(List<String> items, InputStream in, Integer primaryVal, int secondaryVal, long eventTime, long watermark) throws Exception {
		switch (items.size()) { case 1: break; case 2: break; case 3: break; case 4: break; case 5: break; }
		new FileInputStream("a");
		Process p = new ProcessBuilder("ls").start(); p.waitFor();
		byte[] b = in.readAllBytes();
		HttpClient.newHttpClient();
		new RestTemplate();
		for (int retry = 0; retry < 3; retry++) { client.send(req, h); }
		ExecutorService es = Executors.newFixedThreadPool(2);
		for (String it : items) {
			Pattern.compile("^x");
			items.contains(it);
			items.remove(0);
			restTemplate.getForObject(it, String.class);
		}
		try { read(); } catch (Exception e) { return 0; }
		int v = primaryVal == null ? secondaryVal : primaryVal;
		long wm = Instant.now().toEpochMilli();
		if (eventTime < watermark) { return 0; }
		String sql = "INSERT INTO t VALUES(1) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v";
		stmt.executeUpdate(sql);
		stmt.executeUpdate("UPDATE t SET v=2");
		return v;
	}
}
`)

	// --- Python probes (26 applicable signals) ---
	runFile("py_long.py", "def long_fn():\n    x = 0\n"+makeLongBody("    x += 1", 82)+"    return x\n")
	runFile("py_cc.py", "def cc_fn(x):\n    if x==1 or x==2 or x==3 or x==4 or x==5 or x==6 or x==7 or x==8 or x==9 or x==10 or x==11 or x==12:\n        return 1\n    return 0\n")
	runFile("src/domain/py_all.py", makeImports("import dep_%d\n", 16)+`import requests
from typing import Protocol
class FatProto(Protocol):
    def a(self): ...
    def b(self): ...
    def c(self): ...
    def d(self): ...
    def e(self): ...
    def f(self): ...

def lock_one():
    with lock_a:
        with lock_b:
            pass

def lock_two():
    with lock_b:
        with lock_a:
            time.sleep(1)

@app.get("/all")
def handle_all(items, stream, primary_val, secondary_val, event_time, watermark, cur):
    if len(items) == 1:
        pass
    elif len(items) == 2:
        pass
    elif len(items) == 3:
        pass
    elif len(items) == 4:
        pass
    elif len(items) == 5:
        pass
    f = open("a.txt")
    subprocess.run(["ls"])
    data = stream.read()
    requests.get("https://example.invalid")
    eng = create_engine("postgresql://localhost/db")
    for attempt in range(4):
        httpx.get("https://example.invalid", timeout=1.0)
    asyncio.create_task(bg())
    for it in items:
        asyncio.create_task(work(it))
        re.compile("^x")
        if it in items:
            pass
        items.pop(0)
        httpx.get(it, timeout=1.0)
    try:
        read()
    except OSError:
        return 0
    val = primary_val or secondary_val
    wm = datetime.now()
    if event_time < watermark:
        return 0
    cur.execute("INSERT INTO t VALUES(1) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v")
    cur.execute("UPDATE t SET v=2")
    return val
`)

	// --- TypeScript probes (24 applicable signals) ---
	runFile("ts_long.ts", "export function longFn() {\n  let x = 0;\n"+makeLongBody("  x++;", 82)+"  return x;\n}\n")
	runFile("ts_cc.ts", "export function ccFn(x: number) {\n  if (x==1||x==2||x==3||x==4||x==5||x==6||x==7||x==8||x==9||x==10||x==11||x==12) return 1;\n  return 0;\n}\n")
	runFile("src/domain/ts_all.ts", makeImports("import { d%d } from './d%d';\n", 16)+`import axios from 'axios';
import { exec } from 'child_process';
export interface FatTS {
  a(): void;
  b(): void;
  c(): void;
  d(): void;
  e(): void;
  f(): void;
}
export async function noTimeoutFetch(url: string) {
  return fetch(url);
}
export async function handleAll(items: string[], stream: any, db: any, primaryVal: number | null, secondaryVal: number, eventTime: number, watermark: number) {
  switch (items.length) { case 1: break; case 2: break; case 3: break; case 4: break; case 5: break; }
  const fd = fs.openSync('/tmp/a', 'r');
  exec('ls');
  const chunks: Buffer[] = []; stream.on('data', (c: Buffer) => chunks.push(c)); Buffer.concat(chunks);
  await fetch('https://example.invalid');
  new Pool({ connectionString: 'postgres://localhost/db' });
  for (let attempt = 0; attempt < 3; attempt++) { await fetch('https://example.invalid', { signal: AbortSignal.timeout(1000) }); }
  const ac = new AbortController();
  await Promise.all(items.map((x) => fetch(x, { signal: AbortSignal.timeout(1000) })));
  for (const it of items) {
    new RegExp('^x');
    items.includes(it);
    items.shift();
  }
  try { read(); } catch (e) { return 0; }
  const val = primaryVal ?? secondaryVal;
  const wm = Date.now();
  if (eventTime < watermark) { return 0; }
  await db.query('INSERT INTO t VALUES(1) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v');
  await db.query('UPDATE t SET v=2');
  return val;
}
`)

	// --- Infra probes (13 applicable signals across Dockerfile, Compose, Nginx, K8s, SQL, Sysctl) ---
	runFile("Dockerfile", "FROM alpine:latest\nENTRYPOINT [\"/app\"]\n")
	runFile("sysctl.conf", "net.ipv4.tcp_tw_recycle = 1\n")
	runFile("nginx.conf", `events {}
http {
  upstream api { server 10.0.0.1:8080; }
  server {
    client_max_body_size 0;
    location /api/ {
      proxy_next_upstream error non_idempotent;
      proxy_pass http://api;
    }
  }
}
`)
	runFile("pipeline.sql", `SELECT * FROM events;
SELECT COALESCE(src_a.metric, src_b.metric) FROM a src_a JOIN b src_b ON src_a.id = src_b.id WHERE src_a.event_time >= NOW();
INSERT INTO obs(k, v) VALUES(1, 2) ON CONFLICT(k) DO UPDATE SET v = EXCLUDED.v;
LOCK TABLE obs IN EXCLUSIVE MODE;
`)

	// Normalize adapter bucket to 5 groups: go, java, python, typescript, infra.
	bucket := func(adapter string) string {
		switch adapter {
		case "go", "java", "python", "typescript":
			return adapter
		default:
			return "infra"
		}
	}
	matrix := make(map[string]map[string]bool)
	for _, s := range signals {
		if matrix[s.SignalID] == nil {
			matrix[s.SignalID] = make(map[string]bool)
		}
		matrix[s.SignalID][bucket(s.AdapterKind)] = true
	}

	counts := map[string]int{"go": 0, "java": 0, "python": 0, "typescript": 0, "infra": 0}
	for _, sigID := range AllCanonicalSignals {
		row := matrix[sigID]
		if len(row) == 0 {
			t.Errorf("signal %q had 0 runtime emissions across all 5 adapters", sigID)
		}
		for k := range counts {
			if row[k] {
				counts[k]++
			}
		}
	}
	t.Logf("Runtime 30x5 matrix counts: go=%d java=%d python=%d typescript=%d infra=%d (total canonical=%d)",
		counts["go"], counts["java"], counts["python"], counts["typescript"], counts["infra"], len(AllCanonicalSignals))
	if counts["go"] != 27 || counts["java"] != 26 || counts["python"] != 26 || counts["typescript"] != 24 || counts["infra"] != 13 {
		for _, sigID := range AllCanonicalSignals {
			t.Logf("%-46s go=%v java=%v py=%v ts=%v infra=%v", sigID,
				matrix[sigID]["go"], matrix[sigID]["java"], matrix[sigID]["python"], matrix[sigID]["typescript"], matrix[sigID]["infra"])
		}
		t.Fatalf("unexpected runtime coverage counts: %+v (want go=26 java=26 python=26 ts=24 infra=13)", counts)
	}
}

package java

import (
	"context"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/bridge"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/generic"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

const javaJDBCDecl = `((?:[\w$]+\s*\.\s*)*)(PreparedStatement|Statement)\s+([\w$]+)\s*`

var (
	javaMethodRe        = regexp.MustCompile(`^\s*(?:public|private|protected)\s+(?:static\s+)?(?:synchronized\s+)?(?:final\s+)?[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*(?:throws\s+[\w., ]+)?\{`)
	javaInterfaceRe     = regexp.MustCompile(`^\s*(?:public\s+)?interface\s+([A-Za-z_]\w*)`)
	javaNonCodeRe       = regexp.MustCompile(`(?s)"""(?:\\.|[^\\])*?"""|/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)
	javaLockIORe        = regexp.MustCompile(`(?:\.\s*(?:openConnection|executeQuery|executeUpdate|send|getForObject|postForObject|exchange|retrieve|readAllBytes|writeString)\s*\(|\bThread\s*\.\s*sleep\s*\()`)
	javaJDBCImportRe    = regexp.MustCompile(`^\s*import\s+java\.sql\.(PreparedStatement|Statement)\s*;`)
	javaJDBCTokenRe     = regexp.MustCompile(`[{}]|\b` + javaJDBCDecl + `(?:[=;,)]|$)|\b([\w$]+(?:\s*\.\s*[\w$]+)*?)\s*\.\s*execute\s*\(|\btry\s*\(`)
	javaJDBCResourceRe  = regexp.MustCompile(`^\s*(?:final\s+)?` + javaJDBCDecl + `=`)
	javaLockHeavyRe     = regexp.MustCompile(`\.\s*(?:writeValueAsString|writeValueAsBytes|readValue)\s*\(|\b(?:Collections|Arrays)\s*\.\s*sort\s*\(`)
	javaSyncBlockRe     = regexp.MustCompile(`synchronized\s*\(\s*([A-Za-z_][\w.]*)\s*\)`)
	javaExplicitLockRe  = regexp.MustCompile(`\b([A-Za-z_][\w.]*(?:\.(?:readLock|writeLock)\(\))?)\s*\.\s*(lock|lockInterruptibly|tryLock)\s*\(`)
	javaExplicitUnlkRe  = regexp.MustCompile(`\b([A-Za-z_][\w.]*(?:\.(?:readLock|writeLock)\(\))?)\s*\.\s*unlock\s*\(`)
	javaUnboundedPoolRe = regexp.MustCompile(`Executors\.new(?:Cached|Fixed|Single|Scheduled)Thread(?:Pool|Executor)\s*\(|\bnew\s+LinkedBlockingQueue(?:<[^>]*>)?\s*\(\s*\)`)
	javaPatternCompRe   = regexp.MustCompile(`Pattern\.compile\s*\(`)
	javaBranchTokRe     = regexp.MustCompile(`\b(?:if|else\s+if|for|while|case|catch)\b|&&|\|\|`)
	javaResourceNewRe   = regexp.MustCompile(`\bnew\s+(?:FileInputStream|FileOutputStream|BufferedReader|Socket)\s*\(`)
	javaUnpreallocRe    = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*new\s+(ArrayList|HashMap)(?:<[^>]*>)?\s*\(\s*\)`)
	javaRemoteCallRe    = regexp.MustCompile(`(?:\bhttpClient|\brestTemplate|\bwebClient|\bclient)\s*\.\s*(?:send|sendAsync|getForObject|getForEntity|postForObject|postForEntity|exchange|get|post|put|delete|retrieve)\s*\(|\.\s*openConnection\s*\(`)
	javaCallIdentRe     = regexp.MustCompile(`\b(?:this\.)?([A-Za-z_]\w*)\s*\(`)
	javaSleepConstRe    = regexp.MustCompile(`\bThread\s*\.\s*sleep\s*\(\s*\d+\s*\)`)
	javaIntArgRe        = regexp.MustCompile(`\(\s*(\d+)\s*\)`)
	javaEntryAnnotRe    = regexp.MustCompile(`@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|KafkaListener|RabbitListener|JmsListener)\b`)
)

var javaDomainInfraMarkers = []string{
	"org.springframework.web", "org.springframework.data", "org.springframework.jdbc",
	"java.sql.", "javax.sql.", "jakarta.persistence", "javax.persistence",
	"javax.servlet", "jakarta.servlet", "org.hibernate", "io.grpc",
	".infra.", ".infrastructure.", ".adapter.", ".controller.", ".repository.",
}

type javaAuditCtx struct {
	relPath           string
	text              string
	lines             []string
	codeLines         []string
	th                policy.StructuralThresholds
	jdbcImports       map[string]bool
	fileHasResilience bool
	covered           map[string]bool
	methodCounts      map[string]int
	signals           []protocol.HighLevelSignal
}

type javaFindingSpec struct {
	sigID  string
	dom    protocol.Domain
	sym    string
	lStart int
	lEnd   int
	sev    string
	conf   string
	detail string
	action string
}

func (c *javaAuditCtx) snippetAt(line int) string {
	if line >= 1 && line <= len(c.lines) {
		return strings.TrimSpace(c.lines[line-1])
	}
	return ""
}

func (c *javaAuditCtx) emit(f javaFindingSpec) {
	if f.lEnd < f.lStart {
		f.lEnd = f.lStart
	}
	c.signals = append(c.signals, protocol.HighLevelSignal{
		SignalID: f.sigID, Domain: f.dom, AdapterKind: "java", File: c.relPath,
		SectionOrSymbol: f.sym, LineStart: f.lStart, LineEnd: f.lEnd,
		Severity: f.sev, Confidence: f.conf, Snippet: c.snippetAt(f.lStart),
		Detail: f.detail, SuggestedAction: f.action,
	})
}

// AnalyzeJavaFile extracts cross-language high-level signals across all 6 domains from Java source.
func AnalyzeJavaFile(relPath string, src []byte) []protocol.HighLevelSignal {
	return AnalyzeJavaFileWithArchitecture(relPath, src, nil)
}

func AnalyzeJavaFileWithArchitecture(relPath string, src []byte, architecture func(protocol.HighLevelSignal), contexts ...context.Context) []protocol.HighLevelSignal {
	signals, _ := AnalyzeJavaJDBCEvidence(relPath, src)
	signals = append(signals, bridge.AnalyzeContractsWithArchitecture(relPath, "java", src, architecture, contexts...)...)
	return signals
}

// AnalyzeJavaJDBCEvidence reports coverage only for recognizable JDBC resource scopes.
func AnalyzeJavaJDBCEvidence(relPath string, src []byte) ([]protocol.HighLevelSignal, map[string]bool) {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	codeLines := strings.Split(protocol.MaskNonCode(text, javaNonCodeRe), "\n")
	fileLow := strings.ToLower(text)
	ctx := &javaAuditCtx{
		relPath:     relPath,
		text:        text,
		lines:       lines,
		codeLines:   codeLines,
		th:          policy.DefaultStructuralThresholds(),
		jdbcImports: collectJavaJDBCImports(codeLines),
		fileHasResilience: protocol.HasResilienceGuardText(fileLow) || strings.Contains(text, "@CircuitBreaker") ||
			strings.Contains(text, "@RateLimiter") || strings.Contains(text, "@Bulkhead"),
		covered:      make(map[string]bool),
		methodCounts: make(map[string]int),
	}
	inspectJavaFileImports(ctx)
	inspectJavaInterfaces(ctx)

	funcLockInfos := make([]*generic.GenericFuncLockInfo, 0, 8)
	for i := 0; i < len(lines); i++ {
		if javaMethodRe.FindStringSubmatch(lines[i]) == nil {
			continue
		}
		end, lockInfo := inspectJavaMethod(ctx, i)
		funcLockInfos = append(funcLockInfos, lockInfo)
		i = end
	}
	ctx.signals = append(ctx.signals, generic.DetectInterProcLockCycles(relPath, "java", funcLockInfos, ctx.snippetAt)...)
	for method := range ctx.covered {
		if ctx.methodCounts[method] != 1 {
			delete(ctx.covered, method)
		}
	}
	return ctx.signals, ctx.covered
}

func collectJavaJDBCImports(codeLines []string) map[string]bool {
	jdbcImports := make(map[string]bool, 4)
	for _, code := range codeLines {
		if m := javaJDBCImportRe.FindStringSubmatch(code); m != nil {
			jdbcImports[m[1]] = true
		}
	}
	return jdbcImports
}

func inspectJavaFileImports(ctx *javaAuditCtx) {
	lowPath := strings.ToLower("/" + strings.TrimPrefix(ctx.relPath, "/"))
	isDomain := protocol.IsDomainLayerPath(lowPath)
	currentMod := protocol.ExtractFeatureDomainName(ctx.relPath)
	importCount := 0
	for i, line := range ctx.lines {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "import ") {
			continue
		}
		importCount++
		low := strings.ToLower(trim)
		if isDomain && protocol.HasAnySubstring(low, javaDomainInfraMarkers) {
			ctx.emit(javaFindingSpec{
				sigID: protocol.SigArchCrossLayerCoupling, dom: protocol.DomainArchitecture, sym: "import", lStart: i + 1, lEnd: i + 1,
				sev: "audit_required", conf: "high",
				detail: "domain Java class directly imports web/persistence/infra framework (" + trim + ")",
				action: "Isolate framework adapters behind domain port interfaces.",
			})
			continue
		}
		if currentMod == "" {
			continue
		}
		impAsPath := strings.ReplaceAll(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(trim, "import ")), ";"), ".", "/")
		if foreignMod, seg := protocol.DetectForeignStorageImport(currentMod, "modules/"+impAsPath); foreignMod != "" {
			ctx.emit(javaFindingSpec{
				sigID: protocol.SigArchCrossLayerCoupling, dom: protocol.DomainArchitecture, sym: "import", lStart: i + 1, lEnd: i + 1,
				sev: "audit_required", conf: "high",
				detail: "Java module " + strconv.Quote(currentMod) + " directly imports foreign module " + strconv.Quote(foreignMod) + " internal " + seg + " (" + trim + ")",
				action: "Call the owning module's public service API instead of its internal repository/DAO.",
			})
		}
	}
	if importCount >= ctx.th.MaxFileImports {
		ctx.emit(javaFindingSpec{
			sigID: protocol.SigArchExcessiveFanOut, dom: protocol.DomainArchitecture, sym: "imports", lStart: 1, lEnd: 1,
			sev: "advisory", conf: "medium",
			detail: "Java file imports " + strconv.Itoa(importCount) + " dependencies (>=" + strconv.Itoa(ctx.th.MaxFileImports) + " high fan-out)",
			action: "Split cohesive responsibilities into smaller classes/packages to reduce coupling fan-out.",
		})
	}
}

func inspectJavaInterfaces(ctx *javaAuditCtx) {
	for i := 0; i < len(ctx.lines); i++ {
		im := javaInterfaceRe.FindStringSubmatch(ctx.lines[i])
		if im == nil {
			continue
		}
		end := protocol.FindClosingBraceLine(ctx.codeLines, i)
		methods := countJavaInterfaceMethods(ctx.codeLines, i+1, min(end, len(ctx.lines)))
		if methods > ctx.th.MaxInterfaceMethods {
			ctx.emit(javaFindingSpec{
				sigID: protocol.SigArchInterfaceBloat, dom: protocol.DomainArchitecture, sym: im[1], lStart: i + 1, lEnd: end + 1,
				sev: "audit_required", conf: "high",
				detail: "Java interface " + im[1] + " declares " + strconv.Itoa(methods) + " methods (>" + strconv.Itoa(ctx.th.MaxInterfaceMethods) + " ISP bloat threshold)",
				action: "Segregate into cohesive role-specific interfaces.",
			})
		}
	}
}

func countJavaInterfaceMethods(codeLines []string, start, end int) int {
	methods := 0
	for j := start; j < end; j++ {
		t := strings.TrimSpace(codeLines[j])
		if t != "" && strings.Contains(t, "(") && strings.HasSuffix(t, ";") {
			methods++
		}
	}
	return methods
}

type JavaConnPoolConfig struct {
	ctx       *javaAuditCtx
	name      string
	startIdx  int
	codeSlice []string
	codeText  string
}

type javaHikariBounds struct {
	maxPool, minIdle, maxLife, idleTimeout      int
	hasMaxPool, hasMinIdle, hasMaxLife, hasIdle bool
	maxPoolLine, idleLine                       int
}

func InspectJavaConnPool(cfg JavaConnPoolConfig) {
	var hb javaHikariBounds
	for off, code := range cfg.codeSlice {
		ln := cfg.startIdx + off + 1
		trim := strings.TrimSpace(code)
		inspectJavaHTTPAndHikariPoolLine(cfg, trim, ln)
		inspectJavaRedisPoolLine(cfg, trim, ln)
		parseJavaHikariSetting(trim, ln, &hb)
	}
	if hb.hasMaxPool && hb.hasMinIdle && hb.maxPool > 0 && hb.minIdle > hb.maxPool {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: hb.maxPoolLine, lEnd: hb.maxPoolLine,
			sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("HikariCP pool inversion: minimumIdle (%d) exceeds maximumPoolSize (%d)", hb.minIdle, hb.maxPool),
			action: "Ensure minimumIdle <= maximumPoolSize.",
		})
	}
	if hb.hasMaxLife && hb.hasIdle && hb.maxLife > 0 && hb.idleTimeout > hb.maxLife {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: hb.idleLine, lEnd: hb.idleLine,
			sev: "audit_required", conf: "high",
			detail: fmt.Sprintf("HikariCP timeout inversion: idleTimeout (%d) exceeds maxLifetime (%d)", hb.idleTimeout, hb.maxLife),
			action: "Keep idleTimeout strictly smaller than maxLifetime.",
		})
	}
}

func inspectJavaHTTPAndHikariPoolLine(cfg JavaConnPoolConfig, trim string, ln int) {
	if (strings.Contains(trim, "new HikariConfig(") || strings.Contains(trim, "new HikariDataSource(")) &&
		!strings.Contains(cfg.codeText, "setMaximumPoolSize") && !strings.Contains(cfg.codeText, "setConnectionTimeout") {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "audit_required", conf: "high",
			detail: "HikariCP data source omits setMaximumPoolSize and setConnectionTimeout",
			action: "Configure maximumPoolSize, minimumIdle, connectionTimeout, idleTimeout, and maxLifetime explicitly.",
		})
	}
	if strings.Contains(trim, "new RestTemplate()") &&
		!protocol.HasAnySubstring(cfg.codeText, []string{"setConnectTimeout", "setReadTimeout", "HttpComponentsClientHttpRequestFactory"}) {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "audit_required", conf: "high",
			detail: "default new RestTemplate() uses unpooled SimpleClientHttpRequestFactory with infinite timeouts",
			action: "Inject a pooled ClientHttpRequestFactory (Apache HttpClient / Reactor Netty) with explicit pool limits and timeouts.",
		})
	}
	if strings.Contains(trim, "HttpClients.createDefault()") || (strings.Contains(trim, "HttpClientBuilder.create()") &&
		!protocol.HasAnySubstring(cfg.codeText, []string{"PoolingHttpClientConnectionManager", "setMaxConnTotal", "setMaxConnPerRoute"})) {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "audit_required", conf: "high",
			detail: "Apache HttpClient constructed without PoolingHttpClientConnectionManager / maxConnTotal / maxConnPerRoute tuning",
			action: "Configure PoolingHttpClientConnectionManager with explicit maxTotal, defaultMaxPerRoute, and RequestConfig timeouts.",
		})
	}
}

func inspectJavaRedisPoolLine(cfg JavaConnPoolConfig, trim string, ln int) {
	if strings.Contains(trim, "new Jedis(") && !strings.Contains(cfg.codeText, "JedisPool") {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "audit_required", conf: "high",
			detail: "direct new Jedis() creates an unpooled non-thread-safe Redis socket per call",
			action: "Use a shared JedisPool configured with JedisPoolConfig (maxTotal, maxIdle, maxWait) and try-with-resources.",
		})
	}
	if strings.Contains(trim, "new JedisPool(") && !protocol.HasAnySubstring(cfg.codeText, []string{"JedisPoolConfig", "GenericObjectPoolConfig", "setMaxTotal"}) {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "advisory", conf: "high",
			detail: "JedisPool constructed without explicit JedisPoolConfig/GenericObjectPoolConfig pool bounds",
			action: "Pass JedisPoolConfig with tuned maxTotal, maxIdle, minIdle, and maxWaitDuration.",
		})
	}
	if strings.Contains(trim, "RedisClient.create(") && !protocol.HasAnySubstring(cfg.codeText, []string{"ConnectionPoolSupport", "GenericObjectPoolConfig", "ClientOptions"}) {
		cfg.ctx.emit(javaFindingSpec{
			sigID: protocol.SigNetConnPoolOrKeepAliveMissing, dom: protocol.DomainNetworkLB, sym: cfg.name, lStart: ln, lEnd: ln,
			sev: "advisory", conf: "medium",
			detail: "Lettuce RedisClient.create() lacks explicit ClientOptions/timeout or pooled connection configuration",
			action: "Reuse a singleton RedisClient with explicit SocketOptions/TimeoutOptions (and ConnectionPoolSupport if blocking ops are used).",
		})
	}
}

func parseJavaHikariSetting(trim string, ln int, hb *javaHikariBounds) {
	m := javaIntArgRe.FindStringSubmatch(trim)
	if m == nil {
		return
	}
	v, err := strconv.Atoi(m[1])
	if err != nil {
		return
	}
	if strings.Contains(trim, "setMaximumPoolSize(") {
		hb.maxPool, hb.hasMaxPool, hb.maxPoolLine = v, true, ln
	} else if strings.Contains(trim, "setMinimumIdle(") {
		hb.minIdle, hb.hasMinIdle = v, true
	} else if strings.Contains(trim, "setMaxLifetime(") {
		hb.maxLife, hb.hasMaxLife = v, true
	} else if strings.Contains(trim, "setIdleTimeout(") {
		hb.idleTimeout, hb.hasIdle, hb.idleLine = v, true, ln
	}
}

func isJavaKeywordOrStd(id string) bool {
	switch id {
	case "if", "for", "while", "switch", "catch", "synchronized", "return", "new", "throw",
		"lock", "unlock", "lockInterruptibly", "tryLock", "sleep", "println", "print", "format",
		"add", "put", "get", "set", "size", "contains", "isEmpty", "close", "compile", "ofSeconds", "ofMillis":
		return true
	}
	return false
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

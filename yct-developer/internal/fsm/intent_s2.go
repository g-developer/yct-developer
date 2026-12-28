package fsm

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

// PreEditProactiveMatch captures proactive cross-language S2 cards and scenes matched from
// file path patterns + pre-edit content/symbol/config features before editing begins.
type PreEditProactiveMatch struct {
	Signals   []string
	SceneTags []string
	Cards     []tokenize.CardV2
	Playbooks []tokenize.PlaybookV2
}

type preEditFeatureRule struct {
	name            string
	langFilter      []string // empty means any supported language/infra
	pathKeywords    []string
	contentPatterns []*regexp.Regexp
	signals         []string
	sceneTags       []string
}

var preEditFeatureRules = []preEditFeatureRule{
	{
		name:         "concurrency_locks",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"lock", "mutex", "conc", "sync"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\bsync\.(?:RW)?Mutex\b|\.Lock\s*\(|\bsynchronized\b|\bReentrant(?:ReadWrite)?Lock\b|\bthreading\.(?:R)?Lock\b|\basyncio\.Lock\b|\bMutex\b`),
		},
		signals:   []string{crosslang.SigConcIOUnderLock, crosslang.SigConcLockOrderInversion},
		sceneTags: []string{"concurrency.lock_granularity_and_io"},
	},
	{
		name:         "concurrency_workers_tasks",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"worker", "queue", "scheduler", "dispatcher", "async", "pool"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\bgo\s+func\b|\berrgroup\b|\bExecutorService\b|\bCompletableFuture\b|\bThreadPoolExecutor\b|\basyncio\.create_task\b|\bPromise\.all\b|\bworker_threads\b|\bSemaphore\b`),
		},
		signals:   []string{crosslang.SigConcUnboundedQueueOrTasks, crosslang.SigConcTaskLeakOrNoCancel},
		sceneTags: []string{"concurrency.worker_pool_and_backpressure"},
	},
	{
		name:         "network_pool_client",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"client", "http", "transport", "datasource", "dbpool", "connpool", "rpc", "grpc"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\bhttp\.Client\b|\bhttp\.Transport\b|\bSetMaxOpenConns\b|\bHikari(?:Config|DataSource)\b|\bDataSource\b|\bConnectionPool\b|\brequests\.(?:get|post|put|delete|request|Session)\b|\bhttpx\.\b|\baiohttp\b|\bfetch\s*\(|\baxios\b|\bundici\b|\bRestTemplate\b|\bWebClient\b|\bpgxpool\b`),
		},
		signals:   []string{crosslang.SigNetMissingTimeout, crosslang.SigNetConnPoolOrKeepAliveMissing},
		sceneTags: []string{"resilience.timeout_and_retry", "performance.connection_pool_sizing"},
	},
	{
		name:         "resilience_retry_circuit",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"retry", "backoff", "circuit", "breaker", "resilience", "ratelimit", "gateway"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\bretry\b|\bbackoff\b|\btenacity\b|\bresilience4j\b|\bcircuit[_-]?breaker\b|\bbulkhead\b|\bRateLimiter\b|\bjitter\b`),
		},
		signals:   []string{crosslang.SigNetRetryStormOrNoBackoff, crosslang.SigNetMissingCircuitOrBackpressure},
		sceneTags: []string{"resilience.timeout_and_retry", "resilience.circuit_breaker_and_bulkhead"},
	},
	{
		name:         "architecture_layering",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"/domain/", "/kernel/", "/adapter/", "/adapters/", "/repository/", "/repo/", "/port/", "/ports/", "domain/", "adapter/", "adapters/", "repository/"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`\b(?:Repository|Adapter|UseCase|DomainService)\b`),
		},
		signals:   []string{crosslang.SigArchCrossLayerCoupling, crosslang.SigArchInterfaceBloat},
		sceneTags: []string{"refactoring.module_boundary_and_decoupling"},
	},
	{
		name:         "architecture_strategy_dispatch",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"dispatch", "strategy", "router", "routing", "policy", "evaluator", "classifier", "selector", "processor", "attribution"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b\w*Strategy\b|\bswitch\b[\s\S]{0,600}\bcase\b[\s\S]{0,300}\bcase\b[\s\S]{0,300}\bcase\b|\belse\s+if\b[\s\S]{0,400}\belse\s+if\b|\belif\b[\s\S]{0,400}\belif\b`),
		},
		signals:   []string{crosslang.SigArchLargeBranchChain, crosslang.SigArchHighCyclomaticComplexity},
		sceneTags: []string{"refactoring.module_boundary_and_decoupling", "contract.state_machine_exhaustiveness"},
	},
	{
		name:         "performance_prealloc_hot_loop",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"collect", "batch", "transform", "codec", "encode", "decode", "parse", "alloc", "prealloc", "buffer", "aggregate", "indexer", "scanner"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:for|while)\b[\s\S]{0,400}(?:\bappend\s*\(|\.add\s*\(|\.push\s*\(|\bbytes\.Buffer\b|\bstrings\.Builder\b|\bStringBuilder\b|\bregexp\.(?:Must)?Compile\b|\bPattern\.compile\b|\bre\.compile\b|\bnew\s+RegExp\b)|\b(?:bytes\.Buffer|strings\.Builder|StringBuilder|sync\.Pool)\b`),
		},
		signals:   []string{crosslang.SigAlgoRepeatedAllocInHotLoop, crosslang.SigAlgoNestedLookupInLoop, crosslang.SigAlgoLargeContainerDegrade},
		sceneTags: []string{"performance.batch_and_n_plus_1", "performance.memory_and_pool_reuse"},
	},
	{
		name:         "linux_subprocess_pipe_stream",
		langFilter:   []string{"go", "java", "python", "typescript"},
		pathKeywords: []string{"subprocess", "runner", "shell", "pipe"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`\bexec\.Command(?:Context)?\b|\bsubprocess\.(?:Popen|run|call|check_output)\b|\bProcessBuilder\b|\bchild_process\b|\bos\.popen\b|\bio\.ReadAll\b|\bFileInputStream\b`),
		},
		signals:   []string{crosslang.SigLinuxUnboundedPipeProcess, crosslang.SigLinuxFDOrResourceLeak, crosslang.SigLinuxUnboundedMemoryOrIO},
		sceneTags: []string{"concurrency.subprocess_and_pipe", "performance.streaming_and_payload_bounds"},
	},
	{
		name:         "infra_container_compose",
		langFilter:   []string{"dockerfile", "docker_compose"},
		pathKeywords: []string{"dockerfile", "docker-compose", "compose."},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?im)^\s*(?:FROM\s+|services:\s*$|healthcheck:|deploy:|stop_grace_period:|privileged:)`),
		},
		signals:   []string{crosslang.SigLinuxContainerCgroupOOM, crosslang.SigNetLBHealthcheckOrDrainRisk},
		sceneTags: []string{"deploy.container_and_runtime_limits", "observability.healthcheck_and_readiness", "resilience.graceful_shutdown_and_drain"},
	},
	{
		name:         "infra_nginx_upstream",
		langFilter:   []string{"nginx"},
		pathKeywords: []string{"nginx"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:upstream\s+\S+|proxy_pass|proxy_connect_timeout|proxy_read_timeout|keepalive\s+\d+)\b`),
		},
		signals:   []string{crosslang.SigNetLBHealthcheckOrDrainRisk, crosslang.SigNetConnPoolOrKeepAliveMissing},
		sceneTags: []string{"observability.healthcheck_and_readiness", "resilience.graceful_shutdown_and_drain", "resilience.timeout_and_retry"},
	},
	{
		name:         "infra_kubernetes",
		langFilter:   []string{"kubernetes"},
		pathKeywords: []string{"k8s/", "kubernetes/", "manifests/", "deploy/", "helm/"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:apiVersion:|readinessProbe|livenessProbe|preStop|terminationGracePeriodSeconds|resources:\s*\n|\bDeployment\b|\bStatefulSet\b)`),
		},
		signals:   []string{crosslang.SigLinuxContainerCgroupOOM, crosslang.SigNetLBHealthcheckOrDrainRisk},
		sceneTags: []string{"deploy.container_and_runtime_limits", "observability.healthcheck_and_readiness", "resilience.graceful_shutdown_and_drain"},
	},
	{
		name:         "infra_sysctl",
		langFilter:   []string{"sysctl"},
		pathKeywords: []string{"sysctl"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:vm\.overcommit|vm\.swappiness|net\.core\.somaxconn|net\.ipv4\.tcp_|fs\.file-max|kernel\.panic)\b`),
		},
		signals:   []string{crosslang.SigLinuxKernelSysctlRisk},
		sceneTags: []string{"deploy.container_and_runtime_limits"},
	},
	{
		name:         "sql_migration_and_pipeline",
		langFilter:   []string{"sql", "go", "java", "python", "typescript"},
		pathKeywords: []string{"migrations/", "migration/", "schema/", "pipeline", "watermark", "ingest", "replay"},
		contentPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|ON\s+CONFLICT|MERGE\s+INTO|idempotency_key|watermark)\b`),
		},
		signals:   []string{crosslang.SigPipeIdempotencyKeyOverwrite, crosslang.SigPipeDirtyWriteIsolation},
		sceneTags: []string{"storage.schema_migration", "storage.tx_and_locking"},
	},
}

// MatchPreEditProactiveS2 inspects repo-relative touched paths plus pre-edit disk/snippet contents
// across Go/Java/Python/TypeScript and Dockerfile/Compose/Nginx/K8s/sysctl/SQL to proactively
// select 1-2 highest-priority high-order domain L1 cards and playbooks before coding starts.
func MatchPreEditProactiveS2(
	touchedFiles []string,
	contentByFile map[string][]byte,
	snap tokenize.SnapshotV2,
	repoProfile RepoProfileV2,
) PreEditProactiveMatch {
	var res PreEditProactiveMatch
	sigScore := make(map[string]int)
	sceneScore := make(map[string]int)

	for _, rel := range touchedFiles {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || norm == "." || strings.HasPrefix(norm, "../") {
			continue
		}
		scoreProactiveFile(norm, contentByFile[norm], sigScore, sceneScore)
	}
	if len(sigScore) == 0 && len(sceneScore) == 0 {
		return res
	}

	res.Signals = sortedMapKeys(sigScore)
	res.SceneTags = sortedMapKeys(sceneScore)
	res.Cards = selectProactiveCards(snap.L1Cards, sigScore, sceneScore)
	res.Playbooks = selectProactivePlaybook(snap.L1ScenePlaybooks, repoProfile.Languages, sigScore, sceneScore)
	return res
}

func inferProactiveLang(norm string, src []byte) string {
	if lang := crosslang.AdapterLanguageForFile(norm, src); lang != "" {
		return lang
	}
	lowPath := strings.ToLower(norm)
	ext := strings.ToLower(filepath.Ext(lowPath))
	// Allow K8s YAML or Nginx .conf even if brand-new file has empty content yet.
	if (ext == ".yaml" || ext == ".yml") && hasAnySubstr(lowPath, "k8s/", "deploy/", "manifests/", "helm/") {
		return "kubernetes"
	}
	if ext == ".conf" && strings.Contains(lowPath, "nginx") {
		return "nginx"
	}
	if strings.Contains(lowPath, "sysctl") {
		return "sysctl"
	}
	return ""
}

func hasAnySubstr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func scoreProactiveFile(norm string, src []byte, sigScore, sceneScore map[string]int) {
	lang := inferProactiveLang(norm, src)
	if lang == "" {
		return
	}
	lowPath := strings.ToLower(norm)
	contentStr := string(src)
	for _, rule := range preEditFeatureRules {
		if len(rule.langFilter) > 0 && !containsStr(rule.langFilter, lang) {
			continue
		}
		hits := proactiveRuleHits(lowPath, contentStr, lang, rule)
		if hits == 0 {
			continue
		}
		for _, sig := range rule.signals {
			sigScore[sig] += hits
		}
		for _, sc := range rule.sceneTags {
			sceneScore[sc] += hits
		}
	}
}

func proactiveRuleHits(lowPath, contentStr, lang string, rule preEditFeatureRule) int {
	hits := 0
	if matchesAnyKeyword(lowPath, rule.pathKeywords) {
		hits += 2
	}
	if contentStr != "" && matchesAnyPattern(contentStr, rule.contentPatterns) {
		hits += 3
	}
	// Infra files recognized by AdapterLanguageForFile always emit at least path-level hit.
	if hits == 0 && isProactiveInfraLang(lang) {
		return 2
	}
	return hits
}

func matchesAnyKeyword(lowPath string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.Contains(lowPath, kw) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(contentStr string, patterns []*regexp.Regexp) bool {
	for _, re := range patterns {
		if re.MatchString(contentStr) {
			return true
		}
	}
	return false
}

func isProactiveInfraLang(lang string) bool {
	switch lang {
	case "dockerfile", "docker_compose", "nginx", "kubernetes", "sysctl":
		return true
	}
	return false
}

func sortedMapKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func selectProactiveCards(cards []tokenize.CardV2, sigScore, sceneScore map[string]int) []tokenize.CardV2 {
	type scoredCard struct {
		card  tokenize.CardV2
		score int
	}
	var candidates []scoredCard
	for _, c := range cards {
		if c.Status != "active" {
			continue
		}
		sc := scoreProactiveCard(c, sigScore, sceneScore)
		if sc > 0 {
			candidates = append(candidates, scoredCard{card: c, score: sc})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].card.CardID < candidates[j].card.CardID
	})
	out := make([]tokenize.CardV2, 0, min(len(candidates), 2))
	for i := 0; i < len(candidates) && i < 2; i++ {
		out = append(out, candidates[i].card)
	}
	return out
}

func scoreProactiveCard(c tokenize.CardV2, sigScore, sceneScore map[string]int) int {
	sc := 0
	for _, sig := range c.CrossLangSignals {
		if w, ok := sigScore[sig]; ok {
			sc += w * 10
		}
	}
	for _, tag := range c.SceneTags {
		if w, ok := sceneScore[tag]; ok {
			sc += w * 4
		}
	}
	if sc == 0 {
		return 0
	}
	if c.Stack == "lang_agnostic" {
		sc += 5
	}
	if c.SeverityHint == "block" {
		sc += 3
	}
	return sc
}

func selectProactivePlaybook(playbooks []tokenize.PlaybookV2, repoLangs []string, sigScore, sceneScore map[string]int) []tokenize.PlaybookV2 {
	type scoredPB struct {
		pb    tokenize.PlaybookV2
		score int
	}
	var candidates []scoredPB
	for _, pb := range playbooks {
		if pb.Status != "active" || !playbookMatchesRepoLang(pb.ApplicableLanguages, repoLangs) {
			continue
		}
		sc := sceneScore[pb.SceneTag] * 10
		for _, sig := range pb.CrossLangSignals {
			if w, ok := sigScore[sig]; ok {
				sc += w * 6
			}
		}
		if sc > 0 {
			candidates = append(candidates, scoredPB{pb: pb, score: sc})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].pb.PlaybookID < candidates[j].pb.PlaybookID
	})
	if len(candidates) == 0 {
		return nil
	}
	return []tokenize.PlaybookV2{candidates[0].pb}
}

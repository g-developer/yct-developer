package fsm

import (
	"regexp"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/intent"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

type (
	IntentMatch           = intent.IntentMatch
	IntentMatchResult     = intent.IntentMatchResult
	PreEditProactiveMatch = intent.PreEditProactiveMatch
)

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

func init() {
	out := make([]intent.PreEditFeatureRule, len(preEditFeatureRules))
	for i, r := range preEditFeatureRules {
		out[i] = intent.PreEditFeatureRule{
			Name:            r.name,
			LangFilter:      r.langFilter,
			PathKeywords:    r.pathKeywords,
			ContentPatterns: r.contentPatterns,
			Signals:         r.signals,
			SceneTags:       r.sceneTags,
		}
	}
	intent.RegisterPreEditFeatureRules(out)
}

// MatchIntentsS1 runs weighted intent matching over playbooks.
func MatchIntentsS1(prompt string, playbooks []tokenize.PlaybookV2, repoProfile RepoProfileV2) IntentMatchResult {
	return intent.MatchIntentsS1(prompt, playbooks, repoProfile)
}

// MatchLateBinding runs S2/S3 late-binding playbook selection.
func MatchLateBinding(stageSource string, playbooks []tokenize.PlaybookV2, touchedFiles, imports, fingerprints []string, repoProfile RepoProfileV2) []IntentMatch {
	return intent.MatchLateBinding(stageSource, playbooks, touchedFiles, imports, fingerprints, repoProfile)
}

// MatchGlobPath matches rel against a glob pattern.
func MatchGlobPath(pattern, rel string) bool {
	return intent.MatchGlobPath(pattern, rel)
}

// WilsonInterval95 returns the (point, lower, upper) 95% Wilson score confidence interval.
func WilsonInterval95(successes, total int) (point, low, high float64) {
	return intent.WilsonInterval95(successes, total)
}

// MatchPreEditProactiveS2 inspects touched paths and pre-edit snippets to select proactive S2 cards/playbooks.
func MatchPreEditProactiveS2(
	touchedFiles []string,
	contentByFile map[string][]byte,
	snap tokenize.SnapshotV2,
	repoProfile RepoProfileV2,
) PreEditProactiveMatch {
	return intent.MatchPreEditProactiveS2(touchedFiles, contentByFile, snap, repoProfile)
}

func playbookMatchesRepoLang(pbLangs, repoLangs []string) bool {
	return intent.PlaybookMatchesRepoLang(pbLangs, repoLangs)
}

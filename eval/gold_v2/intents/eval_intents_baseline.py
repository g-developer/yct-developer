#!/usr/bin/env python3
"""Offline word-boundary weighted intent baseline evaluator & RFC token counter (Phase 1b-0 S-4).

Run zero-bytecode:
  PYTHONDONTWRITEBYTECODE=1 python3 -B eval/gold_v2/intents/eval_intents_baseline.py
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import fnmatch
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Canonical 50 scene tags from RFC-001 v1.2.1 Appendix B-3 (11 first-segment domains).
SCENE_TAGS_50: tuple[str, ...] = (
    "storage.schema_migration",
    "storage.upsert_partial_write",
    "storage.temporal_history_audit",
    "storage.tx_and_locking",
    "storage.pagination_and_indexing",
    "contract.api_wire_compat",
    "contract.protobuf_schema_evo",
    "contract.state_machine_exhaustiveness",
    "contract.idempotency_and_outbox",
    "contract.error_code_semantics",
    "cache.negative_and_invalidation",
    "cache.hotkey_and_stampede",
    "cache.local_vs_distributed",
    "cache.cluster_and_bigkey",
    "cache.http_cdn_caching",
    "concurrency.lock_granularity_and_io",
    "concurrency.worker_pool_and_backpressure",
    "concurrency.goroutine_lifecycle_and_cancel",
    "concurrency.shared_state_race",
    "concurrency.subprocess_and_pipe",
    "resilience.timeout_and_retry",
    "resilience.circuit_breaker_and_bulkhead",
    "resilience.graceful_shutdown_and_drain",
    "resilience.queue_and_dlq_recovery",
    "resilience.rate_limit_and_degradation",
    "security.authn_authz_boundary",
    "security.secret_and_crypto",
    "security.file_path_and_archive",
    "security.injection_and_input_validation",
    "security.ssrf_and_egress_control",
    "performance.batch_and_n_plus_1",
    "performance.streaming_and_payload_bounds",
    "performance.memory_and_pool_reuse",
    "performance.connection_pool_sizing",
    "performance.numeric_precision_and_time",
    "observability.structured_logging_and_redaction",
    "observability.metrics_cardinality_and_slo",
    "observability.distributed_tracing_propagation",
    "observability.healthcheck_and_readiness",
    "observability.incident_triage_and_diagnostics",
    "testing.concurrency_and_race_testing",
    "testing.contract_and_migration_testing",
    "testing.flaky_and_time_determinism",
    "testing.failure_injection_and_chaos",
    "testing.regression_and_boundary_cases",
    "refactoring.module_boundary_and_decoupling",
    "refactoring.legacy_strangler_and_dual_run",
    "deploy.container_and_runtime_limits",
    "deploy.zero_downtime_rollout_and_rollback",
    "deploy.config_and_feature_flags",
)

# Global negative context patterns strictly limited to generic non-runtime contexts (RFC §2.5.5 & NOISE-05).
GLOBAL_NEGATIVE_CONTEXT: tuple[str, ...] = (
    "go build 缓存",
    "build cache",
    "module download cache",
    "docker builder cache",
    "降级到",
    "downgrade",
    "github actions",
    "ci runner",
    "ci 超时",
    "timeout-minutes",
    "deadline 是",
    "deadline 了",
    "jira",
    "story points",
    "git squash",
    "git checkout",
    "git reset",
    "git revert",
    "readme.md",
    "spelling",
    "how do you spell",
    "翻译一下",
    "css",
    "slack",
    "ppt",
    "illustrator",
    "vs code",
    "eslint",
    "prettier",
    "explain the difference",
    "通俗的话解释",
    "本质区别",
)

# Pure domain-general baseline lexicon derived strictly from RFC Appendix B-3 summaries & disambiguations
# (zero terms borrowed from second-party blind prompts — honest un-tuned baseline for Phase 1b-2/2 iteration).
SCENE_LEXICON: dict[str, dict[str, Any]] = {
    "storage.schema_migration": {
        "strong": ["alter table", "schema migration", "sql migration", "零停机 ddl", "在线索引", "drop column", "add column", "expand-and-contract", "表结构演进", "migration"],
        "weak": ["ddl", "not null", "表结构", "锁表", "字段", "回滚兼容"],
        "negative": ["word", "notion"],
        "path_hints": ["**/migrations/*.sql", "**/schema/*.sql"],
        "import_hints": ["github.com/golang-migrate/migrate"],
        "fingerprint_hints": [],
    },
    "storage.upsert_partial_write": {
        "strong": ["on conflict", "do update", "upsert", "merge", "coalesce", "部分更新", "零值覆盖"],
        "weak": ["excluded", "空字段", "覆盖", "repo"],
        "negative": [],
        "path_hints": ["**/repo/*.go", "**/store/*.go", "**/*dao*.go"],
        "import_hints": ["database/sql", "github.com/jackc/pgx"],
        "fingerprint_hints": ["sql_upsert_partial_overwrite"],
    },
    "storage.temporal_history_audit": {
        "strong": ["valid_from", "valid_to", "有效时间窗", "按时间点还原", "append-only", "audit trail", "历史快照", "就地 update", "point-in-time", "快照"],
        "weak": ["历史表", "版本行", "追溯", "immutable", "审计"],
        "negative": ["设计文档"],
        "path_hints": ["**/*history*.go", "**/*audit*.go", "**/*snapshot*.go"],
        "import_hints": ["database/sql"],
        "fingerprint_hints": ["temporal_history_in_place_mutation"],
    },
    "storage.tx_and_locking": {
        "strong": ["error 1213", "deadlock", "select for update", "pgx.tx", "事务边界", "回滚上下文", "死锁", "隔离级别", "row locks", "rollback context"],
        "weak": ["事务", "transaction", "sql", "postgres", "mysql", "锁顺序"],
        "negative": ["sync.mutex", "rwmutex", "goroutine"],
        "path_hints": ["**/tx/*.go", "**/*store*.go"],
        "import_hints": ["github.com/jackc/pgx"],
        "fingerprint_hints": ["tx_boundary_and_rollback_ctx"],
    },
    "storage.pagination_and_indexing": {
        "strong": ["offset", "keyset", "游标", "覆盖索引", "covering index", "延迟关联", "联合索引", "全表扫描", "无界查询", "分页"],
        "weak": ["limit", "order by", "索引", "翻页", "page"],
        "negative": [],
        "path_hints": ["**/*query*.go", "**/*list*.go"],
        "import_hints": ["database/sql"],
        "fingerprint_hints": ["unbounded_query_or_pagination"],
    },
    "contract.api_wire_compat": {
        "strong": ["wire tag", "wire-type", "wire-compatible", "前后向兼容", "openapi", "breaking", "backward-incompatible", "rest api", "字段类型"],
        "weak": ["json", "yaml", "v1", "response", "字段", "兼容"],
        "negative": [".proto", "protobuf"],
        "path_hints": ["**/api/**", "**/dto/**", "**/types.go", "**/openapi.*"],
        "import_hints": ["encoding/json", "gopkg.in/yaml.v3"],
        "fingerprint_hints": ["public_wire_compat_mutation"],
    },
    "contract.protobuf_schema_evo": {
        "strong": [".proto", "protobuf", "avro", ".avsc", "字段编号", "reserved", "wire 演化"],
        "weak": ["enum", "int32", "tag", "schema"],
        "negative": [],
        "path_hints": ["**/*.proto", "**/*.avsc"],
        "import_hints": ["google.golang.org/protobuf"],
        "fingerprint_hints": ["public_wire_compat_mutation"],
    },
    "contract.state_machine_exhaustiveness": {
        "strong": ["状态枚举", "非法状态跃迁", "state transitions", "state transition", "exhaustive switch", "transition table", "状态机", "漏掉分支"],
        "weak": ["switch", "enum", "default", "status", "状态"],
        "negative": [],
        "path_hints": ["**/*state*.go", "**/*fsm*.go", "**/*workflow*.go"],
        "import_hints": [],
        "fingerprint_hints": ["cross_layer_state_routing"],
    },
    "contract.idempotency_and_outbox": {
        "strong": ["idempotency-key", "idempotency key", "outbox", "发件箱", "幂等键", "幂等去重", "deduplicating"],
        "weak": ["幂等", "webhook", "mq", "事务提交", "回调"],
        "negative": [],
        "path_hints": ["**/*outbox*.go", "**/*idempot*.go"],
        "import_hints": ["database/sql"],
        "fingerprint_hints": ["non_idempotent_retry_side_effect"],
    },
    "contract.error_code_semantics": {
        "strong": ["错误码语义", "可重试", "不可重试", "sql.errnorows", "静默吞错", "http 200", "500 internal server error", "swallowing"],
        "weak": ["notfound", "error", "错误码", "错误分层", "重试"],
        "negative": [],
        "path_hints": ["**/*error*.go", "**/*err*.go"],
        "import_hints": ["errors"],
        "fingerprint_hints": ["silent_fail_closed_drop"],
    },
    "cache.negative_and_invalidation": {
        "strong": ["空值缓存", "缓存穿透", "负缓存", "cache penetration", "negative-result cache", "cache poisoning", "缓存毒化", "写后失效", "cache invalidation", "stale data"],
        "weak": ["ttl", "redis", "缓存", "miss", "失效"],
        "negative": ["go build", "build cache", "docker builder", "singleflight", "bigkey", "cdn"],
        "path_hints": ["**/*cache*.go", "**/*redis*.go", "**/cache/**"],
        "import_hints": ["github.com/redis/go-redis", "github.com/patrickmn/go-cache"],
        "fingerprint_hints": ["negative_result_caching", "cache_db_race_invalidation"],
    },
    "cache.hotkey_and_stampede": {
        "strong": ["singleflight", "热点 key", "hotkey", "缓存击穿", "缓存雪崩", "cache stampede", "stampedes", "互斥重建", "逻辑过期"],
        "weak": ["热点", "过期", "雪崩", "redis", "爆款"],
        "negative": [],
        "path_hints": ["**/*hotkey*.go", "**/*singleflight*.go"],
        "import_hints": ["golang.org/x/sync/singleflight"],
        "fingerprint_hints": [],
    },
    "cache.local_vs_distributed": {
        "strong": ["进程内", "本地缓存", "local cache", "in-memory lru", "in-process lru", "多级缓存", "二级缓存"],
        "weak": ["lru", "distributed", "redis", "一致性", "本地内存"],
        "negative": [],
        "path_hints": ["**/*local_cache*.go", "**/*lru*.go"],
        "import_hints": ["github.com/hashicorp/golang-lru"],
        "fingerprint_hints": [],
    },
    "cache.cluster_and_bigkey": {
        "strong": ["bigkey", "大 key", "大键", "crossslot", "redis cluster", "槽位倾斜", "cluster slots", "hgetall", "unlink", "渐进删除", "pipeline"],
        "weak": ["scan", "redis", "分片", "hash", "cluster"],
        "negative": [],
        "path_hints": ["**/*cluster*.go"],
        "import_hints": ["github.com/redis/go-redis"],
        "fingerprint_hints": [],
    },
    "cache.http_cdn_caching": {
        "strong": ["cache-control", "etag", "vary", "cdn 缓存", "cdn proxies", "content hashes", "反向代理", "私有用户响应"],
        "weak": ["cdn", "browser", "browsers", "http", "cache"],
        "negative": [],
        "path_hints": ["**/middleware/**", "**/cdn/**", "**/nginx/**"],
        "import_hints": ["net/http"],
        "fingerprint_hints": [],
    },
    "concurrency.lock_granularity_and_io": {
        "strong": ["sync.mutex", "rwmutex", "持锁", "holding mutex", "临界区", "早释放锁", "sharded locks"],
        "weak": ["mutex", "阻塞", "锁", "i/o", "http", "lock"],
        "negative": ["error 1213", "select for update", "postgres", "mysql", "锁屏", "slack"],
        "path_hints": ["**/*lock*.go", "**/*sync*.go"],
        "import_hints": ["sync"],
        "fingerprint_hints": ["lock_across_blocking_io"],
    },
    "concurrency.worker_pool_and_backpressure": {
        "strong": ["worker pool", "有界并发", "背压", "backpressure", "errgroup.setlimit", "semaphore", "协程风暴", "bounded queue"],
        "weak": ["goroutine", "worker", "queue", "并发", "有界"],
        "negative": ["羽毛球", "carpool"],
        "path_hints": ["**/*worker*.go", "**/*pool*.go", "**/*queue*.go"],
        "import_hints": ["golang.org/x/sync/errgroup", "golang.org/x/sync/semaphore"],
        "fingerprint_hints": [],
    },
    "concurrency.goroutine_lifecycle_and_cancel": {
        "strong": ["ctx.done", "waitgroup", "recover()", "goroutine panic", "ticker goroutine", "background goroutine", "stop channel", "协程退出"],
        "weak": ["goroutine", "取消", "泄漏", "panic", "context"],
        "negative": [],
        "path_hints": ["**/*async*.go", "**/*runner*.go"],
        "import_hints": ["context", "sync"],
        "fingerprint_hints": ["goroutine_panic_isolation"],
    },
    "concurrency.shared_state_race": {
        "strong": ["concurrent map", "data race", "atomic.pointer", "数据竞争", "共享状态", "shared state", "atomics"],
        "weak": ["race", "atomic", "rwmutex", "map", "并发读写"],
        "negative": ["go test -race", "单测", "卡丁车", "100m race"],
        "path_hints": ["**/*registry*.go"],
        "import_hints": ["sync/atomic"],
        "fingerprint_hints": [],
    },
    "concurrency.subprocess_and_pipe": {
        "strong": ["exec.command", "exec.commandcontext", "subprocess.popen", "subprocess", "管道缓冲区", "stdout/stderr", "僵尸进程", "child process group"],
        "weak": ["pipe", "stdout", "stderr", "cmd.wait", "bytes.buffer", "子进程"],
        "negative": [],
        "path_hints": ["**/*exec*.go", "**/*cmd*.go", "**/*proc*.go"],
        "import_hints": ["os/exec"],
        "fingerprint_hints": ["unbounded_subprocess_pipe"],
    },
    "resilience.timeout_and_retry": {
        "strong": ["http.defaultclient", "退避重试", "exponential backoff", "jitter", "剩余 deadline", "request deadline", "timeout budget", "504 gateway timeout", "显式超时", "重试逻辑"],
        "weak": ["超时", "timeout", "重试", "retry", "deadline", "grpc", "http"],
        "negative": ["ci 超时", "job timeout", "timeout-minutes", "番茄钟", "slack", "deadline 是", "deadline 了", "traceparent"],
        "path_hints": ["**/*client*.go", "**/*retry*.go", "**/*rpc*.go", "**/gateway/**"],
        "import_hints": ["net/http", "google.golang.org/grpc"],
        "fingerprint_hints": ["nested_timeout_truncation", "missing_deadline_propagation"],
    },
    "resilience.circuit_breaker_and_bulkhead": {
        "strong": ["熔断", "circuit breaker", "bulkhead", "舱壁隔离", "gobreaker", "级联雪崩", "cascading failure", "failing fast", "快速失败", "半开探测"],
        "weak": ["隔离", "雪崩", "连接池", "下游"],
        "negative": ["testing", "fault-injection", "injects"],
        "path_hints": ["**/*breaker*.go", "**/*bulkhead*.go"],
        "import_hints": ["github.com/sony/gobreaker"],
        "fingerprint_hints": [],
    },
    "resilience.graceful_shutdown_and_drain": {
        "strong": ["sigterm", "graceful shutdown", "srv.shutdown", "摘流", "排干", "滚动发版", "停止信号", "in-flight", "drain", "有序关闭"],
        "weak": ["shutdown", "signal", "pod", "502"],
        "negative": [],
        "path_hints": ["**/cmd/**/main.go", "**/*server*.go", "**/*shutdown*.go"],
        "import_hints": ["os/signal", "syscall"],
        "fingerprint_hints": [],
    },
    "resilience.queue_and_dlq_recovery": {
        "strong": ["dlq", "死信队列", "dead-letter", "毒丸消息", "poison-pill", "poison pill", "限速回放", "offset"],
        "weak": ["kafka", "消费队列", "消费者", "重试", "积压"],
        "negative": [],
        "path_hints": ["**/*consumer*.go", "**/*mq*.go", "**/*kafka*.go", "**/*dlq*.go"],
        "import_hints": ["github.com/segmentio/kafka-go"],
        "fingerprint_hints": [],
    },
    "resilience.rate_limit_and_degradation": {
        "strong": ["限流", "rate limit", "rate limiting", "降级开关", "降级兜底", "load-shedding", "degradation switch", "令牌桶", "过载保护", "x/time/rate", "throttled"],
        "weak": ["降级", "兜底", "峰值", "fallback", "高负载"],
        "negative": ["降级到", "downgrade", "degrade 压缩"],
        "path_hints": ["**/*ratelimit*.go", "**/*limiter*.go", "**/*degrade*.go"],
        "import_hints": ["golang.org/x/time/rate"],
        "fingerprint_hints": [],
    },
    "security.authn_authz_boundary": {
        "strong": ["归属权", "越权", "rbac", "tenant boundary", "tenant ownership", "多租户", "least-privilege", "x-user-id"],
        "weak": ["鉴权", "权限", "token", "tenant_id", "admin"],
        "negative": [],
        "path_hints": ["**/*auth*.go", "**/*rbac*.go"],
        "import_hints": ["github.com/golang-jwt/jwt"],
        "fingerprint_hints": ["secret_or_auth_boundary"],
    },
    "security.secret_and_crypto": {
        "strong": ["硬编码", "hardcoded", "crypto/rand", "insecureskipverify", "hmac", "constant-time", "md5", "签名密钥", "密钥轮换", "signing key"],
        "weak": ["密钥", "tls", "secret", "签名", "password"],
        "negative": ["项目代号"],
        "path_hints": ["**/*crypto*.go", "**/*tls*.go", "**/*secret*.go"],
        "import_hints": ["crypto/rand", "crypto/tls"],
        "fingerprint_hints": ["secret_or_auth_boundary"],
    },
    "security.file_path_and_archive": {
        "strong": ["路径遍历", "path traversal", "zip bomb", "decompression bomb", "o_nofollow", "符号链接逃逸", "symlink", "../", "解压", "archive extraction"],
        "weak": ["tar", "zip", "filepath", "download", "目录"],
        "negative": [],
        "path_hints": ["**/*upload*.go", "**/*archive*.go", "**/*zip*.go"],
        "import_hints": ["archive/zip", "archive/tar", "path/filepath"],
        "fingerprint_hints": ["symlink_traversal_guard"],
    },
    "security.injection_and_input_validation": {
        "strong": ["sql 注入", "sql injection", "命令注入", "command injection", "参数化", "parameterize", "白名单", "allowlist", "unescaped html", "fmt.sprintf"],
        "weak": ["注入", "order by", "拼接", "sql", "shell"],
        "negative": [],
        "path_hints": ["**/*validator*.go"],
        "import_hints": ["html/template"],
        "fingerprint_hints": [],
    },
    "security.ssrf_and_egress_control": {
        "strong": ["ssrf", "169.254.169.254", "dns 重绑定", "私有 cidr", "private ip", "egress", "127.0.0.1", "内网 10 段", "webhook url"],
        "weak": ["webhook", "redirect", "重定向", "内网", "外链"],
        "negative": [],
        "path_hints": ["**/*webhook*.go", "**/*proxy*.go", "**/*fetch*.go"],
        "import_hints": ["net/url", "net/netip"],
        "fingerprint_hints": [],
    },
    "performance.batch_and_n_plus_1": {
        "strong": ["n+1", "批量查询", "batch inserts", "batch", "逐条", "where id = any", "chunked in"],
        "weak": ["for 循环", "批量", "queryrowcontext", "sql", "循环"],
        "negative": [],
        "path_hints": ["**/*batch*.go", "**/*loader*.go"],
        "import_hints": ["database/sql"],
        "fingerprint_hints": ["batch_n_plus_1_io"],
    },
    "performance.streaming_and_payload_bounds": {
        "strong": ["maxbytesreader", "limitreader", "流式输出", "流式", "stream large", "io.readall", "请求体大小"],
        "weak": ["oom", "oomkilled", "导出", "multipart", "upload", "memory"],
        "negative": ["gomemlimit", "cgroup", "-xmx"],
        "path_hints": ["**/*stream*.go", "**/*body*.go"],
        "import_hints": ["io"],
        "fingerprint_hints": ["unbounded_payload_memory"],
    },
    "performance.memory_and_pool_reuse": {
        "strong": ["sync.pool", "预分配", "preallocating", "gc 停顿", "gc allocations", "临时小对象", "scratch buffer", "复用 buffer"],
        "weak": ["gc", "bytes.buffer", "slice", "火焰图", "热路径"],
        "negative": ["科普书", "ram"],
        "path_hints": ["**/*codec*.go", "**/*parser*.go", "**/*buffer*.go"],
        "import_hints": ["bytes", "sync"],
        "fingerprint_hints": [],
    },
    "performance.connection_pool_sizing": {
        "strong": ["setmaxopenconns", "setmaxidleconns", "setconnmaxlifetime", "maxidleconnsperhost", "too many connections", "连接池", "connection pools", "connection exhaustion"],
        "weak": ["sql.open", "transport", "连接耗尽", "tls handshake", "idle"],
        "negative": ["羽毛球", "游泳池", "carpool"],
        "path_hints": ["**/*db*.go", "**/*transport*.go"],
        "import_hints": ["database/sql", "net/http"],
        "fingerprint_hints": [],
    },
    "performance.numeric_precision_and_time": {
        "strong": ["float64", "定点数", "decimal", "整数分", "integer cents", "单调时钟", "夏令时", "utc 零点", "utc normalization", "utc 存储"],
        "weak": ["金额", "对账", "时区", "time.now", "billing", "float"],
        "negative": [],
        "path_hints": ["**/*money*.go", "**/*billing*.go", "**/*price*.go", "**/*time*.go"],
        "import_hints": ["math/big"],
        "fingerprint_hints": ["precision_and_time_boundary"],
    },
    "observability.structured_logging_and_redaction": {
        "strong": ["log/slog", "slog", "结构化日志", "structured json", "脱敏", "redaction", "masked", "pii", "fmt.println"],
        "weak": ["日志", "logging", "request_id", "api keys", "authorization"],
        "negative": [],
        "path_hints": ["**/*log*.go", "**/*redact*.go"],
        "import_hints": ["log/slog", "go.uber.org/zap"],
        "fingerprint_hints": [],
    },
    "observability.metrics_cardinality_and_slo": {
        "strong": ["prometheus", "高基数", "cardinality", "时间序列", "slo 告警", "slo histograms", "histogram", "黄金指标"],
        "weak": ["label", "counter", "metric", "metrics", "slo", "p99"],
        "negative": [],
        "path_hints": ["**/*metric*.go", "**/*prom*.go"],
        "import_hints": ["github.com/prometheus/client_golang"],
        "fingerprint_hints": [],
    },
    "observability.distributed_tracing_propagation": {
        "strong": ["traceparent", "trace_id", "opentelemetry", "全链路透传", "trace context", "distributed traces", "span"],
        "weak": ["trace", "request_id", "kafka", "grpc", "链路"],
        "negative": ["illustrator", "pencil"],
        "path_hints": ["**/*trace*.go", "**/*otel*.go"],
        "import_hints": ["go.opentelemetry.io/otel"],
        "fingerprint_hints": [],
    },
    "observability.healthcheck_and_readiness": {
        "strong": ["/healthz", "/readyz", "/livez", "存活探针", "就绪探针", "liveness", "readiness probe", "健康检查"],
        "weak": ["k8s", "pod", "重启", "探针", "warming up"],
        "negative": [],
        "path_hints": ["**/*health*.go", "**/*ready*.go"],
        "import_hints": ["net/http"],
        "fingerprint_hints": [],
    },
    "observability.incident_triage_and_diagnostics": {
        "strong": ["incident triage", "pprof", "heap profiles", "goroutine dumps", "排查步骤", "最小复现", "定位根因", "diagnostic endpoints"],
        "weak": ["火焰图", "慢查询", "延迟", "线上", "rss"],
        "negative": ["sync.pool", "gomemlimit"],
        "path_hints": ["**/*pprof*.go", "**/*diag*.go"],
        "import_hints": ["net/http/pprof"],
        "fingerprint_hints": [],
    },
    "testing.concurrency_and_race_testing": {
        "strong": ["go test -race", "t.parallel()", "并发测试", "并发测试用例", "屏障同步", "race-detector", "barrier-synchronized", "concurrent test"],
        "weak": ["-race", "单测", "并发竞争", "goroutine leak"],
        "negative": [],
        "path_hints": ["**/*_test.go"],
        "import_hints": ["testing", "sync"],
        "fingerprint_hints": [],
    },
    "testing.contract_and_migration_testing": {
        "strong": ["契约回归测试", "contract tests", "migration up/down", "migration 升级", "schema compatibility checks", "迁移升级"],
        "weak": ["migration", "openapi", "ci", "契约", "测试"],
        "negative": [],
        "path_hints": ["**/*contract*_test.go", "**/*migration*_test.go"],
        "import_hints": ["testing"],
        "fingerprint_hints": [],
    },
    "testing.flaky_and_time_determinism": {
        "strong": ["flaky", "time.sleep", "fake clock", "可控假时钟", "偶发失败", "flakes"],
        "weak": ["单测", "deterministic", "clock", "sleep", "测试"],
        "negative": ["unix `sleep 5`"],
        "path_hints": ["**/*_test.go"],
        "import_hints": ["testing", "time"],
        "fingerprint_hints": [],
    },
    "testing.failure_injection_and_chaos": {
        "strong": ["故障注入", "fault-injection", "fault injection", "httptest", "注入下游超时", "chaos"],
        "weak": ["降级路径", "测试", "simulating", "断连"],
        "negative": [],
        "path_hints": ["**/*chaos*_test.go", "**/*fault*_test.go"],
        "import_hints": ["testing", "net/http/httptest"],
        "fingerprint_hints": [],
    },
    "testing.regression_and_boundary_cases": {
        "strong": ["边界回归测试", "边界用例", "boundary test", "boundary and regression", "t.skip()", "table-driven", "回归测试"],
        "weak": ["边界", "极值", "空值", "单测"],
        "negative": [],
        "path_hints": ["**/*_test.go"],
        "import_hints": ["testing"],
        "fingerprint_hints": [],
    },
    "refactoring.module_boundary_and_decoupling": {
        "strong": ["循环依赖", "god object", "领域边界", "解耦", "module boundaries", "decouple domain", "characterization tests", "护栏测试", "依赖单向"],
        "weak": ["重构", "边界", "接口", "基础设施", "domain"],
        "negative": [],
        "path_hints": ["**/internal/**", "**/domain/**"],
        "import_hints": [],
        "fingerprint_hints": [],
    },
    "refactoring.legacy_strangler_and_dual_run": {
        "strong": ["绞杀者", "strangler", "双跑", "dual-run", "shadow responses", "影子比对", "routing facade", "渐进替换", "原子回切"],
        "weak": ["灰度切流", "v2 引擎", "过渡方案"],
        "negative": [],
        "path_hints": ["**/*adapter*.go", "**/*compat*.go"],
        "import_hints": [],
        "fingerprint_hints": [],
    },
    "deploy.container_and_runtime_limits": {
        "strong": ["gomaxprocs", "gomemlimit", "cgroup", "-xmx", "off-heap", "容器 cpu", "container cpu", "container memory limit"],
        "weak": ["oomkill", "oomkilled", "dockerfile", "k8s", "内存限额", "容器"],
        "negative": ["收纳"],
        "path_hints": ["**/Dockerfile*", "**/docker-compose*.yml"],
        "import_hints": [],
        "fingerprint_hints": [],
    },
    "deploy.zero_downtime_rollout_and_rollback": {
        "strong": ["零停机灰度", "canary rollback", "canary rollout", "蓝绿回退", "秒级切回", "expand-migrate-contract", "灰度共存", "滚动发版"],
        "weak": ["灰度", "回滚", "rollback", "发版", "新老版本"],
        "negative": ["git revert", "git reset", "requirements.txt", "downgrade"],
        "path_hints": ["**/helm/**", "**/.github/workflows/**"],
        "import_hints": [],
        "fingerprint_hints": [],
    },
    "deploy.config_and_feature_flags": {
        "strong": ["feature flag", "feature flags", "特性开关", "功能开关", "fail-fast", "安全默认值"],
        "weak": ["配置校验", "env var", "开关", "启动阶段", "config"],
        "negative": ["彩旗", "red flag", "national flag"],
        "path_hints": ["**/*config*.go", "**/*flag*.go"],
        "import_hints": [],
        "fingerprint_hints": [],
    },
}


def rfc_canonical_tokens(text: str) -> tuple[int, int, int]:
    """RFC-001 v1.2.1 §2.5.1 unique deterministic token formula.

    tokens = ceil(cjk_chars * 1.0 + non_cjk_utf8_bytes / 3.5)
    """
    cjk = 0
    non_cjk_bytes = 0
    for ch in text:
        cp = ord(ch)
        if (
            (0x4E00 <= cp <= 0x9FFF)
            or (0x3400 <= cp <= 0x4DBF)
            or (0x3000 <= cp <= 0x303F)
            or (0xFF00 <= cp <= 0xFFEF)
        ):
            cjk += 1
        else:
            non_cjk_bytes += len(ch.encode("utf-8"))
    return math.ceil(cjk * 1.0 + non_cjk_bytes / 3.5), cjk, non_cjk_bytes


def wilson_ci_95(k: int, n: int) -> tuple[float, float, float]:
    """Return (rate, lower_95, upper_95) using 95% Wilson score interval (z = 1.959964)."""
    if n <= 0:
        return 0.0, 0.0, 0.0
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p)) / n + (z * z) / (4.0 * n * n))
    return p, max(0.0, center - half), min(1.0, center + half)


def _is_ascii_word_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _term_matches(text_lower: str, term: str) -> bool:
    """Word-boundary aware matcher: ASCII edges enforce (?<![A-Za-z0-9_]) / (?![A-Za-z0-9_])."""
    t = term.lower()
    if not t:
        return False
    prefix = r"(?<![a-z0-9_])" if _is_ascii_word_char(t[0]) else ""
    suffix = r"(?![a-z0-9_])" if _is_ascii_word_char(t[-1]) else ""
    return re.search(prefix + re.escape(t) + suffix, text_lower) is not None


def predict_s1_scenes(prompt: str, min_weighted_score: float = 1.5, max_scenes: int = 3) -> list[str]:
    """Word-boundary weighted S1 matcher outputting 0..3 scene tags (with negative-context veto & abstain)."""
    tl = prompt.lower()
    for neg in GLOBAL_NEGATIVE_CONTEXT:
        if _term_matches(tl, neg):
            return []

    scored: list[tuple[float, str]] = []
    for scene in SCENE_TAGS_50:
        cfg = SCENE_LEXICON[scene]
        if any(_term_matches(tl, neg) for neg in cfg.get("negative", ())):
            continue
        score = 0.0
        for kw in cfg["strong"]:
            if _term_matches(tl, kw):
                score += 1.5
        for kw in cfg["weak"]:
            if _term_matches(tl, kw):
                score += 0.6
        if score >= min_weighted_score:
            scored.append((score, scene))

    if not scored:
        return []
    scored.sort(key=lambda x: (-x[0], x[1]))
    # Conflict abstain guard: if >=4 scenes tie at the exact minimum weak-only threshold without strong dominance.
    top_score = scored[0][0]
    if len([s for s in scored if s[0] == top_score]) >= 4 and top_score < 2.0:
        return []
    return [scene for _, scene in scored[:max_scenes]]


def _glob_match(path: str, pattern: str) -> bool:
    p = path.lstrip("./")
    pat = pattern
    if pat.startswith("**/"):
        sub = pat[3:]
        if fnmatch.fnmatch(p, sub) or fnmatch.fnmatch(Path(p).name, sub):
            return True
    if pat.endswith("/**"):
        prefix = pat[:-3].lstrip("**/")
        if f"/{prefix}/" in f"/{p}/":
            return True
    return fnmatch.fnmatch(p, pat)


def predict_late_binding_scenes(ctx: dict[str, Any] | None, max_scenes: int = 2) -> list[str]:
    """Deterministic S2/S3 late-binding matcher using path_hints, import_hints, and fingerprint_hints."""
    if not ctx:
        return []
    edited_path = str(ctx.get("edited_path") or "")
    imports = set(ctx.get("imports") or [])
    fps = set(ctx.get("fingerprints") or [])

    scored: list[tuple[float, str]] = []
    for scene in SCENE_TAGS_50:
        cfg = SCENE_LEXICON[scene]
        score = 0.0
        for fp in cfg.get("fingerprint_hints", ()):
            if fp in fps:
                score += 3.0
        for pat in cfg.get("path_hints", ()):
            if edited_path and _glob_match(edited_path, pat):
                score += 1.5
        for imp in cfg.get("import_hints", ()):
            if any(imp == got or got.startswith(imp + "/") for got in imports):
                score += 1.0
        if score >= 1.5:
            scored.append((score, scene))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [scene for _, scene in scored[:max_scenes]]


def evaluate(dataset_path: Path) -> dict[str, Any]:
    rows = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    pos_rows = [r for r in rows if r["stratum"] == "positive"]
    short_rows = [r for r in rows if r["stratum"] == "short_or_ambiguous"]
    neg_rows = [r for r in rows if r["stratum"] == "negative"]

    # 1. S1 pre-edit recall on positive stratum (overall + by provenance + per-label)
    def eval_pos_subset(subset: list[dict[str, Any]]) -> dict[str, Any]:
        hit_any = 0
        exact_all = 0
        abstain = 0
        label_tp = 0
        label_total = 0
        irrelevant_preds = 0
        total_preds = 0
        for r in subset:
            exp = set(r["expected_scenes"])
            pred = set(predict_s1_scenes(r["prompt"]))
            label_total += len(exp)
            label_tp += len(exp & pred)
            total_preds += len(pred)
            irrelevant_preds += len(pred - exp)
            if not pred:
                abstain += 1
            if exp & pred:
                hit_any += 1
            if exp <= pred:
                exact_all += 1
        n = len(subset)
        p_hit, lo_hit, hi_hit = wilson_ci_95(hit_any, n)
        p_lbl, lo_lbl, hi_lbl = wilson_ci_95(label_tp, label_total)
        p_abs, lo_abs, hi_abs = wilson_ci_95(abstain, n)
        return {
            "n": n,
            "hit_at_3": {"k": hit_any, "n": n, "rate": round(p_hit, 4), "wilson_95": [round(lo_hit, 4), round(hi_hit, 4)]},
            "all_expected_recalled": {"k": exact_all, "n": n, "rate": round(exact_all / n, 4) if n else 0.0},
            "label_recall": {"k": label_tp, "n": label_total, "rate": round(p_lbl, 4), "wilson_95": [round(lo_lbl, 4), round(hi_lbl, 4)]},
            "abstain": {"k": abstain, "n": n, "rate": round(p_abs, 4), "wilson_95": [round(lo_abs, 4), round(hi_abs, 4)]},
            "off_target_fires": {"k": irrelevant_preds, "n": total_preds},
        }

    pos_overall = eval_pos_subset(pos_rows)
    pos_first = eval_pos_subset([r for r in pos_rows if r["provenance"] == "first_party_author"])
    pos_second = eval_pos_subset([r for r in pos_rows if r["provenance"] != "first_party_author"])

    # 2. Short/ambiguous stratum: S1 abstain vs irrelevant display + S2/S3 late-binding recovery (NEVER credited to S1)
    short_abstain = 0
    short_irrelevant = 0
    late_recovered = 0
    for r in short_rows:
        s1_pred = predict_s1_scenes(r["prompt"])
        if not s1_pred:
            short_abstain += 1
        else:
            short_irrelevant += 1
        lb_exp = set(r.get("late_binding_expected_scenes") or [])
        lb_pred = set(predict_late_binding_scenes(r.get("late_binding_context")))
        if lb_exp and (lb_exp & lb_pred):
            late_recovered += 1

    # 3. Negative stratum: S1 abstain (correct) vs irrelevant display (false positive)
    neg_abstain = 0
    neg_fp = 0
    neg_fp_ids: list[str] = []
    for r in neg_rows:
        s1_pred = predict_s1_scenes(r["prompt"])
        if not s1_pred:
            neg_abstain += 1
        else:
            neg_fp += 1
            neg_fp_ids.append(r["id"])

    # 4. Combined irrelevant display rate across non-triggering prompts (negative + short_or_ambiguous)
    non_trig_n = len(neg_rows) + len(short_rows)
    non_trig_fp = neg_fp + short_irrelevant
    # Also overall shown-event irrelevant display rate (any prompt where S1 showed something with 0 overlap with expected)
    shown_total = 0
    shown_irrelevant = 0
    for r in rows:
        pred = set(predict_s1_scenes(r["prompt"]))
        if pred:
            shown_total += 1
            exp = set(r["expected_scenes"])
            if not (pred & exp):
                shown_irrelevant += 1

    # 5. Minimal-pair joint accuracy (MP-01..20)
    mp_groups: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in rows:
        mp = r.get("minimal_pair_id")
        if mp:
            mp_groups[mp][r["stratum"]] = r
    mp_pass = 0
    for mp_id, pair in sorted(mp_groups.items()):
        p_row = pair.get("positive")
        n_row = pair.get("negative")
        if not p_row or not n_row:
            continue
        p_ok = bool(set(predict_s1_scenes(p_row["prompt"])) & set(p_row["expected_scenes"]))
        n_ok = len(predict_s1_scenes(n_row["prompt"])) == 0
        if p_ok and n_ok:
            mp_pass += 1

    # Dataset composition check
    scene_counts = Counter(s for r in pos_rows for s in r["expected_scenes"])
    second_party_n = sum(1 for r in rows if r["provenance"] != "first_party_author")

    p_lb, lo_lb, hi_lb = wilson_ci_95(late_recovered, len(short_rows))
    p_sa, lo_sa, hi_sa = wilson_ci_95(short_abstain, len(short_rows))
    p_nfp, lo_nfp, hi_nfp = wilson_ci_95(neg_fp, len(neg_rows))
    p_ntfp, lo_ntfp, hi_ntfp = wilson_ci_95(non_trig_fp, non_trig_n)
    p_sh, lo_sh, hi_sh = wilson_ci_95(shown_irrelevant, shown_total)
    p_mp, lo_mp, hi_mp = wilson_ci_95(mp_pass, len(mp_groups))

    return {
        "dataset_summary": {
            "total": len(rows),
            "positive": len(pos_rows),
            "short_or_ambiguous": len(short_rows),
            "negative": len(neg_rows),
            "distinct_scenes_covered": len(scene_counts),
            "min_positives_per_scene": min(scene_counts.values()) if scene_counts else 0,
            "second_party_count": second_party_n,
            "second_party_ratio": round(second_party_n / len(rows), 4) if rows else 0.0,
            "minimal_pairs": len(mp_groups),
        },
        "s1_pre_edit_recall": {
            "overall": pos_overall,
            "first_party_author": pos_first,
            "second_party_independent_blind": pos_second,
        },
        "s2_s3_late_binding_recovery": {
            "k": late_recovered,
            "n": len(short_rows),
            "rate": round(p_lb, 4),
            "wilson_95": [round(lo_lb, 4), round(hi_lb, 4)],
            "note": "Strictly separated from S1 pre-edit recall; never credited as S1 hit.",
        },
        "abstain_rates": {
            "positive": pos_overall["abstain"],
            "short_or_ambiguous": {"k": short_abstain, "n": len(short_rows), "rate": round(p_sa, 4), "wilson_95": [round(lo_sa, 4), round(hi_sa, 4)]},
            "negative": {"k": neg_abstain, "n": len(neg_rows), "rate": round(neg_abstain / len(neg_rows), 4) if neg_rows else 0.0},
        },
        "irrelevant_display_rates": {
            "negative_stratum_fp": {"k": neg_fp, "n": len(neg_rows), "rate": round(p_nfp, 4), "wilson_95": [round(lo_nfp, 4), round(hi_nfp, 4)], "fp_ids": neg_fp_ids},
            "non_triggering_combined_fp": {"k": non_trig_fp, "n": non_trig_n, "rate": round(p_ntfp, 4), "wilson_95": [round(lo_ntfp, 4), round(hi_ntfp, 4)]},
            "all_shown_irrelevant_ratio": {"k": shown_irrelevant, "n": shown_total, "rate": round(p_sh, 4), "wilson_95": [round(lo_sh, 4), round(hi_sh, 4)]},
        },
        "minimal_pair_joint_accuracy": {
            "k": mp_pass,
            "n": len(mp_groups),
            "rate": round(p_mp, 4),
            "wilson_95": [round(lo_mp, 4), round(hi_mp, 4)],
        },
    }


def write_manifest(intents_dir: Path) -> dict[str, Any]:
    dataset_path = intents_dir / "dataset.jsonl"
    raw = dataset_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    pos_rows = [r for r in rows if r["stratum"] == "positive"]
    short_rows = [r for r in rows if r["stratum"] == "short_or_ambiguous"]
    neg_rows = [r for r in rows if r["stratum"] == "negative"]
    scene_counts = Counter(s for r in pos_rows for s in r["expected_scenes"])
    second_party = sum(1 for r in rows if r["provenance"] != "first_party_author")
    mixed_pos = sum(1 for r in pos_rows if r.get("lang_style") == "zh_en_mixed")
    same_prompt_groups = sorted({r["same_prompt_group"] for r in short_rows if r.get("same_prompt_group")})
    minimal_pairs = sorted({r["minimal_pair_id"] for r in rows if r.get("minimal_pair_id")})

    manifest = {
        "schema_version": "2.0",
        "benchmark_id": "yct-developer-v2-phase1b0-intents",
        "rfc_ref": "RFC-001 v1.2.1 §5.1 Item 6 & §5.3 Table 5-4 (Spike S-4)",
        "frozen_before_playbooks": True,
        "frozen_at": "2026-12-16",
        "dataset_file": "dataset.jsonl",
        "dataset_sha256": sha,
        "counts": {
            "total": len(rows),
            "positive": len(pos_rows),
            "short_or_ambiguous": len(short_rows),
            "negative": len(neg_rows),
            "distinct_scenes": len(scene_counts),
            "min_positives_per_scene": min(scene_counts.values()) if scene_counts else 0,
            "second_party_count": second_party,
            "second_party_ratio": round(second_party / len(rows), 4),
            "positive_zh_en_mixed_ratio": round(mixed_pos / len(pos_rows), 4),
            "same_prompt_different_intent_groups": len(same_prompt_groups),
            "minimal_pairs": len(minimal_pairs),
        },
        "canonical_scene_tags": list(SCENE_TAGS_50),
        "token_counter_formula": "ceil(cjk_chars * 1.0 + non_cjk_utf8_bytes / 3.5)",
    }
    (intents_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate frozen Phase 1b-0 intent benchmark.")
    parser.add_argument(
        "--dataset",
        default=str(Path(__file__).resolve().with_name("dataset.jsonl")),
        help="Path to intents dataset.jsonl",
    )
    parser.add_argument("--write-manifest", action="store_true", help="Write/update manifest.json with SHA-256")
    parser.add_argument("--json", action="store_true", help="Print JSON output only")
    args = parser.parse_args()

    dataset_path = Path(args.dataset).resolve()
    if args.write_manifest:
        write_manifest(dataset_path.parent)

    report = evaluate(dataset_path)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    ds = report["dataset_summary"]
    s1 = report["s1_pre_edit_recall"]
    lb = report["s2_s3_late_binding_recovery"]
    ab = report["abstain_rates"]
    ir = report["irrelevant_display_rates"]
    mp = report["minimal_pair_joint_accuracy"]

    print(f"Dataset: total={ds['total']} (pos={ds['positive']}, short={ds['short_or_ambiguous']}, neg={ds['negative']}), "
          f"scenes={ds['distinct_scenes_covered']}/50 (min/scene={ds['min_positives_per_scene']}), "
          f"second_party={ds['second_party_count']}/{ds['total']} ({ds['second_party_ratio']*100:.2f}%), "
          f"minimal_pairs={ds['minimal_pairs']}")
    for name in ("overall", "first_party_author", "second_party_independent_blind"):
        sub = s1[name]["hit_at_3"]
        lbl = s1[name]["label_recall"]
        print(f"S1 Pre-Edit Recall [{name}]: hit@3={sub['k']}/{sub['n']} ({sub['rate']*100:.2f}%, 95% Wilson [{sub['wilson_95'][0]*100:.2f}%, {sub['wilson_95'][1]*100:.2f}%]) | "
              f"label_recall={lbl['k']}/{lbl['n']} ({lbl['rate']*100:.2f}%, 95% Wilson [{lbl['wilson_95'][0]*100:.2f}%, {lbl['wilson_95'][1]*100:.2f}%])")
    print(f"S2/S3 Late-Binding Recovery (short/ambiguous): {lb['k']}/{lb['n']} ({lb['rate']*100:.2f}%, 95% Wilson [{lb['wilson_95'][0]*100:.2f}%, {lb['wilson_95'][1]*100:.2f}%])")
    print(f"Abstain Rates: pos={ab['positive']['k']}/{ab['positive']['n']} ({ab['positive']['rate']*100:.2f}%), "
          f"short={ab['short_or_ambiguous']['k']}/{ab['short_or_ambiguous']['n']} ({ab['short_or_ambiguous']['rate']*100:.2f}%, 95% Wilson [{ab['short_or_ambiguous']['wilson_95'][0]*100:.2f}%, {ab['short_or_ambiguous']['wilson_95'][1]*100:.2f}%]), "
          f"neg={ab['negative']['k']}/{ab['negative']['n']} ({ab['negative']['rate']*100:.2f}%)")
    print(f"Irrelevant Display Rates: neg_fp={ir['negative_stratum_fp']['k']}/{ir['negative_stratum_fp']['n']} ({ir['negative_stratum_fp']['rate']*100:.2f}%, 95% Wilson [{ir['negative_stratum_fp']['wilson_95'][0]*100:.2f}%, {ir['negative_stratum_fp']['wilson_95'][1]*100:.2f}%]) | "
          f"non_trig_fp={ir['non_triggering_combined_fp']['k']}/{ir['non_triggering_combined_fp']['n']} ({ir['non_triggering_combined_fp']['rate']*100:.2f}%) | "
          f"shown_irrel={ir['all_shown_irrelevant_ratio']['k']}/{ir['all_shown_irrelevant_ratio']['n']} ({ir['all_shown_irrelevant_ratio']['rate']*100:.2f}%, 95% Wilson [{ir['all_shown_irrelevant_ratio']['wilson_95'][0]*100:.2f}%, {ir['all_shown_irrelevant_ratio']['wilson_95'][1]*100:.2f}%])")
    print(f"Minimal-Pair Joint Accuracy: {mp['k']}/{mp['n']} ({mp['rate']*100:.2f}%, 95% Wilson [{mp['wilson_95'][0]*100:.2f}%, {mp['wilson_95'][1]*100:.2f}%])")


if __name__ == "__main__":
    main()

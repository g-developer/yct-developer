package stages

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/retrieval"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

func resolveDefaultPreSnapshotPath(absRoot, explicit string) string {
	candidates := make([]string, 0, 4)
	if s := strings.TrimSpace(explicit); s != "" {
		candidates = append(candidates, s)
	}
	if env := strings.TrimSpace(os.Getenv("YCT_DEV_SNAPSHOT")); env != "" {
		candidates = append(candidates, env)
	}
	candidates = append(candidates, filepath.Join(absRoot, ".local", "catalog", "cards-v2.snapshot.json"))
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "catalog", "cards-v2.snapshot.json"))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

type scoredPreCard struct {
	card   tokenize.CardV2
	score  int
	reason string
}

func collectScoredPreCards(cards []tokenize.CardV2, planText string, planTokens, langSet, hintTriggers map[string]bool) []scoredPreCard {
	var scored []scoredPreCard
	for _, c := range cards {
		if c.Status != "" && c.Status != "active" {
			continue
		}
		if len(c.ApplicableLanguages) > 0 && len(langSet) > 0 && !cardAppliesToLang(c.ApplicableLanguages, langSet) {
			continue
		}
		sc, reason := scorePreCard(c, planText, planTokens, hintTriggers)
		if sc > 0 {
			scored = append(scored, scoredPreCard{card: c, score: sc, reason: reason})
		}
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].card.CardID < scored[j].card.CardID
	})
	return scored
}

func selectTopPreCards(scored []scoredPreCard) []PreCardGuidance {
	const maxPreCards = 8
	out := make([]PreCardGuidance, 0, maxPreCards)
	seenFamily := make(map[string]int)
	for _, item := range scored {
		if item.card.FamilyID != "" && seenFamily[item.card.FamilyID] >= 3 && len(out) >= 4 {
			continue
		}
		seenFamily[item.card.FamilyID]++
		steps := item.card.VerificationSteps
		if len(steps) > 3 {
			steps = steps[:3]
		}
		out = append(out, PreCardGuidance{
			CardID:            item.card.CardID,
			FamilyID:          item.card.FamilyID,
			SeverityHint:      item.card.SeverityHint,
			Title:             item.card.Title,
			FailureMode:       item.card.FailureMode,
			FalsifierQuestion: item.card.FalsifierQuestion,
			VerificationSteps: append([]string(nil), steps...),
			TriggerReason:     item.reason,
		})
		if len(out) >= maxPreCards {
			break
		}
	}
	return out
}

func matchPreCardsForPlan(absRoot string, plan PlanInput, langs []string, tagSet map[string]struct{}, opts PreOptions) []PreCardGuidance {
	snapPath := resolveDefaultPreSnapshotPath(absRoot, opts.SnapshotPath)
	if snapPath == "" {
		return nil
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		return nil
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil || len(snap.L1Cards) == 0 {
		return nil
	}

	planText := strings.ToLower(strings.Join([]string{
		plan.Title, plan.Summary, plan.DesignPattern, plan.FlowOutline, plan.ConcurrencyNotes,
		plan.LSPContracts, strings.Join(plan.Keywords, " "), strings.Join(plan.TargetFiles, " "),
	}, " "))
	planTokens := splitTokenSet(planText)
	langSet := make(map[string]bool, len(langs))
	for _, l := range langs {
		langSet[strings.ToLower(strings.TrimSpace(l))] = true
	}

	hintTriggers := buildPrePlanSignalHints(planText, planTokens, tagSet)
	scored := collectScoredPreCards(snap.L1Cards, planText, planTokens, langSet, hintTriggers)
	return selectTopPreCards(scored)
}

func cardAppliesToLang(applicable []string, langSet map[string]bool) bool {
	for _, al := range applicable {
		low := strings.ToLower(strings.TrimSpace(al))
		if low == "" || low == "all" || low == "generic" || low == "any" || langSet[low] {
			return true
		}
	}
	return false
}

type preSignalHintRule struct {
	tagKey   string
	tokens   []string
	phrases  []string
	cardKeys []string
}

var preSignalHintRules = []preSignalHintRule{
	{
		tokens:   []string{"switch", "dispatch", "branch", "strategy", "factory", "registry", "enum", "fsm", "state"},
		phrases:  []string{"策略", "工厂", "状态机", "分支", "派发"},
		cardKeys: []string{"strategy_state_over_branch_chains", "exhaustive_state_transitions", "separate_decisions_from_effects"},
	},
	{
		tagKey:   "interface",
		tokens:   []string{"interface", "port", "ports", "adapter", "dip", "refactor", "god", "layer", "clean"},
		cardKeys: []string{"interface_segregation_and_dip", "break_god_object_with_guard_tests", "dependency_inversion_and_acyclic_layers", "go_consumer_interface_and_package_design", "narrow_consumer_contracts", "api_boundary_dto_and_versioning"},
	},
	{
		tagKey:   "mutex",
		tokens:   []string{"mutex", "rwmutex", "lock", "locking", "flock", "rcu", "atomic", "concurrency", "concurrent", "goroutine", "worker", "race"},
		cardKeys: []string{"no_blocking_io_under_lock", "lock_order_and_scope", "lock_striping_and_rw_contention", "keep_slow_io_outside_lock", "go_mutex_copy_and_defer_discipline", "bounded_work_lifecycle", "worker_lifecycle_panic_isolation", "concurrency_race_and_leak_detection"},
	},
	{
		tokens:   []string{"pool", "sync.pool", "alloc", "prealloc", "buffer", "zerocopy", "zero-copy", "json", "encoder"},
		cardKeys: []string{"object_pool_reset_and_cap", "http_transport_pool_and_body_drain", "db_conn_pool_sizing_and_matching", "hot_path_prealloc_and_escape", "zero_copy_and_io_buffering", "avoid_repeated_hot_work"},
	},
	{
		tokens:   []string{"cache", "redis", "hotkey", "singleflight", "ttl", "lru", "snapshot"},
		cardKeys: []string{"hotkey_singleflight_and_jitter", "local_cache_bound_and_coherence", "write_through_invalidation_order", "negative_result_poisoning"},
	},
	{
		tokens:   []string{"http", "client", "rpc", "grpc", "timeout", "deadline", "retry", "circuit", "breaker", "drain", "shutdown", "sigterm", "outbox", "dlq", "kafka", "mq"},
		cardKeys: []string{"explicit_deadline_propagation", "circuit_breaker_state_machine", "bound_transport_work", "graceful_shutdown_sigterm_drain", "bulkhead_downstream_isolation", "retry_only_with_budget", "mq_dlq_and_poison_pill_isolation"},
	},
	{
		tokens:   []string{"sql", "db", "tx", "transaction", "postgres", "mysql", "migration", "ddl", "upsert", "idempotent", "idempotency", "pagination"},
		cardKeys: []string{"tx_rollback_and_deadlock_retry", "upsert_partial_overwrite_guard", "zero_downtime_ddl_migration", "sql_constraint_conflict_handling", "bound_transaction_lock_wait", "db_conn_pool_sizing_and_matching"},
	},
	{
		tokens:   []string{"auth", "token", "secret", "ssrf", "path", "symlink", "tls", "crypto", "injection"},
		cardKeys: []string{"authn_authz_tenant_boundary", "parameterized_query_and_injection_guard", "ssrf_egress_ip_and_redirect_guard", "path_traversal_and_symlink_guard", "secret_no_hardcoded_fallback"},
	},
	{
		tokens:   []string{"epoll", "mmap", "fd", "socket", "syscall", "cgroup", "oom", "k8s", "docker", "container", "sysctl"},
		cardKeys: []string{"scope_resources_and_streams", "explicit_deadline_propagation", "graceful_shutdown_sigterm_drain", "container_cgroup_cpu_mem_alignment", "verify_runtime_resource_limits", "readiness_and_drain"},
	},
	{
		tokens:   []string{"test", "fault", "benchmark", "mock"},
		cardKeys: []string{"boundary_table_driven_no_skip", "deterministic_clock_and_no_sleep", "fault_injection_and_degradation_verify"},
	},
}

func matchesPreSignalRule(rule preSignalHintRule, planText string, planTokens map[string]bool, tagSet map[string]struct{}) bool {
	if rule.tagKey != "" {
		if _, ok := tagSet[rule.tagKey]; ok {
			return true
		}
	}
	if containsWholeToken(planTokens, rule.tokens...) {
		return true
	}
	return len(rule.phrases) > 0 && containsAny(planText, rule.phrases...)
}

func buildPrePlanSignalHints(planText string, planTokens map[string]bool, tagSet map[string]struct{}) map[string]bool {
	hints := make(map[string]bool)
	for _, rule := range preSignalHintRules {
		if !matchesPreSignalRule(rule, planText, planTokens, tagSet) {
			continue
		}
		for _, k := range rule.cardKeys {
			hints[k] = true
		}
	}
	return hints
}

func scoreCardFingerprintParts(fps []string, planTokens map[string]bool) int {
	score := 0
	for _, fp := range fps {
		for _, part := range strings.Split(strings.ToLower(fp), "_") {
			if len(part) >= 4 && planTokens[part] {
				score += 2
			}
		}
	}
	return score
}

func scorePreCard(c tokenize.CardV2, planText string, planTokens map[string]bool, hints map[string]bool) (int, string) {
	score := 0
	var reasons []string
	lowID := strings.ToLower(c.CardID)
	for hint := range hints {
		if strings.Contains(lowID, hint) {
			score += 8
			reasons = append(reasons, "signal:"+hint)
		}
	}
	score += scoreCardFingerprintParts(c.TriggerFingerprints, planTokens)
	for _, tag := range c.SceneTags {
		lt := strings.ToLower(tag)
		if planTokens[lt] || strings.Contains(planText, lt) {
			score += 3
			reasons = append(reasons, "tag:"+lt)
		}
	}
	if len(reasons) == 0 && score < 4 {
		return 0, ""
	}
	if c.SeverityHint == "block" {
		score += 2
	}
	if len(reasons) > 3 {
		reasons = reasons[:3]
	}
	return score, strings.Join(reasons, ", ")
}

func buildPreApplicableConstraints(ret retrieval.QueryResult, cards []PreCardGuidance) []PreConstraint {
	const maxConstraints = 10
	out := make([]PreConstraint, 0, maxConstraints)
	seen := make(map[string]bool)
	appendRule := func(r retrieval.RuleItem) {
		if r.ID == "" || seen[r.ID] || len(out) >= maxConstraints {
			return
		}
		seen[r.ID] = true
		out = append(out, PreConstraint{
			ID:       r.ID,
			Source:   r.Source,
			Severity: r.Tier,
			Title:    r.Title,
			Action:   r.Action,
		})
	}
	for _, r := range ret.ApplicableConstraints {
		appendRule(r)
	}
	for _, r := range ret.Rules {
		if r.Source == "builtin" || strings.EqualFold(r.Tier, "core") {
			appendRule(r)
		}
	}
	for _, c := range cards {
		if seen[c.CardID] || len(out) >= maxConstraints {
			continue
		}
		seen[c.CardID] = true
		out = append(out, PreConstraint{
			ID:       c.CardID,
			Source:   "l1_card",
			Severity: c.SeverityHint,
			Title:    c.Title,
			Action:   c.FalsifierQuestion,
		})
	}
	return out
}

func checkHighOrderPlanDesignSmells(plan PlanInput) []ReviewFinding {
	var out []ReviewFinding
	full := strings.ToLower(plan.Title + " " + plan.Summary + " " + plan.DesignPattern + " " +
		plan.FlowOutline + " " + plan.ConcurrencyNotes + " " + plan.ErrorContract)
	dpLow := strings.ToLower(strings.TrimSpace(plan.DesignPattern))

	if f, ok := checkPlanBranchSmell(full, dpLow); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanLockIOSmell(full); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanPoolLifecycleSmell(full); ok {
		out = append(out, f)
	}
	if f, ok := checkPlanKernelFDSmell(full); ok {
		out = append(out, f)
	}
	return out
}

func checkPlanBranchSmell(full, dpLow string) (ReviewFinding, bool) {
	if !containsAny(full, "switch", "if/else", "分支") {
		return ReviewFinding{}, false
	}
	if containsAny(dpLow, "interface", "map", "table", "registry", "strategy", "factory", "策略", "注册", "表") {
		return ReviewFinding{}, false
	}
	return ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "card.refactoring.strategy_state_over_branch_chains",
		Description: "plan introduces switch/branch dispatch without declaring a Strategy interface or keyed registry in design_pattern",
		Falsifier:   "name the concrete interface or keyed registry table in design_pattern",
	}, true
}

func checkPlanLockIOSmell(full string) (ReviewFinding, bool) {
	hasLock := containsAny(full, "mutex", "rwmutex", "flock", "lock(", "lock mutex", "持锁")
	hasIO := containsAny(full, "http.", "client.do", "rpc", "grpc", "sql", "query", "network", "fetch", "sleep(", "网络请求")
	hasSplit := containsAny(full, "outside lock", "unlock before", "without holding", "snapshot", "singleflight", "锁外", "解锁后")
	if !hasLock || !hasIO || hasSplit {
		return ReviewFinding{}, false
	}
	return ReviewFinding{
		Severity:    policy.SeverityBlock,
		RuleRef:     "card.concurrency.no_blocking_io_under_lock",
		Description: "plan combines mutex/lock acquisition with blocking network/DB/sleep I/O without snapshotting and unlocking before I/O",
		Falsifier:   "move network/DB/sleep calls completely outside lock critical section or coalesce with singleflight",
	}, true
}

func checkPlanPoolLifecycleSmell(full string) (ReviewFinding, bool) {
	if !strings.Contains(full, "sync.pool") || containsAny(full, "reset", "copy", "defer", "escape", "逃逸") {
		return ReviewFinding{}, false
	}
	return ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "go-pool-lifecycle",
		Description: "plan uses sync.Pool without specifying buffer Reset(), Put()-before-return copy isolation, or bounded sizing",
		Falsifier:   "document Reset() + copy/ownership before Put() in flow_outline or concurrency_notes",
	}, true
}

func checkPlanKernelFDSmell(full string) (ReviewFinding, bool) {
	if !containsAny(full, "epoll", "mmap", "syscall.open", "syscall.socket") ||
		containsAny(full, "close", "munmap", "eagain", "ewouldblock", "defer") {
		return ReviewFinding{}, false
	}
	return ReviewFinding{
		Severity:    policy.SeverityAuditRequired,
		RuleRef:     "card.concurrency.scope_resources_and_streams",
		Description: "plan uses low-level kernel/FD primitives (epoll/mmap/socket) without specifying Close/Munmap cleanup or EAGAIN edge-drain semantics",
		Falsifier:   "document explicit Close/Munmap error cleanup and EAGAIN drain loop in flow_outline/error_contract",
	}, true
}

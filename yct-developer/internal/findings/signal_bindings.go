package findings

import (
	"slices"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/p3bindings"
)

var bindingsByKey = func() map[[2]string][]Binding {
	rows := p3bindings.All()
	index := make(map[[2]string][]Binding, len(rows))
	for _, row := range rows {
		key := [2]string{row.Signal, row.Capability}
		index[key] = append(index[key], row)
	}
	return index
}()

var bindings = func() map[[2]string]Binding {
	index := make(map[[2]string]Binding, len(bindingsByKey))
	for key, rows := range bindingsByKey {
		if len(rows) > 0 {
			index[key] = rows[0]
		}
	}
	return index
}()

func isMetricSignalID(signal string) bool {
	switch signal {
	case crosslang.SigArchOverlongFunction,
		crosslang.SigArchHighCyclomaticComplexity,
		crosslang.SigArchLargeBranchChain,
		crosslang.SigArchExcessiveFanOut:
		return true
	default:
		return false
	}
}

type multiBindingMatch struct {
	predicate string
	keywords  []string
}

func selectMultiBinding(rows []Binding, joinedDetails string) Binding {
	if len(rows) == 1 {
		return rows[0]
	}
	multiBindingMatches := []multiBindingMatch{
		{"arch.pattern.consumer_method_disjoint_clusters", []string{"disjoint"}},
		{"infra.memory.runtime_budget_conflict", []string{"gomemlimit", "memory"}},
		{"infra.cpu.quota_runtime_mismatch", []string{"gomaxprocs", "cpu"}},
		{"infra.linux.listen_backlog_exceeds_somaxconn", []string{"somaxconn", "backlog"}},
		{"infra.linux.fd_budget_layer_mismatch", []string{"nofile", "ulimit", "fd"}},
		{"concurrency.unbounded_task_fanout", []string{"fan-out", "fanout"}},
		{"lifecycle.cancellation_shutdown_gap", []string{"shutdown", "drain"}},
	}
	for _, b := range rows {
		if idx := slices.IndexFunc(multiBindingMatches, func(m multiBindingMatch) bool {
			return m.predicate == b.Predicate && containsAnyLower(joinedDetails, m.keywords)
		}); idx >= 0 {
			return b
		}
	}
	return rows[0]
}

func containsAnyLower(text string, terms []string) bool {
	for _, term := range terms {
		if strings.Contains(text, term) {
			return true
		}
	}
	return false
}

var metricSignalBindings = map[string]Binding{
	crosslang.SigArchOverlongFunction:         {Predicate: "metric.function.length", Version: 1, Layer: "C0", Leaf: "arch_overlong_function", Card: "card.metrics.function_size", Signal: crosslang.SigArchOverlongFunction, Maturity: "B0", SeverityPolicy: "advisory", StopPolicy: "optional"},
	crosslang.SigArchHighCyclomaticComplexity: {Predicate: "metric.function.cyclomatic_complexity", Version: 1, Layer: "C0", Leaf: "arch_high_cyclomatic_complexity", Card: "card.metrics.function_complexity", Signal: crosslang.SigArchHighCyclomaticComplexity, Maturity: "B0", SeverityPolicy: "audit_required", StopPolicy: "optional"},
	crosslang.SigArchExcessiveFanOut:          {Predicate: "metric.function.fan_out", Version: 1, Layer: "A1", Leaf: "arch_excessive_fan_out", Card: "card.metrics.module_coupling", Signal: crosslang.SigArchExcessiveFanOut, Maturity: "B0", SeverityPolicy: "advisory", StopPolicy: "optional"},
	crosslang.SigArchLargeBranchChain:         {Predicate: "metric.function.branch_chain", Version: 1, Layer: "C0", Leaf: "arch_large_branch_chain", Card: "card.metrics.function_complexity", Signal: crosslang.SigArchLargeBranchChain, Maturity: "B0", SeverityPolicy: "advisory", StopPolicy: "optional"},
}

var signalFallbackPredicate = map[string]string{
	crosslang.SigArchInterfaceBloat:           "arch.pattern.consumer_isp_low_utilization",
	crosslang.SigArchNativeInterfaceBloat:     "arch.pattern.consumer_isp_low_utilization",
	crosslang.SigArchFactoryRegistryGap:       "arch.pattern.registry_label_drift",
	crosslang.SigArchStateMagicInAdapter:      "arch.state.nonexhaustive_enum_dispatch",
	crosslang.SigArchStateTransitionAsymmetry: "arch.state.illegal_or_terminal_transition",
	crosslang.SigArchGodStruct:                "arch.cohesion.lcom4_disjoint_responsibilities",
	crosslang.SigArchGodFile:                  "arch.cohesion.package_function_cluster_mixing",
	crosslang.SigArchPackageFileBloat:         "arch.cohesion.package_function_cluster_mixing",
	crosslang.SigArchNestedModuleLayout:       "arch.boundary.shared_util_domain_pollution",
	crosslang.SigArchMilestoneFileDrift:       "arch.cohesion.package_function_cluster_mixing",
	crosslang.SigArchTransportSQL:             "arch.dto.inbound_transport_leak_to_core",
	crosslang.SigArchNativeCrossLayer:         "arch.boundary.dip_concrete_infra_dep",
	crosslang.SigArchStatefulClosure:          "arch.pattern.scattered_behavioral_dispatch",
	crosslang.SigArchBooleanOptions:           "arch.pattern.scattered_behavioral_dispatch",
	crosslang.SigGoLogicClone:                 "arch.pattern.shotgun_surgery",
}

// bindingForSignal returns exact branch evidence first. The detail fallback is
// presentation metadata for legacy raw signals: it does not claim typed
// evidence, because Signals clears Binding when the corresponding witness is
// absent.
func bindingForSignal(signal, capability string, details ...string) (Binding, bool) {
	joinedDetails := strings.ToLower(strings.Join(details, " "))
	if capability != "" {
		if rows := bindingsByKey[[2]string{signal, capability}]; len(rows) > 0 {
			return selectMultiBinding(rows, joinedDetails), true
		}
	} else if binding, ok := bindings[[2]string{signal, capability}]; ok {
		return binding, true
	}
	if binding, ok := legacySignalBinding(signal, joinedDetails); ok {
		return binding, true
	}
	if b, ok := metricSignalBindings[signal]; ok {
		return b, true
	}
	if pred, ok := signalFallbackPredicate[signal]; ok {
		if b, found := bindingByPredicate(pred); found {
			return b, true
		}
		return interfaceBloatFallbackBinding(signal, pred)
	}
	return Binding{}, false
}

func interfaceBloatFallbackBinding(signal, pred string) (Binding, bool) {
	if signal != crosslang.SigArchInterfaceBloat && signal != crosslang.SigArchNativeInterfaceBloat {
		return Binding{}, false
	}
	return Binding{
		Predicate:      pred,
		Version:        1,
		Layer:          "A2",
		Leaf:           "arch_consumer_isp_violation",
		Card:           "card.refactoring.narrow_consumer_contracts",
		Signal:         signal,
		Maturity:       "B0",
		SeverityPolicy: "audit_required",
		StopPolicy:     "optional",
	}, true
}

type allocDetailPredicate struct {
	keywords  []string
	predicate string
}

var repeatedAllocDetailPredicates = []allocDetailPredicate{
	{[]string{"known-length", "prealloc", "pre-size", `map "`}, "algo.alloc.known_cardinality_prealloc_missing"},
	{[]string{"regexp.compile", "regexp.mustcompile", "template.compile"}, "algo.loop.invariant_regex_or_template_compile"},
	{[]string{"fmt.sprintf"}, "algo.alloc.hot_format_allocation"},
	{[]string{"json.stringify", "json.marshal", "json.marshalindent", "json.dumps", "pickle.dumps", "yaml."}, "algo.alloc.hot_encoder_allocation"},
	{[]string{"after put"}, "algo.pool.used_after_return"},
	{[]string{"without a reset", "reset operation"}, "algo.pool.object_reset_missing"},
	{[]string{"capacity bound", "oversized"}, "algo.pool.oversized_buffer_retained"},
	{[]string{"bytes.buffer", "strings.builder"}, "algo.alloc.nonescaping_buffer_reallocated"},
}

var legacyDetailBindings = map[string]func(detail string) (Binding, bool){
	crosslang.SigPipeDirtyWriteIsolation: func(detail string) (Binding, bool) {
		if strings.Contains(detail, "lock") && strings.Contains(detail, "timeout") {
			return bindingByPredicate("pipe.tx.lock_wait_timeout_unbounded")
		}
		return bindingByPredicate("pipe.tx.write_isolation_boundary_missing")
	},
	crosslang.SigAlgoRepeatedAllocInHotLoop: func(detail string) (Binding, bool) {
		for _, rule := range repeatedAllocDetailPredicates {
			if containsAnyLower(detail, rule.keywords) {
				return bindingByPredicate(rule.predicate)
			}
		}
		return bindingByPredicate("algo.alloc.quadratic_string_accumulation")
	},
}

func legacySignalBinding(signal, detail string) (Binding, bool) {
	if pred, ok := legacySimpleSignalPredicates[signal]; ok {
		return bindingByPredicate(pred)
	}
	if fn, ok := legacyDetailBindings[signal]; ok {
		return fn(detail)
	}
	return Binding{}, false
}

var legacySimpleSignalPredicates = map[string]string{
	crosslang.SigArchCrossLayerCoupling: "arch.pattern.missing_acl_adapter",
	crosslang.SigAlgoNestedLookupInLoop: "algo.loop.repeated_linear_lookup",
}

type signalCapabilitySpec struct {
	layer   func(sig crosslang.HighLevelSignal) string
	canBind func(sig crosslang.HighLevelSignal) bool
}

var signalCapabilityHandlers = map[string]signalCapabilitySpec{
	"script-module-import-cycle": {
		layer: func(_ crosslang.HighLevelSignal) string { return "C0" },
	},
	crosslang.GoDirectLoopSpawnCapability: {
		layer: func(sig crosslang.HighLevelSignal) string {
			if sig.SignalID == crosslang.SigConcUnboundedQueueOrTasks {
				return "A3"
			}
			return ""
		},
	},
	"docker-final-image-reference": {
		canBind: func(sig crosslang.HighLevelSignal) bool {
			return sig.SignalID == crosslang.SigLinuxContainerCgroupOOM &&
				sig.DockerImageReference != nil &&
				sig.DockerImageReference.IsFinalStage
		},
	},
	"sql-unbounded-select-star": {
		canBind: func(sig crosslang.HighLevelSignal) bool { return sig.SQLQueryDeclaration != nil },
	},
	"sql-leading-wildcard": {
		canBind: func(sig crosslang.HighLevelSignal) bool { return sig.SQLQueryDeclaration != nil },
	},
	goSQLPoolConfigScope: {
		canBind: func(_ crosslang.HighLevelSignal) bool { return false },
	},
}

type predicateEvidenceHandler func(row *Finding, sig *crosslang.HighLevelSignal) bool

func bindRequired[T any](version string, dst func(*Finding) **T, src func(*crosslang.HighLevelSignal) *T) predicateEvidenceHandler {
	return func(row *Finding, sig *crosslang.HighLevelSignal) bool {
		v := src(sig)
		if v == nil {
			return false
		}
		row.EvidenceVersion = version
		*dst(row) = v
		return true
	}
}

func bindOptional[T any](version string, dst func(*Finding) **T, src func(*crosslang.HighLevelSignal) *T) predicateEvidenceHandler {
	return func(row *Finding, sig *crosslang.HighLevelSignal) bool {
		if v := src(sig); v != nil {
			row.EvidenceVersion = version
			*dst(row) = v
		}
		return true
	}
}

var (
	bindGoOutbound      = bindRequired("go-outbound-declaration/1", func(r *Finding) **crosslang.GoOutboundDeclaration { return &r.GoOutbound }, func(s *crosslang.HighLevelSignal) *crosslang.GoOutboundDeclaration { return s.GoOutboundDeclaration })
	bindK8sRuntime      = bindRequired("k8s-runtime-budget/1", func(r *Finding) **crosslang.K8sRuntimeBudgetDeclaration { return &r.K8sRuntimeBudget }, func(s *crosslang.HighLevelSignal) *crosslang.K8sRuntimeBudgetDeclaration { return s.K8sRuntimeBudget })
	bindGoLoopSpawn     = bindRequired("go-loop-spawn/1", func(r *Finding) **crosslang.GoLoopSpawnDeclaration { return &r.GoLoopSpawn }, func(s *crosslang.HighLevelSignal) *crosslang.GoLoopSpawnDeclaration { return s.GoLoopSpawn })
	bindGoTaskLifecycle = bindRequired("go-task-lifecycle/1", func(r *Finding) **crosslang.GoTaskLifecycleDeclaration { return &r.GoTaskLifecycle }, func(s *crosslang.HighLevelSignal) *crosslang.GoTaskLifecycleDeclaration { return s.GoTaskLifecycle })
	bindGoDBPool        = bindRequired("go-db-pool-contract/1", func(r *Finding) **crosslang.GoDBPoolContractDeclaration { return &r.GoDBPoolContract }, func(s *crosslang.HighLevelSignal) *crosslang.GoDBPoolContractDeclaration { return s.GoDBPoolContract })
	bindLinuxBudget     = bindRequired("linux-budget/1", func(r *Finding) **crosslang.LinuxBudgetDeclaration { return &r.LinuxBudget }, func(s *crosslang.HighLevelSignal) *crosslang.LinuxBudgetDeclaration { return s.LinuxBudget })
	bindGoHotLoop       = bindRequired("go-hot-loop/1", func(r *Finding) **crosslang.GoHotLoopEvidence { return &r.GoHotLoop }, func(s *crosslang.HighLevelSignal) *crosslang.GoHotLoopEvidence { return s.GoHotLoop })
	bindGoPool          = bindRequired("go-pool-evidence/1", func(r *Finding) **crosslang.GoPoolEvidence { return &r.GoPool }, func(s *crosslang.HighLevelSignal) *crosslang.GoPoolEvidence { return s.GoPool })
)

var predicateEvidenceHandlers = map[string]predicateEvidenceHandler{
	"conc.lock.acquisition_order_cycle":             bindOptional("go-lock-order-cycle/1", func(r *Finding) **crosslang.GoLockOrderCycle { return &r.GoLockOrderCycle }, func(s *crosslang.HighLevelSignal) *crosslang.GoLockOrderCycle { return s.GoLockOrderCycle }),
	"infra.nginx.retry_non_idempotent":              bindOptional("nginx-retry-declaration/1", func(r *Finding) **crosslang.NginxRetryDeclaration { return &r.NginxRetryDeclaration }, func(s *crosslang.HighLevelSignal) *crosslang.NginxRetryDeclaration { return s.NginxRetryDeclaration }),
	"infra.k8s.container_readiness_missing":         bindOptional("k8s-readiness-declaration/1", func(r *Finding) **crosslang.K8sReadinessDeclaration { return &r.K8sReadiness }, func(s *crosslang.HighLevelSignal) *crosslang.K8sReadinessDeclaration { return s.K8sReadiness }),
	"infra.k8s.shutdown_drain_exceeds_grace_period": bindOptional("k8s-prestop-grace/1", func(r *Finding) **crosslang.K8sPreStopGrace { return &r.K8sPreStopGrace }, func(s *crosslang.HighLevelSignal) *crosslang.K8sPreStopGrace { return s.K8sPreStopGrace }),
	"infra.container.effective_root_or_privileged":  bindOptional("compose-privileged/1", func(r *Finding) **crosslang.ComposePrivilegedDeclaration { return &r.ComposePrivileged }, func(s *crosslang.HighLevelSignal) *crosslang.ComposePrivilegedDeclaration { return s.ComposePrivileged }),
	"infra.compose.sigkill_or_unsafe_stop_signal":   bindOptional("compose-stop-signal/1", func(r *Finding) **crosslang.ComposeStopSignalDeclaration { return &r.ComposeStopSignal }, func(s *crosslang.HighLevelSignal) *crosslang.ComposeStopSignalDeclaration { return s.ComposeStopSignal }),
	"infra.linux.deprecated_or_ns_sysctl": bindOptional("sysctl-deprecated-tcp-tw-recycle/1", func(r *Finding) **crosslang.SysctlTCPTimeWaitRecycleDeclaration { return &r.SysctlTCPTimeWaitRecycle }, func(s *crosslang.HighLevelSignal) *crosslang.SysctlTCPTimeWaitRecycleDeclaration {
		return s.SysctlTCPTimeWaitRecycle
	}),
	"algo.query.unbounded_working_set_or_pagination": func(row *Finding, sig *crosslang.HighLevelSignal) bool {
		row.EvidenceVersion, row.SQLQueryDeclaration = "sql-query-declaration/1", sig.SQLQueryDeclaration
		return true
	},
	"algo.query.predicate_not_sargable": func(row *Finding, sig *crosslang.HighLevelSignal) bool {
		row.EvidenceVersion, row.SQLQueryDeclaration = "sql-query-declaration/1", sig.SQLQueryDeclaration
		return true
	},
	"infra.image.mutable_final_stage_tag": func(row *Finding, sig *crosslang.HighLevelSignal) bool {
		if sig.DockerImageReference != nil && sig.DockerImageReference.IsFinalStage {
			row.EvidenceVersion, row.DockerImageReference = "docker-final-image-reference/1", sig.DockerImageReference
		}
		return true
	},
	"pipe.tx.lock_wait_timeout_unbounded": bindRequired("sql-lock-wait/1", func(r *Finding) **crosslang.SQLLockWaitDeclaration { return &r.SQLLockWait }, func(s *crosslang.HighLevelSignal) *crosslang.SQLLockWaitDeclaration { return s.SQLLockWait }),
	"pipe.metric.multi_source_contract_drift": bindRequired("sql-multi-source/1", func(r *Finding) **crosslang.SQLMultiSourceMetricDeclaration { return &r.SQLMultiSourceMetric }, func(s *crosslang.HighLevelSignal) *crosslang.SQLMultiSourceMetricDeclaration {
		return s.SQLMultiSourceMetric
	}),
	"pipe.stream.late_event_reconciliation_missing": bindRequired("sql-late-event/1", func(r *Finding) **crosslang.SQLLateEventDeclaration { return &r.SQLLateEvent }, func(s *crosslang.HighLevelSignal) *crosslang.SQLLateEventDeclaration { return s.SQLLateEvent }),
	"linux.subprocess.missing_deadline_or_cancel": bindRequired("go-subprocess-declaration/1", func(r *Finding) **crosslang.GoSubprocessDeclaration { return &r.GoSubprocess }, func(s *crosslang.HighLevelSignal) *crosslang.GoSubprocessDeclaration {
		return s.GoSubprocessDeclaration
	}),
	"linux.subprocess.unreaped_or_undrained_pipe": bindRequired("go-subprocess-pipe/1", func(r *Finding) **crosslang.GoSubprocessPipeDeclaration { return &r.GoSubprocessPipe }, func(s *crosslang.HighLevelSignal) *crosslang.GoSubprocessPipeDeclaration { return s.GoSubprocessPipe }),
	"linux.stream.unbounded_payload_read": bindRequired("go-payload-read-declaration/1", func(r *Finding) **crosslang.GoPayloadReadDeclaration { return &r.GoPayloadRead }, func(s *crosslang.HighLevelSignal) *crosslang.GoPayloadReadDeclaration {
		return s.GoPayloadReadDeclaration
	}),
	"net.outbound.deadline_unbounded":     bindGoOutbound,
	"net.outbound.caller_cancel_detached": bindGoOutbound,
	"infra.ingress.unbounded_admission_or_zone": bindRequired("k8s-ingress-admission/1", func(r *Finding) **crosslang.K8sIngressAdmissionDeclaration { return &r.K8sIngressAdmission }, func(s *crosslang.HighLevelSignal) *crosslang.K8sIngressAdmissionDeclaration {
		return s.K8sIngressAdmission
	}),
	"net.retry.total_budget_missing":       bindRequired("nginx-retry-budget/1", func(r *Finding) **crosslang.NginxRetryBudgetDeclaration { return &r.NginxRetryBudget }, func(s *crosslang.HighLevelSignal) *crosslang.NginxRetryBudgetDeclaration { return s.NginxRetryBudget }),
	"infra.memory.unbounded_container":     bindRequired("k8s-resource-limits/1", func(r *Finding) **crosslang.K8sResourceLimitsDeclaration { return &r.K8sResourceLimits }, func(s *crosslang.HighLevelSignal) *crosslang.K8sResourceLimitsDeclaration { return s.K8sResourceLimits }),
	"infra.memory.runtime_budget_conflict": bindK8sRuntime,
	"infra.cpu.quota_runtime_mismatch":     bindK8sRuntime,
	"infra.k8s.liveness_coupled_to_external_dep": bindRequired("k8s-liveness-external/1", func(r *Finding) **crosslang.K8sLivenessExternalDeclaration { return &r.K8sLivenessExternal }, func(s *crosslang.HighLevelSignal) *crosslang.K8sLivenessExternalDeclaration {
		return s.K8sLivenessExternal
	}),
	"infra.lb.multi_backend_outlier_policy_missing":  bindRequired("k8s-outlier-policy/1", func(r *Finding) **crosslang.K8sOutlierPolicyDeclaration { return &r.K8sOutlierPolicy }, func(s *crosslang.HighLevelSignal) *crosslang.K8sOutlierPolicyDeclaration { return s.K8sOutlierPolicy }),
	"net.retry.noncancellable_or_unjittered_backoff": bindRequired("go-retry-backoff/1", func(r *Finding) **crosslang.GoRetryBackoffDeclaration { return &r.GoRetryBackoff }, func(s *crosslang.HighLevelSignal) *crosslang.GoRetryBackoffDeclaration { return s.GoRetryBackoff }),
	"conc.pool.unbounded_queue_or_concurrency":       bindGoLoopSpawn,
	"concurrency.unbounded_task_fanout":              bindGoLoopSpawn,
	"conc.task.worker_cancel_exit_missing":           bindGoTaskLifecycle,
	"conc.task.owned_task_join_missing":              bindGoTaskLifecycle,
	"lifecycle.cancellation_shutdown_gap":            bindGoTaskLifecycle,
	"go.conc.mutex_value_copy":                       bindRequired("go-mutex-value-copy/1", func(r *Finding) **crosslang.GoMutexValueCopyDeclaration { return &r.GoMutexValueCopy }, func(s *crosslang.HighLevelSignal) *crosslang.GoMutexValueCopyDeclaration { return s.GoMutexValueCopy }),
	"go.conc.defer_unlock_in_loop":                   bindRequired("go-defer-unlock-loop/1", func(r *Finding) **crosslang.GoDeferUnlockLoopDeclaration { return &r.GoDeferUnlockLoop }, func(s *crosslang.HighLevelSignal) *crosslang.GoDeferUnlockLoopDeclaration { return s.GoDeferUnlockLoop }),
	"conc.lock.heavy_compute_in_critical_section":    bindRequired("go-lock-work/1", func(r *Finding) **crosslang.GoHeavyWorkDeclaration { return &r.GoHeavyWork }, func(s *crosslang.HighLevelSignal) *crosslang.GoHeavyWorkDeclaration { return s.GoHeavyWork }),
	"linux.resource.unclosed_handle_on_exit":         bindRequired("go-resource-declaration/1", func(r *Finding) **crosslang.GoResourceDeclaration { return &r.GoResource }, func(s *crosslang.HighLevelSignal) *crosslang.GoResourceDeclaration { return s.GoResource }),
	"net.http.transport_not_reused":                  bindRequired("go-http-transport/1", func(r *Finding) **crosslang.GoHTTPTransportDeclaration { return &r.GoHTTPTransport }, func(s *crosslang.HighLevelSignal) *crosslang.GoHTTPTransportDeclaration { return s.GoHTTPTransport }),
	"net.dbpool.replica_worker_oversubscription":     bindGoDBPool,
	"net.dbpool.acquire_wait_unbounded":              bindGoDBPool,
	"net.dbpool.idle_lifetime_mismatch":              bindGoDBPool,
	"net.http.body_drain_contract_broken":            bindRequired("go-http-body-drain/1", func(r *Finding) **crosslang.GoHTTPBodyDrainDeclaration { return &r.GoHTTPBodyDrain }, func(s *crosslang.HighLevelSignal) *crosslang.GoHTTPBodyDrainDeclaration { return s.GoHTTPBodyDrain }),
	"net.retry.multilayer_amplification": bindRequired("go-retry-amplification/1", func(r *Finding) **crosslang.GoRetryAmplificationDeclaration { return &r.GoRetryAmplification }, func(s *crosslang.HighLevelSignal) *crosslang.GoRetryAmplificationDeclaration {
		return s.GoRetryAmplification
	}),
	"net.resilience.downstream_breaker_unverified": bindRequired("go-circuit-breaker/1", func(r *Finding) **crosslang.GoCircuitBreakerDeclaration { return &r.GoCircuitBreaker }, func(s *crosslang.HighLevelSignal) *crosslang.GoCircuitBreakerDeclaration { return s.GoCircuitBreaker }),
	"net.timeout.nested_budget_inversion": bindRequired("go-timeout-inversion/1", func(r *Finding) **crosslang.GoTimeoutInversionDeclaration { return &r.GoTimeoutInversion }, func(s *crosslang.HighLevelSignal) *crosslang.GoTimeoutInversionDeclaration {
		return s.GoTimeoutInversion
	}),
	"net.resilience.shared_pool_missing_bulkhead": bindRequired("go-downstream-bulkhead/1", func(r *Finding) **crosslang.GoDownstreamBulkheadDeclaration { return &r.GoDownstreamBulkhead }, func(s *crosslang.HighLevelSignal) *crosslang.GoDownstreamBulkheadDeclaration {
		return s.GoDownstreamBulkhead
	}),
	"infra.nginx.keepalive_link_broken": bindRequired("nginx-keepalive-link/1", func(r *Finding) **crosslang.NginxKeepaliveDeclaration { return &r.NginxKeepalive }, func(s *crosslang.HighLevelSignal) *crosslang.NginxKeepaliveDeclaration { return s.NginxKeepalive }),
	"infra.nginx.streaming_buffer_conflict": bindRequired("nginx-streaming-buffer/1", func(r *Finding) **crosslang.NginxStreamingBufferDeclaration { return &r.NginxStreamingBuffer }, func(s *crosslang.HighLevelSignal) *crosslang.NginxStreamingBufferDeclaration {
		return s.NginxStreamingBuffer
	}),
	"infra.linux.fd_budget_layer_mismatch":         bindLinuxBudget,
	"infra.linux.listen_backlog_exceeds_somaxconn": bindLinuxBudget,
	"infra.linux.swappiness_context_unverified":    bindRequired("sysctl-swappiness/1", func(r *Finding) **crosslang.SysctlSwappinessDeclaration { return &r.SysctlSwappiness }, func(s *crosslang.HighLevelSignal) *crosslang.SysctlSwappinessDeclaration { return s.SysctlSwappiness }),
	"arch.boundary.dip_concrete_infra_dep": bindRequired("go-architecture-boundary/1", func(r *Finding) **crosslang.GoArchitectureBoundaryDeclaration { return &r.GoArchitectureBoundary }, func(s *crosslang.HighLevelSignal) *crosslang.GoArchitectureBoundaryDeclaration {
		return s.GoArchitectureBoundary
	}),
	"arch.pattern.missing_acl_adapter": func(_ *Finding, sig *crosslang.HighLevelSignal) bool {
		return sig.GoArchitectureBoundary != nil
	},
	"algo.loop.invariant_regex_or_template_compile": bindGoHotLoop,
	"algo.alloc.quadratic_string_accumulation":      bindGoHotLoop,
	"algo.alloc.hot_format_allocation":              bindGoHotLoop,
	"algo.alloc.hot_encoder_allocation":             bindGoHotLoop,
	"algo.alloc.nonescaping_buffer_reallocated":     bindGoHotLoop,
	"algo.loop.repeated_linear_lookup":              bindGoHotLoop,
	"algo.alloc.known_cardinality_prealloc_missing": bindGoHotLoop,
	"algo.loop.remote_n_plus_one_io":                bindGoHotLoop,
	"algo.container.repeated_element_shift":         bindGoHotLoop,
	"algo.container.backing_store_retained":         bindGoHotLoop,
	"algo.pool.object_reset_missing":                bindGoPool,
	"algo.pool.used_after_return":                   bindGoPool,
	"algo.pool.oversized_buffer_retained":           bindGoPool,
	"pipe.data.missing_zero_error_collapsed":        bindRequired("go-pipeline-fallback/1", func(r *Finding) **crosslang.GoPipelineEvidence { return &r.GoPipeline }, func(s *crosslang.HighLevelSignal) *crosslang.GoPipelineEvidence { return s.GoPipeline }),
	"pipe.storage.upsert_partial_overwrite":         bindRequired("go-upsert/1", func(r *Finding) **crosslang.GoPipelineEvidence { return &r.GoPipeline }, func(s *crosslang.HighLevelSignal) *crosslang.GoPipelineEvidence { return s.GoPipeline }),
	"pipe.stream.watermark_nonmonotonic":            bindRequired("go-watermark/1", func(r *Finding) **crosslang.GoPipelineEvidence { return &r.GoPipeline }, func(s *crosslang.HighLevelSignal) *crosslang.GoPipelineEvidence { return s.GoPipeline }),
	"pipe.tx.write_isolation_boundary_missing":      bindRequired("go-write-isolation/1", func(r *Finding) **crosslang.GoPipelineEvidence { return &r.GoPipeline }, func(s *crosslang.HighLevelSignal) *crosslang.GoPipelineEvidence { return s.GoPipeline }),
}

func Signals(signals []crosslang.HighLevelSignal) []Finding {
	result := make([]Finding, 0, len(signals))
	for _, sig := range signals {
		result = append(result, projectSignalFinding(sig))
	}
	return result
}

func projectSignalFinding(sig crosslang.HighLevelSignal) Finding {
	compat := signalLayers[sig.SignalID]
	crosslang.PopulateCanonicalMeta(&sig)
	kind := "probable_violation"
	if isMetricSignalID(sig.SignalID) {
		kind = "metric"
	}
	row := Finding{Source: "track_b", Layer: compat, FindingKind: kind, Severity: sig.Severity, Capability: sig.Capability, Signal: &sig}
	capSpec, hasCapSpec := signalCapabilityHandlers[sig.Capability]
	if hasCapSpec && capSpec.layer != nil {
		if layer := capSpec.layer(sig); layer != "" {
			row.Layer = layer
		}
	}
	if !hasCapSpec || capSpec.canBind == nil || capSpec.canBind(sig) {
		bindSignalEvidence(&row, &sig, compat)
	}
	applyBindingMetadata(&row)
	return row
}

func bindSignalEvidence(row *Finding, sig *crosslang.HighLevelSignal, compat string) {
	binding, ok := bindingForSignal(sig.SignalID, sig.Capability, sig.Detail, sig.SuggestedAction)
	if !ok {
		return
	}
	row.Layer, row.Binding = binding.Layer, &binding
	applyBindingMetadata(row)
	if handler, ok := predicateEvidenceHandlers[binding.Predicate]; ok && !handler(row, sig) {
		row.Layer, row.Binding, row.Capability = compat, nil, ""
		sig.Capability = ""
	}
}

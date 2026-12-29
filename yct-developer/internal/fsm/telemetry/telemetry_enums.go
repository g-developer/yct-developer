package telemetry

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"

var validTelemetryHosts = map[string]bool{
	eventbus.HostAGY:    true,
	eventbus.HostClaude: true,
	eventbus.HostCodex:  true,
	eventbus.HostGit:    true,
	eventbus.HostCI:     true,
}

var validTelemetryStates = map[string]bool{
	eventbus.StateS0SessionInit:      true,
	eventbus.StateS1IntentReceived:   true,
	eventbus.StateS2ContractTouched:  true,
	eventbus.StateS3CodingInFlight:   true,
	eventbus.StateS4DebuggingFailure: true,
	eventbus.StateS5PreDeliveryStop:  true,
}

var validTelemetryRawEvents = map[string]bool{
	"S1":                 true,
	"SessionStart":       true,
	"PreInvocation":      true,
	"PostInvocation":     true,
	"PreToolUse":         true,
	"PostToolUse":        true,
	"ContextCompact":     true,
	"PreCompact":         true,
	"PostCompact":        true,
	"Stop":               true,
	"SubagentStop":       true,
	"UserPromptSubmit":   true,
	"PostToolUseFailure": true,
	"SubagentStart":      true,
	"Interrupt":          true,
	"SessionEnd":         true,
	"pre-commit":         true,
	"pre-push":           true,
	"ci-gate":            true,
}

var validTelemetryOutcomes = map[string]bool{
	"":                      true,
	OutcomeDetected:         true,
	OutcomeShown:            true,
	OutcomePrevented:        true,
	OutcomeAdopted:          true,
	OutcomeIgnored:          true,
	OutcomeIrrelevant:       true,
	OutcomeNAFalsePositive:  true,
	OutcomeBudgetSuppressed: true,
	OutcomeUnknown:          true,
}

var validTelemetryDegradedReasons = map[string]bool{
	"":                                true,
	"unknown_edit_tool":               true,
	"lock_timeout":                    true,
	"delta_suppressed:parse_error":    true,
	"max_stop_continuations_exceeded": true,
}

func validTelemetryHost(host string) bool {
	return validTelemetryHosts[host]
}

func validTelemetryEvent(e TelemetryEvent) bool {
	if !validTelemetryEventBase(e) {
		return false
	}
	if e.SceneTag != "" && !validTelemetryScene(e.SceneTag) {
		return false
	}
	return validTelemetryEntity(e)
}

func validTelemetryEventBase(e TelemetryEvent) bool {
	return validTelemetryHost(e.Host) && e.TokenCount >= 0 && e.LatencyMS >= 0 &&
		e.Transition == "" && e.ExitSource == "" &&
		validTelemetryStates[e.FSMState] && validTelemetryRawEvents[e.RawEvent] &&
		validTelemetryOutcomes[e.Outcome] && validTelemetryDegradedReasons[e.DegradedReason]
}

func validTelemetryEntity(e TelemetryEvent) bool {
	switch e.EntityType {
	case "":
		return e.EntityID == "" && e.SceneTag == ""
	case "L1_scene_playbook":
		return e.SceneTag != "" && e.EntityID == "playbook."+e.SceneTag
	case "L1_card":
		return validTelemetryCard(e.EntityID)
	}
	return false
}

// 这些标识来自已通过编译器校验的目录。运行时传入的快照不能扩展遥测闭表。
var validTelemetryScenes = map[string]bool{
	"cache.cluster_and_bigkey":                       true,
	"cache.hotkey_and_stampede":                      true,
	"cache.http_cdn_caching":                         true,
	"cache.local_vs_distributed":                     true,
	"cache.negative_and_invalidation":                true,
	"concurrency.goroutine_lifecycle_and_cancel":     true,
	"concurrency.lock_granularity_and_io":            true,
	"concurrency.shared_state_race":                  true,
	"concurrency.subprocess_and_pipe":                true,
	"concurrency.worker_pool_and_backpressure":       true,
	"contract.api_wire_compat":                       true,
	"contract.error_code_semantics":                  true,
	"contract.idempotency_and_outbox":                true,
	"contract.protobuf_schema_evo":                   true,
	"contract.state_machine_exhaustiveness":          true,
	"deploy.config_and_feature_flags":                true,
	"deploy.container_and_runtime_limits":            true,
	"deploy.zero_downtime_rollout_and_rollback":      true,
	"observability.distributed_tracing_propagation":  true,
	"observability.healthcheck_and_readiness":        true,
	"observability.incident_triage_and_diagnostics":  true,
	"observability.metrics_cardinality_and_slo":      true,
	"observability.structured_logging_and_redaction": true,
	"performance.batch_and_n_plus_1":                 true,
	"performance.connection_pool_sizing":             true,
	"performance.memory_and_pool_reuse":              true,
	"performance.numeric_precision_and_time":         true,
	"performance.streaming_and_payload_bounds":       true,
	"refactoring.legacy_strangler_and_dual_run":      true,
	"refactoring.module_boundary_and_decoupling":     true,
	"resilience.circuit_breaker_and_bulkhead":        true,
	"resilience.graceful_shutdown_and_drain":         true,
	"resilience.queue_and_dlq_recovery":              true,
	"resilience.rate_limit_and_degradation":          true,
	"resilience.timeout_and_retry":                   true,
	"security.authn_authz_boundary":                  true,
	"security.file_path_and_archive":                 true,
	"security.injection_and_input_validation":        true,
	"security.secret_and_crypto":                     true,
	"security.ssrf_and_egress_control":               true,
	"storage.pagination_and_indexing":                true,
	"storage.schema_migration":                       true,
	"storage.temporal_history_audit":                 true,
	"storage.tx_and_locking":                         true,
	"storage.upsert_partial_write":                   true,
	"testing.concurrency_and_race_testing":           true,
	"testing.contract_and_migration_testing":         true,
	"testing.failure_injection_and_chaos":            true,
	"testing.flaky_and_time_determinism":             true,
	"testing.regression_and_boundary_cases":          true,
}

func validTelemetryScene(value string) bool {
	return validTelemetryScenes[value]
}

var validTelemetryCards = map[string]bool{
	"card.cache.cluster_bigkey_and_scan_safety":                 true,
	"card.cache.hotkey_singleflight_and_jitter":                 true,
	"card.cache.http_cdn_private_header_guard":                  true,
	"card.cache.local_cache_bound_and_coherence":                true,
	"card.cache.negative_result_poisoning":                      true,
	"card.cache.write_through_invalidation_order":               true,
	"card.concurrency.bound_subprocess_output":                  true,
	"card.concurrency.bounded_work_lifecycle":                   true,
	"card.concurrency.fastapi_lifespan_and_async_route":         true,
	"card.concurrency.go_mutex_copy_and_defer_discipline":       true,
	"card.concurrency.keep_slow_io_outside_lock":                true,
	"card.concurrency.lock_order_and_scope":                     true,
	"card.concurrency.lock_striping_and_rw_contention":          true,
	"card.concurrency.no_blocking_io_under_lock":                true,
	"card.concurrency.python_asyncio_event_loop_hygiene":        true,
	"card.concurrency.scope_resources_and_streams":              true,
	"card.concurrency.shared_state_race_and_atomics":            true,
	"card.concurrency.subprocess_pipe_drain_and_reap":           true,
	"card.concurrency.thread_pool_queue_rejection_policy":       true,
	"card.concurrency.worker_lifecycle_panic_isolation":         true,
	"card.contract.api_boundary_dto_and_versioning":             true,
	"card.contract.compare_source_metric_contracts":             true,
	"card.contract.exhaustive_state_transitions":                true,
	"card.contract.explicit_error_classification":               true,
	"card.contract.gin_middleware_and_ctx_propagation":          true,
	"card.contract.idempotency_key_and_outbox":                  true,
	"card.contract.java_exception_hierarchy_boundary":           true,
	"card.contract.nextjs_server_client_boundary":               true,
	"card.contract.preserve_missing_data_semantics":             true,
	"card.contract.protobuf_field_number_reservation":           true,
	"card.contract.public_wire_backward_compat":                 true,
	"card.contract.typescript_unknown_and_boundary_typing":      true,
	"card.deploy.config_fail_fast_and_safe_defaults":            true,
	"card.deploy.container_cgroup_cpu_mem_alignment":            true,
	"card.deploy.expand_migrate_contract_rollout":               true,
	"card.deploy.feature_flag_lifecycle_and_kill_switch":        true,
	"card.deploy.verify_runtime_resource_limits":                true,
	"card.observability.code_comments_invariants_and_todos":     true,
	"card.observability.distributed_trace_context_propagation":  true,
	"card.observability.incident_triage_and_profiling_safety":   true,
	"card.observability.liveness_vs_readiness_separation":       true,
	"card.observability.metrics_low_cardinality_and_slo":        true,
	"card.observability.readiness_and_drain":                    true,
	"card.observability.structured_logging_and_pii_redaction":   true,
	"card.performance.avoid_repeated_hot_work":                  true,
	"card.performance.batch_eliminate_n_plus_1":                 true,
	"card.performance.bounded_stream_and_payload":               true,
	"card.performance.db_conn_pool_sizing_and_matching":         true,
	"card.performance.decimal_money_and_utc_clock":              true,
	"card.performance.hot_path_prealloc_and_escape":             true,
	"card.performance.http_transport_pool_and_body_drain":       true,
	"card.performance.object_pool_reset_and_cap":                true,
	"card.performance.zero_copy_and_io_buffering":               true,
	"card.refactoring.break_god_object_with_guard_tests":        true,
	"card.refactoring.dependency_hygiene_and_minimal_surface":   true,
	"card.refactoring.dependency_inversion_and_acyclic_layers":  true,
	"card.refactoring.go_consumer_interface_and_package_design": true,
	"card.refactoring.java_layered_service_tx_boundary":         true,
	"card.refactoring.narrow_consumer_contracts":                true,
	"card.refactoring.python_typing_and_module_layout":          true,
	"card.refactoring.react_effect_cleanup_and_xss_guard":       true,
	"card.refactoring.separate_decisions_from_effects":          true,
	"card.refactoring.strangler_fig_and_dual_run_cutover":       true,
	"card.refactoring.strategy_state_over_branch_chains":        true,
	"card.resilience.bound_transport_work":                      true,
	"card.resilience.bulkhead_downstream_isolation":             true,
	"card.resilience.circuit_breaker_state_machine":             true,
	"card.resilience.explicit_deadline_propagation":             true,
	"card.resilience.graceful_shutdown_sigterm_drain":           true,
	"card.resilience.ingress_rate_limit_and_degradation":        true,
	"card.resilience.load_balancer_outlier_and_shedding":        true,
	"card.resilience.mq_dlq_and_poison_pill_isolation":          true,
	"card.resilience.nested_timeout_truncation":                 true,
	"card.resilience.retry_only_with_budget":                    true,
	"card.security.authn_authz_tenant_boundary":                 true,
	"card.security.boundary_input_validation_and_limits":        true,
	"card.security.csprng_tls_and_constant_time":                true,
	"card.security.parameterized_query_and_injection_guard":     true,
	"card.security.path_traversal_and_symlink_guard":            true,
	"card.security.secret_no_hardcoded_fallback":                true,
	"card.security.ssrf_egress_ip_and_redirect_guard":           true,
	"card.storage.bound_transaction_lock_wait":                  true,
	"card.storage.bound_working_set":                            true,
	"card.storage.cursor_pagination_and_bounds":                 true,
	"card.storage.index_selectivity_and_sargable_queries":       true,
	"card.storage.preserve_ordered_replay":                      true,
	"card.storage.spring_transactional_and_bean_di":             true,
	"card.storage.sql_constraint_conflict_handling":             true,
	"card.storage.temporal_history_immutability":                true,
	"card.storage.tx_rollback_and_deadlock_retry":               true,
	"card.storage.upsert_partial_overwrite_guard":               true,
	"card.storage.zero_downtime_ddl_migration":                  true,
	"card.testing.boundary_table_driven_no_skip":                true,
	"card.testing.concurrency_race_and_leak_detection":          true,
	"card.testing.contract_and_migration_roundtrip":             true,
	"card.testing.deterministic_clock_and_no_sleep":             true,
	"card.testing.fault_injection_and_degradation_verify":       true,
	"card.testing.integration_boundary_assertions":              true,
}

func validTelemetryCard(value string) bool {
	return validTelemetryCards[value]
}

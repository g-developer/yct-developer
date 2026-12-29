package crosslang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

// Domain identifies one of the 6 owner-mandated cross-language high-level engineering domains.
type Domain = protocol.Domain

const (
	DomainArchitecture   = protocol.DomainArchitecture
	DomainLinuxSystem    = protocol.DomainLinuxSystem
	DomainNetworkLB      = protocol.DomainNetworkLB
	DomainConcurrency    = protocol.DomainConcurrency
	DomainAlgorithmHotDS = protocol.DomainAlgorithmHotDS
	DomainDataPipeline   = protocol.DomainDataPipeline
)

const (
	NginxKeepaliveLinkCapability      = "nginx-keepalive-link"
	GoDomainInfraDependencyCapability = "go-domain-infra-dependency"
)

// Non-canonical architecture pattern diagnostics. These are additive and intentionally excluded from AllCanonicalSignals.
const (
	SigArchFactoryRegistryGap       = "arch_factory_registry_gap"
	SigArchGodFile                  = "arch_god_file"
	SigArchGodStruct                = "arch_god_struct"
	SigArchExcessiveParams          = "arch_excessive_params"
	SigArchStatefulClosure          = "arch_stateful_closure"
	SigArchTransportSQL             = "arch_transport_sql"
	SigArchBooleanOptions           = "arch_boolean_options"
	SigArchNativeCrossLayer         = "arch_native_cross_layer"
	SigArchNativeInterfaceBloat     = "arch_native_interface_bloat"
	SigArchStateMagicInAdapter      = "arch_state_magic_in_adapter"
	SigArchStateTransitionAsymmetry = "arch_state_transition_asymmetry"
	SigArchPackageFileBloat         = "arch_package_file_bloat"
	SigArchNestedModuleLayout       = "arch_nested_module_layout"
	SigArchMilestoneFileDrift       = "arch_milestone_file_drift"
)

// Canonical cross-language high-level signal IDs (29 closed signals synced with schemas/shared-defs.v2.json).
const (
	// 1. Architecture & design patterns
	SigArchOverlongFunction         = "arch_overlong_function"
	SigArchHighCyclomaticComplexity = "arch_high_cyclomatic_complexity"
	SigArchExcessiveFanOut          = "arch_excessive_fan_out"
	SigArchCrossLayerCoupling       = "arch_cross_layer_coupling"
	SigArchLargeBranchChain         = "arch_large_branch_chain"
	SigArchInterfaceBloat           = "arch_interface_bloat"

	// 2. Linux design philosophy & system tuning
	SigLinuxFDOrResourceLeak     = "linux_fd_or_resource_leak"
	SigLinuxUnboundedPipeProcess = "linux_unbounded_pipe_or_process"
	SigLinuxUnboundedMemoryOrIO  = "linux_unbounded_memory_or_io"
	SigLinuxContainerCgroupOOM   = "linux_container_cgroup_oom_risk"
	SigLinuxKernelSysctlRisk     = "linux_kernel_sysctl_risk"

	// 3. Networking & load balancing
	SigNetMissingTimeout               = "net_missing_timeout"
	SigNetConnPoolOrKeepAliveMissing   = "net_conn_pool_or_keepalive_missing"
	SigNetRetryStormOrNoBackoff        = "net_retry_storm_or_no_backoff"
	SigNetMissingCircuitOrBackpressure = "net_missing_circuit_breaker_or_backpressure"
	SigNetLBHealthcheckOrDrainRisk     = "net_lb_healthcheck_or_drain_risk"

	// 4. Concurrency & deadlocks
	SigConcLockOrderInversion    = "conc_lock_order_inversion"
	SigConcIOUnderLock           = "conc_io_under_lock"
	SigConcUnboundedQueueOrTasks = "conc_unbounded_queue_or_tasks"
	SigConcTaskLeakOrNoCancel    = "conc_task_leak_or_missing_cancel"
	SigGoMutexCopyOrDeferLeak    = "go_mutex_copy_or_defer_leak"

	// 5. Algorithmic complexity & hot data structures
	SigAlgoNestedLookupInLoop     = "algo_nested_lookup_in_loop"
	SigAlgoRepeatedAllocInHotLoop = "algo_repeated_alloc_in_hot_loop"
	SigAlgoLargeContainerDegrade  = "algo_large_container_degradation"

	// 6. Multi-source data pipeline consistency (strictly generic, zero business terms)
	SigPipeSilentNullFallback      = "pipe_silent_null_fallback"
	SigPipeMultiSourceMetricDrift  = "pipe_multi_source_metric_drift"
	SigPipeIdempotencyKeyOverwrite = "pipe_idempotency_key_overwrite"
	SigPipeWatermarkRollback       = "pipe_watermark_rollback"
	SigPipeLateOutOfOrderData      = "pipe_late_out_of_order_data"
	SigPipeDirtyWriteIsolation     = "pipe_dirty_write_isolation"
)

// AllCanonicalSignals enumerates all 29 closed cross-language signals across the 6 domains.
var AllCanonicalSignals = []string{
	SigArchOverlongFunction,
	SigArchHighCyclomaticComplexity,
	SigArchExcessiveFanOut,
	SigArchCrossLayerCoupling,
	SigArchLargeBranchChain,
	SigArchInterfaceBloat,
	SigLinuxFDOrResourceLeak,
	SigLinuxUnboundedPipeProcess,
	SigLinuxUnboundedMemoryOrIO,
	SigLinuxContainerCgroupOOM,
	SigLinuxKernelSysctlRisk,
	SigNetMissingTimeout,
	SigNetConnPoolOrKeepAliveMissing,
	SigNetRetryStormOrNoBackoff,
	SigNetMissingCircuitOrBackpressure,
	SigNetLBHealthcheckOrDrainRisk,
	SigConcLockOrderInversion,
	SigConcIOUnderLock,
	SigConcUnboundedQueueOrTasks,
	SigConcTaskLeakOrNoCancel,
	SigGoMutexCopyOrDeferLeak,
	SigAlgoNestedLookupInLoop,
	SigAlgoRepeatedAllocInHotLoop,
	SigAlgoLargeContainerDegrade,
	SigPipeSilentNullFallback,
	SigPipeMultiSourceMetricDrift,
	SigPipeIdempotencyKeyOverwrite,
	SigPipeWatermarkRollback,
	SigPipeLateOutOfOrderData,
	SigPipeDirtyWriteIsolation,
}

// HighLevelSignal is the unified language- & infra-agnostic intermediate signal produced by thin adapters.
type (
	HighLevelSignal                     = protocol.HighLevelSignal
	DockerImageReferenceDeclaration     = protocol.DockerImageReferenceDeclaration
	GoLockOrderCycle                    = protocol.GoLockOrderCycle
	GoLockOrderEdge                     = protocol.GoLockOrderEdge
	NginxRetryDeclaration               = protocol.NginxRetryDeclaration
	NginxKeepaliveDeclaration           = protocol.NginxKeepaliveDeclaration
	NginxStreamingBufferDeclaration     = protocol.NginxStreamingBufferDeclaration
	LinuxBudgetDeclaration              = protocol.LinuxBudgetDeclaration
	SysctlSwappinessDeclaration         = protocol.SysctlSwappinessDeclaration
	GoArchitectureBoundaryDeclaration   = protocol.GoArchitectureBoundaryDeclaration
	ComposePrivilegedDeclaration        = protocol.ComposePrivilegedDeclaration
	ComposeStopSignalDeclaration        = protocol.ComposeStopSignalDeclaration
	SysctlTCPTimeWaitRecycleDeclaration = protocol.SysctlTCPTimeWaitRecycleDeclaration
	K8sContainerDeclaration             = protocol.K8sContainerDeclaration
	K8sReadinessDeclaration             = protocol.K8sReadinessDeclaration
	K8sPreStopGrace                     = protocol.K8sPreStopGrace
	SQLQueryDeclaration                 = protocol.SQLQueryDeclaration
	SQLLockWaitDeclaration              = protocol.SQLLockWaitDeclaration
	SQLMultiSourceMetricDeclaration     = protocol.SQLMultiSourceMetricDeclaration
	SQLLateEventDeclaration             = protocol.SQLLateEventDeclaration
	GoSubprocessDeclaration             = protocol.GoSubprocessDeclaration
	GoSubprocessPipeDeclaration         = protocol.GoSubprocessPipeDeclaration
	GoPayloadReadDeclaration            = protocol.GoPayloadReadDeclaration
	GoOutboundDeclaration               = protocol.GoOutboundDeclaration
	K8sIngressAdmissionDeclaration      = protocol.K8sIngressAdmissionDeclaration
	NginxRetryBudgetDeclaration         = protocol.NginxRetryBudgetDeclaration
	K8sContainerResourceLimit           = protocol.K8sContainerResourceLimit
	K8sResourceLimitsDeclaration        = protocol.K8sResourceLimitsDeclaration
	K8sRuntimeBudgetDeclaration         = protocol.K8sRuntimeBudgetDeclaration
	K8sLivenessExternalDeclaration      = protocol.K8sLivenessExternalDeclaration
	K8sOutlierPolicyDeclaration         = protocol.K8sOutlierPolicyDeclaration
	GoRetryBackoffDeclaration           = protocol.GoRetryBackoffDeclaration
	GoLoopSpawnDeclaration              = protocol.GoLoopSpawnDeclaration
	GoTaskLifecycleDeclaration          = protocol.GoTaskLifecycleDeclaration
	GoMutexValueCopyDeclaration         = protocol.GoMutexValueCopyDeclaration
	GoDeferUnlockLoopDeclaration        = protocol.GoDeferUnlockLoopDeclaration
	GoHeavyWorkDeclaration              = protocol.GoHeavyWorkDeclaration
	GoResourceDeclaration               = protocol.GoResourceDeclaration
	GoHTTPTransportDeclaration          = protocol.GoHTTPTransportDeclaration
	GoDBPoolContractDeclaration         = protocol.GoDBPoolContractDeclaration
	GoHTTPBodyDrainDeclaration          = protocol.GoHTTPBodyDrainDeclaration
	GoRetryAmplificationDeclaration     = protocol.GoRetryAmplificationDeclaration
	GoCircuitBreakerDeclaration         = protocol.GoCircuitBreakerDeclaration
	GoTimeoutInversionDeclaration       = protocol.GoTimeoutInversionDeclaration
	GoDownstreamBulkheadDeclaration     = protocol.GoDownstreamBulkheadDeclaration
	GoHotLoopEvidence                   = protocol.GoHotLoopEvidence
	GoPoolEvidence                      = protocol.GoPoolEvidence
	GoPipelineEvidence                  = protocol.GoPipelineEvidence
)

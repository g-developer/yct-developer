package protocol

import (
	"fmt"
	"strings"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
)

// Domain identifies one of the 6 owner-mandated cross-language high-level engineering domains.
type Domain string

const (
	DomainArchitecture   Domain = "architecture_and_patterns"
	DomainLinuxSystem    Domain = "linux_and_system_tuning"
	DomainNetworkLB      Domain = "network_and_load_balancing"
	DomainConcurrency    Domain = "concurrency_and_deadlocks"
	DomainAlgorithmHotDS Domain = "algorithm_and_hot_ds"
	DomainDataPipeline   Domain = "multi_source_data_pipeline"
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
type HighLevelSignal struct {
	SignalID        string          `json:"signal_id"`
	Domain          Domain          `json:"domain"`
	AdapterKind     string          `json:"adapter_kind"`      // go | python | typescript | java | dockerfile | docker_compose | nginx | kubernetes | sql | sysctl
	File            string          `json:"file"`              // repo-relative slash path
	SectionOrSymbol string          `json:"section_or_symbol"` // function/method/type or config section (e.g. "upstream api", "container:app")
	LineStart       int             `json:"line_start"`
	LineEnd         int             `json:"line_end"`
	Lines           []int           `json:"lines,omitempty"`
	Severity        string          `json:"severity"`   // block | audit_required | advisory
	Confidence      string          `json:"confidence"` // high | medium
	Snippet         string          `json:"snippet"`
	Detail          string          `json:"detail"`
	SuggestedAction string          `json:"suggested_action"`
	CanonicalFamily string          `json:"canonical_family,omitempty"`
	DedupKey        string          `json:"dedup_key,omitempty"`
	FoldedSignals   []string        `json:"folded_signals,omitempty"`
	LockOrder       []GoLockWitness `json:"-"`
	GoOwnership     bool            `json:"-"`
	Capability      string          `json:"-"`
	JDBCTryResource bool            `json:"-"`

	K8sReadiness             *K8sReadinessDeclaration             `json:"-"`
	K8sPreStopGrace          *K8sPreStopGrace                     `json:"-"`
	ComposePrivileged        *ComposePrivilegedDeclaration        `json:"-"`
	ComposeStopSignal        *ComposeStopSignalDeclaration        `json:"-"`
	SysctlTCPTimeWaitRecycle *SysctlTCPTimeWaitRecycleDeclaration `json:"-"`
	GoLockOrderCycle         *GoLockOrderCycle                    `json:"-"`
	GoImportCycle            []GoImportSite                       `json:"-"`
	NginxRetryDeclaration    *NginxRetryDeclaration               `json:"-"`
	SQLQueryDeclaration      *SQLQueryDeclaration                 `json:"-"`
	SQLLockWait              *SQLLockWaitDeclaration              `json:"-"`
	SQLMultiSourceMetric     *SQLMultiSourceMetricDeclaration     `json:"-"`
	SQLLateEvent             *SQLLateEventDeclaration             `json:"-"`
	DockerImageReference     *DockerImageReferenceDeclaration     `json:"-"`
	GoSubprocessDeclaration  *GoSubprocessDeclaration             `json:"-"`
	GoSubprocessPipe         *GoSubprocessPipeDeclaration         `json:"-"`
	GoPayloadReadDeclaration *GoPayloadReadDeclaration            `json:"-"`
	GoOutboundDeclaration    *GoOutboundDeclaration               `json:"-"`
	K8sIngressAdmission      *K8sIngressAdmissionDeclaration      `json:"-"`
	NginxRetryBudget         *NginxRetryBudgetDeclaration         `json:"-"`
	K8sResourceLimits        *K8sResourceLimitsDeclaration        `json:"-"`
	K8sRuntimeBudget         *K8sRuntimeBudgetDeclaration         `json:"-"`
	K8sLivenessExternal      *K8sLivenessExternalDeclaration      `json:"-"`
	K8sOutlierPolicy         *K8sOutlierPolicyDeclaration         `json:"-"`
	GoRetryBackoff           *GoRetryBackoffDeclaration           `json:"-"`
	GoLoopSpawn              *GoLoopSpawnDeclaration              `json:"-"`
	GoTaskLifecycle          *GoTaskLifecycleDeclaration          `json:"-"`
	GoHeavyWork              *GoHeavyWorkDeclaration              `json:"-"`
	GoResource               *GoResourceDeclaration               `json:"-"`
	GoHTTPTransport          *GoHTTPTransportDeclaration          `json:"-"`
	GoDBPoolContract         *GoDBPoolContractDeclaration         `json:"-"`
	GoHTTPBodyDrain          *GoHTTPBodyDrainDeclaration          `json:"-"`
	GoRetryAmplification     *GoRetryAmplificationDeclaration     `json:"-"`
	GoCircuitBreaker         *GoCircuitBreakerDeclaration         `json:"-"`
	GoTimeoutInversion       *GoTimeoutInversionDeclaration       `json:"-"`
	GoDownstreamBulkhead     *GoDownstreamBulkheadDeclaration     `json:"-"`
	GoMutexValueCopy         *GoMutexValueCopyDeclaration         `json:"-"`
	GoDeferUnlockLoop        *GoDeferUnlockLoopDeclaration        `json:"-"`
	NginxKeepalive           *NginxKeepaliveDeclaration           `json:"-"`
	NginxStreamingBuffer     *NginxStreamingBufferDeclaration     `json:"-"`
	LinuxBudget              *LinuxBudgetDeclaration              `json:"-"`
	SysctlSwappiness         *SysctlSwappinessDeclaration         `json:"-"`
	GoArchitectureBoundary   *GoArchitectureBoundaryDeclaration   `json:"-"`
	GoHotLoop                *GoHotLoopEvidence                   `json:"-"`
	GoPool                   *GoPoolEvidence                      `json:"-"`
	GoPipeline               *GoPipelineEvidence                  `json:"-"`
}

type DockerImageReferenceDeclaration struct {
	Image             string           `json:"image"`
	Tag               *string          `json:"tag"`
	ImmutableDigest   string           `json:"immutable_digest"`
	DeclarationAnchor archfacts.Anchor `json:"declaration_anchor"`
	IsFinalStage      bool             `json:"is_final_stage"`
}

type GoLockOrderCycle struct {
	Edges []GoLockOrderEdge `json:"edges"`
}

type GoLockOrderEdge struct {
	From        string             `json:"from"`
	To          string             `json:"to"`
	Function    string             `json:"function"`
	Callee      string             `json:"callee,omitempty"`
	Anchor      archfacts.Anchor   `json:"anchor"`
	CallChain   []archfacts.Anchor `json:"call_chain,omitempty"`
	Acquisition archfacts.Anchor   `json:"acquisition"`
}

type NginxRetryDeclaration struct {
	Scope              string           `json:"scope"`
	ScopeAt            archfacts.Anchor `json:"scope_at"`
	ProxyPassAt        archfacts.Anchor `json:"proxy_pass_at"`
	DirectiveAt        archfacts.Anchor `json:"directive_at"`
	DeclaredConditions []string         `json:"declared_conditions"`
}

type NginxKeepaliveDeclaration struct {
	ScopeAnchor     archfacts.Anchor `json:"scope_anchor"`
	UpstreamAnchor  archfacts.Anchor `json:"upstream_anchor"`
	UpstreamName    string           `json:"upstream_name"`
	ProxyPassAnchor archfacts.Anchor `json:"proxy_pass_anchor"`
	FailureKind     string           `json:"failure_kind"`
	FailureReason   string           `json:"failure_reason"`
	PoolObserved    bool             `json:"pool_observed"`
	HTTPVersion     string           `json:"http_version"`
	HeaderLinkage   string           `json:"header_linkage"`
}

type NginxStreamingBufferDeclaration struct {
	ScopeAnchor        archfacts.Anchor `json:"scope_anchor"`
	ProxyPassAnchor    archfacts.Anchor `json:"proxy_pass_anchor"`
	BufferingAnchor    archfacts.Anchor `json:"buffering_anchor"`
	StreamingAnchor    archfacts.Anchor `json:"streaming_anchor"`
	BufferingValue     string           `json:"buffering_value"`
	StreamingDirective string           `json:"streaming_directive"`
}

type LinuxBudgetDeclaration struct {
	Scope             string           `json:"scope"`
	PrimaryVariable   string           `json:"primary_variable"`
	PrimaryValue      int64            `json:"primary_value"`
	PrimaryAnchor     archfacts.Anchor `json:"primary_anchor"`
	Counterpart       string           `json:"counterpart"`
	CounterpartValue  int64            `json:"counterpart_value"`
	CounterpartAnchor archfacts.Anchor `json:"counterpart_anchor"`
}

type SysctlSwappinessDeclaration struct {
	Value  int64            `json:"value"`
	Anchor archfacts.Anchor `json:"anchor"`
}

type GoArchitectureBoundaryDeclaration struct {
	ImportAnchor   archfacts.Anchor `json:"import_anchor"`
	ImportPackage  string           `json:"import_package"`
	DomainPath     string           `json:"domain_path"`
	DependencyKind string           `json:"dependency_kind"`
	Concrete       bool             `json:"concrete"`
}

type ComposePrivilegedDeclaration struct {
	Service                   string           `json:"service"`
	DeclaredServicePrivileged bool             `json:"declared_service_privileged"`
	Anchor                    archfacts.Anchor `json:"anchor"`
}

type ComposeStopSignalDeclaration struct {
	Service            string           `json:"service"`
	DeclaredStopSignal any              `json:"declared_stop_signal"` // string or int from the YAML scalar
	Anchor             archfacts.Anchor `json:"anchor"`
}

type SysctlTCPTimeWaitRecycleDeclaration struct {
	DeclaredTCPTimeWaitRecycle int              `json:"declared_tcp_tw_recycle"`
	Anchor                     archfacts.Anchor `json:"anchor"`
}

type K8sContainerDeclaration struct {
	Name string `json:"name"`
	Line int    `json:"line"`
}

type K8sReadinessDeclaration struct {
	APIVersion                  string                    `json:"api_version"`
	Kind                        string                    `json:"kind"`
	Containers                  []K8sContainerDeclaration `json:"containers"`
	DeclaredReadinessProbeCount int                       `json:"declared_readiness_probe_count"`
}

type K8sPreStopGrace struct {
	DeclaredPreStopSleepSeconds  int `json:"declared_prestop_sleep_seconds"`
	DeclaredPositiveGraceSeconds int `json:"declared_positive_grace_seconds"`
	PreStopSleepLine             int `json:"prestop_sleep_line"`
	GraceLine                    int `json:"grace_line"`
}

type SQLQueryDeclaration struct {
	QueryKind       string           `json:"query_kind"`
	Table           string           `json:"table,omitempty"`
	Subject         string           `json:"subject,omitempty"`
	HasWhere        bool             `json:"has_where"`
	HasLimit        bool             `json:"has_limit"`
	DeclarationAt   archfacts.Anchor `json:"declaration_at"`
	EvidenceSnippet string           `json:"evidence_snippet"`
}

type SQLLockWaitDeclaration struct {
	DeclarationAnchor   archfacts.Anchor `json:"declaration_anchor"`
	StatementKind       string           `json:"statement_kind"`
	LockTimeoutObserved bool             `json:"lock_timeout_observed"`
}

type SQLMultiSourceMetricDeclaration struct {
	DeclarationAnchor      archfacts.Anchor `json:"declaration_anchor"`
	SourceA                string           `json:"source_a"`
	SourceB                string           `json:"source_b"`
	ReconciliationObserved bool             `json:"reconciliation_observed"`
}

type SQLLateEventDeclaration struct {
	DeclarationAnchor     archfacts.Anchor `json:"declaration_anchor"`
	EventTimeExpression   string           `json:"event_time_expression"`
	CurrentTimeExpression string           `json:"current_time_expression"`
	LateWindowObserved    bool             `json:"late_window_observed"`
}

type GoSubprocessDeclaration struct {
	CallAnchor    archfacts.Anchor `json:"call_anchor"`
	CallKind      string           `json:"call_kind"`
	ContextSource string           `json:"context_source"`
}

type GoSubprocessPipeDeclaration struct {
	CommandAnchor archfacts.Anchor   `json:"command_anchor"`
	PipeAnchors   []archfacts.Anchor `json:"pipe_anchors"`
	DrainAnchors  []archfacts.Anchor `json:"drain_anchors,omitempty"`
	WaitAnchor    archfacts.Anchor   `json:"wait_anchor,omitempty"`
	ContextSource string             `json:"context_source"`
	MissingDrain  bool               `json:"missing_drain"`
	MissingWait   bool               `json:"missing_wait"`
}

type GoPayloadReadDeclaration struct {
	CallAnchor                 archfacts.Anchor `json:"call_anchor"`
	CallKind                   string           `json:"call_kind"`
	BoundedReaderGuardObserved bool             `json:"bounded_reader_guard_observed"`
}

type GoOutboundDeclaration struct {
	CallAnchor             archfacts.Anchor `json:"call_anchor"`
	CallKind               string           `json:"call_kind"`
	ContextSource          string           `json:"context_source"`
	CallerContextParameter bool             `json:"caller_context_parameter"`
}

type K8sIngressAdmissionDeclaration struct {
	APIVersion           string           `json:"api_version"`
	Kind                 string           `json:"kind"`
	Name                 string           `json:"name"`
	DeclarationAnchor    archfacts.Anchor `json:"declaration_anchor"`
	LimitAnnotationCount int              `json:"limit_annotation_count"`
}

type NginxRetryBudgetDeclaration struct {
	Scope                   string           `json:"scope"`
	ScopeAnchor             archfacts.Anchor `json:"scope_anchor"`
	ProxyPassAnchor         archfacts.Anchor `json:"proxy_pass_anchor"`
	ProxyNextUpstreamAnchor archfacts.Anchor `json:"proxy_next_upstream_anchor"`
	DeclaredConditions      []string         `json:"declared_conditions"`
	TriesPresent            bool             `json:"tries_present"`
	TimeoutPresent          bool             `json:"timeout_present"`
}

type K8sContainerResourceLimit struct {
	Name        string `json:"name"`
	MemoryLimit bool   `json:"memory_limit"`
	CPULimit    bool   `json:"cpu_limit"`
}

type K8sResourceLimitsDeclaration struct {
	APIVersion     string                      `json:"api_version"`
	Kind           string                      `json:"kind"`
	Name           string                      `json:"name"`
	WorkloadAnchor archfacts.Anchor            `json:"workload_anchor"`
	Containers     []K8sContainerResourceLimit `json:"containers"`
}

type K8sRuntimeBudgetDeclaration struct {
	WorkloadAnchor   archfacts.Anchor `json:"workload_anchor"`
	ContainerAnchor  archfacts.Anchor `json:"container_anchor"`
	ContainerName    string           `json:"container_name"`
	RuntimeVariable  string           `json:"runtime_variable"`
	RuntimeValue     string           `json:"runtime_value"`
	RuntimeAnchor    archfacts.Anchor `json:"runtime_anchor"`
	ResourceVariable string           `json:"resource_variable"`
	ResourceValue    string           `json:"resource_value"`
	ResourceAnchor   archfacts.Anchor `json:"resource_anchor"`
	Conflict         string           `json:"conflict"`
}

type K8sLivenessExternalDeclaration struct {
	WorkloadAnchor   archfacts.Anchor `json:"workload_anchor"`
	ContainerAnchor  archfacts.Anchor `json:"container_anchor"`
	ProbeAnchor      archfacts.Anchor `json:"probe_anchor"`
	Dependency       string           `json:"dependency"`
	DependencyAnchor archfacts.Anchor `json:"dependency_anchor"`
	ProbeKind        string           `json:"probe_kind"`
}

type K8sOutlierPolicyDeclaration struct {
	APIVersion        string           `json:"api_version"`
	Kind              string           `json:"kind"`
	Name              string           `json:"name"`
	DeclarationAnchor archfacts.Anchor `json:"declaration_anchor"`
	OutlierDetection  bool             `json:"outlier_detection"`
	ConnectionPool    bool             `json:"connection_pool"`
}

type GoRetryBackoffDeclaration struct {
	RetryLoopAnchor    archfacts.Anchor `json:"retry_loop_anchor"`
	BlockingCallAnchor archfacts.Anchor `json:"blocking_call_anchor"`
	SmallCountedCap    bool             `json:"small_counted_cap"`
	CancellableWait    bool             `json:"cancellable_wait"`
	JitterDefectReason string           `json:"jitter_defect_reason,omitempty"`
}

type GoLoopSpawnDeclaration struct {
	LoopKind             string           `json:"loop_kind"`
	LoopAnchor           archfacts.Anchor `json:"loop_anchor"`
	GoroutineSpawnAnchor archfacts.Anchor `json:"goroutine_spawn_anchor"`
	BoundGuardObserved   bool             `json:"bound_guard_observed"`
}

type GoTaskLifecycleDeclaration struct {
	GoroutineAnchor          archfacts.Anchor `json:"goroutine_anchor"`
	InfiniteLoopAnchor       archfacts.Anchor `json:"infinite_loop_anchor"`
	CancellationExitObserved bool             `json:"cancellation_exit_observed"`
	OwnedTask                bool             `json:"owned_task,omitempty"`
	AdmissionAnchor          archfacts.Anchor `json:"admission_anchor,omitempty"`
	CancellationAnchor       archfacts.Anchor `json:"cancellation_anchor,omitempty"`
	JoinObserved             bool             `json:"join_observed"`
}

type GoMutexValueCopyDeclaration struct {
	CopyAnchor        archfacts.Anchor `json:"copy_anchor"`
	SourceAnchor      archfacts.Anchor `json:"source_anchor"`
	DestinationAnchor archfacts.Anchor `json:"destination_anchor"`
	SourceType        string           `json:"source_type"`
}

type GoDeferUnlockLoopDeclaration struct {
	LoopAnchor               archfacts.Anchor `json:"loop_anchor"`
	DeferAnchor              archfacts.Anchor `json:"defer_anchor"`
	LockName                 string           `json:"lock_name"`
	ImmediateCleanupObserved bool             `json:"immediate_cleanup_observed"`
}

type GoHeavyWorkDeclaration struct {
	HeavyWorkAnchor archfacts.Anchor `json:"heavy_work_anchor"`
	HeldLockName    string           `json:"held_lock_name"`
	HeavyWorkKind   string           `json:"heavy_work_kind"`
	HeavyWorkDesc   string           `json:"heavy_work_description"`
}

type GoResourceDeclaration struct {
	CallAnchor         archfacts.Anchor `json:"call_anchor"`
	CallKind           string           `json:"call_kind"`
	CloseGuardObserved bool             `json:"close_guard_observed"`
}

type GoHTTPTransportDeclaration struct {
	TransportAnchor        archfacts.Anchor `json:"transport_anchor"`
	DisableKeepAlives      bool             `json:"disable_keep_alives"`
	MaxIdleConnsPerHostSet bool             `json:"max_idle_conns_per_host_set"`
	MaxConnsPerHostSet     bool             `json:"max_conns_per_host_set"`
	IdleConnTimeoutSet     bool             `json:"idle_conn_timeout_set"`
}

type GoDBPoolContractDeclaration struct {
	DBAnchor           archfacts.Anchor `json:"db_anchor"`
	CapacityAnchor     archfacts.Anchor `json:"capacity_anchor"`
	Capacity           int64            `json:"capacity"`
	CounterpartAnchor  archfacts.Anchor `json:"counterpart_anchor,omitempty"`
	Counterpart        int64            `json:"counterpart,omitempty"`
	CounterpartKind    string           `json:"counterpart_kind,omitempty"`
	WaitAnchor         archfacts.Anchor `json:"wait_anchor,omitempty"`
	WaitBounded        bool             `json:"wait_bounded"`
	LifetimeAnchor     archfacts.Anchor `json:"lifetime_anchor,omitempty"`
	IdleLifetimeAnchor archfacts.Anchor `json:"idle_lifetime_anchor,omitempty"`
	Lifetime           int64            `json:"lifetime,omitempty"`
	IdleLifetime       int64            `json:"idle_lifetime,omitempty"`
	Operation          string           `json:"operation"`
}

type GoHTTPBodyDrainDeclaration struct {
	ResponseAnchor archfacts.Anchor `json:"response_anchor"`
	BodyAnchor     archfacts.Anchor `json:"body_anchor"`
	DrainAnchor    archfacts.Anchor `json:"drain_anchor,omitempty"`
	CloseAnchor    archfacts.Anchor `json:"close_anchor,omitempty"`
	DrainBounded   bool             `json:"drain_bounded"`
	CloseObserved  bool             `json:"close_observed"`
	Operation      string           `json:"operation"`
}

type GoRetryAmplificationDeclaration struct {
	OuterLoopAnchor      archfacts.Anchor `json:"outer_loop_anchor"`
	InnerLoopAnchor      archfacts.Anchor `json:"inner_loop_anchor"`
	DownstreamCallAnchor archfacts.Anchor `json:"downstream_call_anchor"`
	DownstreamCall       string           `json:"downstream_call"`
	OuterBudget          int64            `json:"outer_budget"`
	InnerBudget          int64            `json:"inner_budget"`
}

type GoCircuitBreakerDeclaration struct {
	CallAnchor       archfacts.Anchor `json:"call_anchor"`
	DownstreamCall   string           `json:"downstream_call"`
	ClosedObserved   bool             `json:"closed_observed"`
	OpenObserved     bool             `json:"open_observed"`
	HalfOpenObserved bool             `json:"half_open_observed"`
	Synchronous      bool             `json:"synchronous"`
}

type GoTimeoutInversionDeclaration struct {
	TransportAnchor    archfacts.Anchor `json:"transport_anchor"`
	PhaseName          string           `json:"phase_name"`
	PhaseTimeoutText   string           `json:"phase_timeout_text"`
	OverallTimeoutText string           `json:"overall_timeout_text"`
	InversionKind      string           `json:"inversion_kind"`
}

type GoDownstreamBulkheadDeclaration struct {
	LoopKind             string           `json:"loop_kind"`
	LoopAnchor           archfacts.Anchor `json:"loop_anchor"`
	DownstreamCallAnchor archfacts.Anchor `json:"downstream_call_anchor"`
	DownstreamCall       string           `json:"downstream_call"`
	GuardObserved        bool             `json:"guard_observed"`
}

type GoHotLoopEvidence struct {
	LoopAnchor        archfacts.Anchor `json:"loop_anchor"`
	DeclarationAnchor archfacts.Anchor `json:"declaration_anchor,omitempty"`
	CallAnchor        archfacts.Anchor `json:"call_anchor,omitempty"`
	Operation         string           `json:"operation"`
	Detail            string           `json:"detail"`
}

// GoPoolEvidence binds one sync.Pool object to its Get/Put lifecycle and the
// operation that proves the pool safety predicate.
type GoPoolEvidence struct {
	PoolAnchor archfacts.Anchor `json:"pool_anchor"`
	GetAnchor  archfacts.Anchor `json:"get_anchor"`
	PutAnchor  archfacts.Anchor `json:"put_anchor"`
	UseAnchor  archfacts.Anchor `json:"use_anchor,omitempty"`
	PoolObject string           `json:"pool_object"`
	ObjectType string           `json:"object_type"`
	Operation  string           `json:"operation"`
	Detail     string           `json:"detail"`
}

type GoPipelineEvidence struct {
	FunctionAnchor      archfacts.Anchor `json:"function_anchor"`
	BranchAnchor        archfacts.Anchor `json:"branch_anchor"`
	Operation           string           `json:"operation"`
	ErrorReturnsZeroNil bool             `json:"error_returns_zero_nil,omitempty"`
	HasOnConflict       bool             `json:"has_on_conflict,omitempty"`
	HasDoUpdateSet      bool             `json:"has_do_update_set,omitempty"`
	HasGuard            bool             `json:"has_guard,omitempty"`
	ExecCount           int              `json:"exec_count,omitempty"`
	UsesWatermark       bool             `json:"uses_watermark,omitempty"`
	UsesTimeNow         bool             `json:"uses_time_now,omitempty"`
	Detail              string           `json:"detail"`
}

// Anchor returns the exact `file:function_or_section:line` Track B anchor string.
func (s HighLevelSignal) Anchor() string {
	sym := strings.TrimSpace(s.SectionOrSymbol)
	if sym == "" {
		sym = "<root>"
	}
	if s.LineEnd > s.LineStart {
		return fmt.Sprintf("%s:%s:%d-%d", s.File, sym, s.LineStart, s.LineEnd)
	}
	return fmt.Sprintf("%s:%s:%d", s.File, sym, s.LineStart)
}

const (
	GoDirectLoopSpawnCapability = "go-direct-loop-spawn"
	ComposeStopSignalCapability = "compose-stop-signal"
	HighOrderCoverageGap        = "native-architecture-unavailable"
)

// Heuristic IDs intentionally outside the canonical binding inventory.
const (
	SigGoRequestFanout         = "go-request-fanout-unbounded"
	SigGoSpawnRecovery         = "go-spawn-recovery-boundary"
	SigGoRequestContext        = "go-request-detached-context"
	SigGoMetricCardinality     = "go-metric-label-cardinality"
	SigGoDomainAmbient         = "go-domain-ambient-dependency"
	SigGoTransactionRetry      = "go-transaction-inner-retry"
	SigGoMiddlewareOrder       = "go-middleware-order"
	SigGoLogicClone            = "go-logic-clone-candidate"
	SigSQLMigrationDrop        = "sql-migration-drop-column"
	SigSQLMigrationNotNull     = "sql-migration-not-null-without-default"
	SigSQLMigrationIndex       = "sql-migration-blocking-index"
	SigSQLTriggerJSONBWriteAmp = "sql-trigger-jsonb-write-amplification"
)

// InfraKind identifies recognized infrastructure/config artifacts.
type InfraKind string

const (
	InfraUnknown       InfraKind = ""
	InfraDockerfile    InfraKind = "dockerfile"
	InfraDockerCompose InfraKind = "docker_compose"
	InfraNginx         InfraKind = "nginx"
	InfraKubernetes    InfraKind = "kubernetes"
	InfraSQL           InfraKind = "sql"
	InfraSysctl        InfraKind = "sysctl"
)

// InfraScopeGap records an inconclusive static check at a configuration scope.
type InfraScopeGap struct {
	archfacts.Coverage
	File      string `json:"file"`
	LineStart int    `json:"line_start"`
	LineEnd   int    `json:"line_end"`
	Reason    string `json:"reason"`
}

// HighOrderIssue is the shared, non-binding projection of a concrete detector emission.
type HighOrderIssue struct {
	ID       string `json:"id"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	EndLine  int    `json:"-"`
	Lines    []int  `json:"-"`
	Severity string `json:"severity,omitempty"`
	Detail   string `json:"detail"`
	Action   string `json:"action"`
}

// HighOrderGap records missing analysis, never a proven source defect.
type HighOrderGap struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// CloneCandidate tracks a normalized structural clone candidate across languages.
type CloneCandidate struct {
	File   string
	Symbol string
	Line   int
	End    int
}

func (c *GoLockOrderCycle) TouchesFile(matches func(string) bool) bool {
	return c.MatchingFile(matches) != ""
}

func (c *GoLockOrderCycle) MatchingFile(matches func(string) bool) string {
	if c == nil {
		return ""
	}
	for _, edge := range c.Edges {
		if matches(edge.Anchor.File) {
			return edge.Anchor.File
		}
		if matches(edge.Acquisition.File) {
			return edge.Acquisition.File
		}
		for _, call := range edge.CallChain {
			if matches(call.File) {
				return call.File
			}
		}
	}
	return ""
}

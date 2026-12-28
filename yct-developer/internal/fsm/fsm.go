package fsm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/policy"
	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/tokenize"
)

const (
	HostAGY    = eventbus.HostAGY
	HostClaude = eventbus.HostClaude
	HostCodex  = eventbus.HostCodex
	HostGit    = eventbus.HostGit
	HostCI     = eventbus.HostCI
)

// EngineOptions configures a SessionFSM runtime engine.
type EngineOptions struct {
	TopologyPath          string
	RepoRoot              string
	StateRoot             string // defaults to ~/.yct-dev
	SessionVersion        string // v2.1-expand or P3-V3
	SnapshotPath          string // path to catalog/cards-v2.snapshot.json (lazy loaded ONLY when needed, NEVER on PreInvocation(n>0) fast path!)
	StopMode              string // "advisory" (DEC-07 default) | "enforce" (explicit opt-in)
	StopModeExplicit      bool   // true when --stop-mode was explicitly supplied (overrides env & repo policy)
	MaxStopContinuations  int    // optional override (>0); defaults to env/policy or 3
	AllowDeferredStopPass *bool  // optional override; defaults to env/policy or false
	LockTimeout           time.Duration
}

// ProcessResult holds the FSM transition result, host-formatted response, and telemetry metadata.
type ProcessResult struct {
	S3Diagnostic        *S3Diagnostic
	TopologyNotice      string
	Envelope            eventbus.EnvelopeV2
	HostOutput          eventbus.HostOutput
	StdoutJSON          []byte
	ExitCode            int
	FastPathUsed        bool
	SnapshotLoaded      bool
	LockTimedOut        bool
	DeltaSuppressed     string
	S4L2Status          string
	PreExistingDirty    bool
	WorktreeTreeSHA     string
	StagedTreeSHA       string
	LatencyMS           int64
	InjectedTokens      int
	BudgetSuppressed    bool
	NoveltyReserveUsed  bool
	UnknownEditToolFlag bool
	telemetryEvents     []TelemetryEvent
	validatedV3Edit     bool
	deferredDisplay     bool
}

// Engine executes the 6-act SessionFSM (S0..S5) with lazy snapshot loading and bounded flock state persistence.
type Engine struct {
	opts         EngineOptions
	store        *SessionStore
	telemetry    *TelemetryLogger
	repoRootHash string

	snapOnce   sync.Once
	snapLoaded bool
	snap       tokenize.SnapshotV2
	snapErr    error
}

const emptyLocalSnapshotGeneration = "v2-empty-local"

type s3FileObservation struct {
	name        string
	src         []byte
	before      *v3Observation
	after       v3Observation
	signals     []crosslang.HighLevelSignal
	unavailable bool
}

// NewEngine initializes a SessionFSM Engine. It intentionally does NOT load cards-v2.snapshot.json
// during construction so AGY PreInvocation(n>0) fast path executes in < 5ms (SLO P95 <= 20ms).
func NewEngine(opts EngineOptions) (*Engine, error) {
	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	absRoot, err := filepath.Abs(opts.RepoRoot)
	if err == nil {
		opts.RepoRoot = absRoot
	}
	if strings.TrimSpace(opts.StateRoot) == "" {
		opts.StateRoot, err = DefaultStateRoot()
		if err != nil {
			return nil, err
		}
	}
	if sm := strings.ToLower(strings.TrimSpace(opts.StopMode)); sm != "" {
		if sm == "enforce" {
			opts.StopMode = "enforce"
		} else {
			opts.StopMode = "advisory"
		}
	}
	tel := NewTelemetryLogger(opts.StateRoot)
	store, err := NewVersionedSessionStore(opts.StateRoot, tel, opts.SessionVersion)
	if err != nil {
		return nil, err
	}
	if opts.LockTimeout > 0 {
		store.LockTimeout = opts.LockTimeout
	}
	return &Engine{
		opts:         opts,
		store:        store,
		telemetry:    tel,
		repoRootHash: RepoRootHash(opts.RepoRoot),
	}, nil
}

// Store exposes the underlying SessionStore for CLI status/clear/gc and tests.
func (e *Engine) Store() *SessionStore { return e.store }

// Telemetry exposes the underlying TelemetryLogger.
func (e *Engine) Telemetry() *TelemetryLogger { return e.telemetry }

// RepoHash returns the canonical 64-hex repo root hash.
func (e *Engine) RepoHash() string { return e.repoRootHash }

// SetSnapshot injects an in-memory SnapshotV2 (useful for tests and embedded runners).
func (e *Engine) SetSnapshot(snap tokenize.SnapshotV2) {
	e.snapOnce.Do(func() {
		e.snap = snap
		e.snapLoaded = true
	})
}

// ExplainPlaybook expands one playbook from the same snapshot used by events.
func (e *Engine) ExplainPlaybook(id string) (tokenize.PlaybookV2, error) {
	snap, err := e.loadSnapshotLazy()
	if err != nil {
		return tokenize.PlaybookV2{}, fmt.Errorf("explain snapshot: %w", err)
	}
	for _, pb := range snap.L1ScenePlaybooks {
		if pb.PlaybookID == id {
			return pb, nil
		}
	}
	return tokenize.PlaybookV2{}, fmt.Errorf("playbook %q not found in snapshot", id)
}

func (e *Engine) loadSnapshotLazy() (tokenize.SnapshotV2, error) {
	e.snapOnce.Do(func() {
		e.snap, _, e.snapErr = loadSnapshot(e.opts.RepoRoot, e.opts.SnapshotPath)
		e.snapLoaded = e.snapErr == nil
	})
	return e.snap, e.snapErr
}

func loadSnapshot(root, path string) (tokenize.SnapshotV2, string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		// Check repo-local or skill-relative catalog/cards-v2.snapshot.json.
		candidates := []string{
			filepath.Join(root, "catalog", "cards-v2.snapshot.json"),
		}
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "catalog", "cards-v2.snapshot.json"))
		}
		for _, cand := range candidates {
			if info, sErr := os.Stat(cand); sErr == nil && !info.IsDir() {
				p = cand
				break
			}
		}
	}
	if p == "" {
		return tokenize.SnapshotV2{SchemaVersion: "2.1", GenerationID: emptyLocalSnapshotGeneration}, "", nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return tokenize.SnapshotV2{}, p, err
	}
	snap, err := tokenize.DecodeSnapshotJSON(raw)
	if err != nil {
		return tokenize.SnapshotV2{}, p, err
	}
	return snap, p, nil
}

// HandleRawEvent normalizes raw host stdin JSON, drives SessionFSM, and formats strict host stdout JSON.
func (e *Engine) HandleRawEvent(ctx context.Context, host, rawEventHint string, rawStdin []byte) (ProcessResult, error) {
	spec, ok := hostRegistry[host]
	if !ok {
		return ProcessResult{}, fmt.Errorf("unsupported host %q", host)
	}
	env, noop, err := spec.normalize(rawStdin, e.opts.RepoRoot, rawEventHint)
	if err != nil {
		return ProcessResult{}, err
	}
	if noop {
		return ProcessResult{
			StdoutJSON: []byte("{}"),
			ExitCode:   0,
		}, nil
	}
	if resolveSessionVersionSpec(e.store.version).useV3Evidence && env.FSMTrigger == eventbus.StateS2ContractTouched {
		env.MutationInput = rawStdin
	}
	return e.ProcessEnvelope(ctx, env)
}

// ProcessEnvelope drives the 6-act SessionFSM for a normalized YCTEventEnvelopeV2.
func (e *Engine) ProcessEnvelope(ctx context.Context, env eventbus.EnvelopeV2) (ProcessResult, error) {
	start := time.Now()
	hostSpec := resolveHostSpec(env.Host)
	versionSpec := resolveSessionVersionSpec(e.store.version)
	s3, knownStart := newS3Diagnostic(ctx, e.store.version, env, start)
	if s3 != nil {
		defer func() { s3.KnownElapsedMS = durationMS(time.Since(knownStart)) }()
	}
	res := ProcessResult{S3Diagnostic: s3, Envelope: env, S4L2Status: "not_enabled"}

	if err := (sessionStoreOps{store: e.store}).probeV3(CollisionFreeSessionFilename(env.Host, env.ContextID, e.repoRootHash)); err != nil {
		return res, err
	}
	if hostSpec.supportsPreInvocationFastPath && env.RawEvent == "PreInvocation" && env.InvocationNum != nil && *env.InvocationNum > 0 {
		return runPreInvocationFastPath(ctx, e, env, res, start)
	}
	if env.RawEvent == "ContextCompact" {
		return runContextCompact(ctx, e, env, res, start)
	}

	snap, effPolicy, policyErr, effStopMode, err := loadEnvelopeRuntimeConfig(e, hostSpec, s3, &res)
	if err != nil {
		return res, err
	}

	var hostOut eventbus.HostOutput
	var exitCode int
	identity := engineTelemetryIdentity(e.opts.RepoRoot, env)
	deliveryID := telemetryAttemptFrom(ctx)
	trace := editTelemetryIdentity(identity, env, deliveryID)

	lockErr := executeEnvelopeTransition(e, transitionRunInput{
		ctx:         ctx,
		env:         env,
		snap:        snap,
		effPolicy:   effPolicy,
		policyErr:   policyErr,
		effStopMode: effStopMode,
		s3:          s3,
		knownStart:  knownStart,
		versionSpec: versionSpec,
		trace:       trace,
		hostOut:     &hostOut,
		res:         &res,
		exitCode:    &exitCode,
	})

	emitEnvelopeTelemetry(ctx, envelopeTelemetryInput{
		tel:         e.telemetry,
		identity:    identity,
		trace:       trace,
		deliveryID:  deliveryID,
		s3:          s3,
		env:         env,
		versionSpec: versionSpec,
		lockErr:     lockErr,
		start:       start,
		res:         &res,
	})
	return finalizeEnvelopeResult(ctx, e, finalizeEnvelopeInput{
		env:             env,
		hostSpec:        hostSpec,
		s3:              s3,
		hostOut:         hostOut,
		res:             res,
		exitCode:        exitCode,
		lockErr:         lockErr,
		observedAttempt: trace.Attempt != "",
		start:           start,
	})
}

func runPreInvocationFastPath(ctx context.Context, e *Engine, env eventbus.EnvelopeV2, res ProcessResult, start time.Time) (ProcessResult, error) {
	// ULTRA-FAST PATH: AGY PreInvocation(invocationNum > 0) ONLY reads/dequeues same-turn pending_injections
	// and NEVER loads cards-v2.snapshot.json! (RFC §1.4 & §4.4.2: P95 <= 20ms).
	res.FastPathUsed = true
	var out eventbus.HostOutput
	_, err := e.store.WithSessionLock(ctx, env.Host, env.SessionID, env.ContextID, e.repoRootHash, nil, func(st *SessionStateV2) (bool, error) {
		changed := slicesContainsEnqueued(st.PendingInjections)
		emitted := st.DequeueSameTurnInjections(env.StepIdx)
		if len(emitted) == 0 {
			return changed, nil
		}
		collectFastPathInjections(e, st, env, emitted, &out, &res)
		return true, nil
	})
	if errors.Is(err, ErrLockTimeout) {
		return eventLockTimeout(e, ctx, env, start, false)
	}
	if err != nil {
		return res, err
	}
	stdout, fmtErr := eventbus.FormatAGYResponse(env.RawEvent, out)
	if fmtErr != nil {
		return res, fmtErr
	}
	res.HostOutput = out
	res.StdoutJSON = stdout
	res.LatencyMS = time.Since(start).Milliseconds()
	return res, nil
}

func slicesContainsEnqueued(items []PendingInjectionV2) bool {
	for _, item := range items {
		if item.DeliveryState == "enqueued" {
			return true
		}
	}
	return false
}

func collectFastPathInjections(
	e *Engine,
	st *SessionStateV2,
	env eventbus.EnvelopeV2,
	emitted []PendingInjectionV2,
	out *eventbus.HostOutput,
	res *ProcessResult,
) {
	trackBNotice := false
	shown := make(map[string]bool)
	for _, item := range emitted {
		if item.PayloadMarkdown != "" {
			out.InjectMessages = append(out.InjectMessages, item.PayloadMarkdown)
		}
		res.InjectedTokens += item.TokenEstimate
		if !item.TrackBNotice {
			continue
		}
		trackBNotice = true
		for _, id := range item.EntityIDs {
			if isTrackBID(id) {
				shown[id] = true
			}
		}
	}
	if trackBNotice {
		out.InjectMessages = append(out.InjectMessages, formatTrackBNotice(e.opts, e.store.version, env, len(shown), countOpenTrackB(st)))
	}
}

func runContextCompact(ctx context.Context, e *Engine, env eventbus.EnvelopeV2, res ProcessResult, start time.Time) (ProcessResult, error) {
	_, err := e.store.WithSessionLock(ctx, env.Host, env.SessionID, env.ContextID, e.repoRootHash, nil, func(st *SessionStateV2) (bool, error) {
		st.TokenBudget.WindowInjectedTokens = 0
		st.TokenBudget.WindowCharges = nil
		st.TokenBudget.CurrentTurnInjectedTokens = 0
		st.TokenBudget.BudgetExhausted = false
		st.TokenBudget.CompactionResets++
		st.DropUnemittedTurnInjections()
		return true, nil
	})
	if errors.Is(err, ErrLockTimeout) {
		return eventLockTimeout(e, ctx, env, start, false)
	}
	res.StdoutJSON = []byte("{}")
	res.LatencyMS = time.Since(start).Milliseconds()
	return res, err
}

func loadEnvelopeRuntimeConfig(e *Engine, hostSpec hostSpec, s3 *S3Diagnostic, res *ProcessResult) (tokenize.SnapshotV2, policy.Policy, error, string, error) {
	configStart := s3.stageStart()
	var snap tokenize.SnapshotV2
	var snapErr error
	// 默认交付审查的快照由受审树选择，不能预读未暂存工作树。
	if strings.TrimSpace(e.opts.SnapshotPath) != "" || !hostSpec.isDelivery() {
		snap, snapErr = e.loadSnapshotLazy()
		res.SnapshotLoaded = snapErr == nil
	}
	if snapErr != nil && hostSpec.isDelivery() {
		return snap, policy.Policy{}, nil, "", fmt.Errorf("delivery snapshot: %w", snapErr)
	}
	effPolicy, _, policyErr := policy.LoadEffective(e.opts.RepoRoot)
	effStopMode, _, _ := lifecycleHelper{engine: e}.resolveStopRuntimeConfig(effPolicy)
	if s3 != nil {
		s3.SnapshotPolicyMS = durationMS(time.Since(configStart))
		if snapErr != nil {
			s3.SnapshotStatus = "unavailable"
		}
	}
	return snap, effPolicy, policyErr, effStopMode, nil
}

type transitionRunInput struct {
	ctx         context.Context
	env         eventbus.EnvelopeV2
	snap        tokenize.SnapshotV2
	effPolicy   policy.Policy
	policyErr   error
	effStopMode string
	s3          *S3Diagnostic
	knownStart  time.Time
	versionSpec sessionVersionSpec
	trace       TelemetryIdentity
	hostOut     *eventbus.HostOutput
	res         *ProcessResult
	exitCode    *int
}

func prepareEnvelopeStagePrefetch(e *Engine, in transitionRunInput) (eventbus.EnvelopeV2, []workspaceEditTarget, s2PrefetchData, bool) {
	localEnv := in.env
	if in.env.ToolTargetIsRemote {
		return localEnv, nil, s2PrefetchData{}, false
	}
	switch in.env.FSMTrigger {
	case eventbus.StateS2ContractTouched:
		targets, targetErr := workspaceEditTargets(in.ctx, e.opts.RepoRoot, in.env)
		if targetErr != nil {
			in.hostOut.Decision = "deny"
			in.hostOut.Reason = "S2: " + targetErr.Error()
			return localEnv, nil, s2PrefetchData{}, true
		}
		localEnv.TouchedFiles = workspaceObservationPaths(targets)
		contentByFile, preEditRaw, resolvedPaths := readS2FileContents(e.opts.RepoRoot, localEnv)
		if reason := checkS2HardContracts(in.ctx, e.opts.RepoRoot, targets, resolvedPaths, in.snap); reason != "" {
			in.hostOut.Decision = "deny"
			in.hostOut.Reason = reason
			return localEnv, nil, s2PrefetchData{}, true
		}
		return localEnv, targets, s2PrefetchData{
			targets: targets, contentByFile: contentByFile, preEditRaw: preEditRaw, resolvedPaths: resolvedPaths, prefetched: true,
		}, false
	case eventbus.StateS3CodingInFlight:
		// Keep wire env intact on every return path while topology/observation see resolved targets.
		targets, targetErr := workspaceEditTargets(in.ctx, e.opts.RepoRoot, in.env)
		if targetErr != nil {
			in.res.DeltaSuppressed = "unreadable_or_outside_workspace"
		}
		localEnv.TouchedFiles = workspaceObservationPaths(targets)
		return localEnv, targets, s2PrefetchData{}, false
	default:
		return localEnv, nil, s2PrefetchData{}, false
	}
}

func executeEnvelopeTransition(e *Engine, in transitionRunInput) error {
	genID := in.snap.GenerationID
	if len(genID) < 4 {
		genID = "v2-seed-g1"
	}
	initFn := func() SessionStateV2 {
		profile := probeRepoProfile(e.opts.RepoRoot)
		st := NewDefaultSessionState(in.env.Host, in.env.SessionID, in.env.ContextID, e.repoRootHash, genID, profile)
		st.StopGuard.StopMode = in.effStopMode
		return st
	}
	localEnv, stageTargets, s2Prefetch, earlyDeny := prepareEnvelopeStagePrefetch(e, in)
	if earlyDeny {
		return nil
	}
	pack := s3StageRunner{engine: e}.prepareTopology(in.ctx, localEnv, in.s3, in.knownStart, in.snap, in.effPolicy.Runtime, in.policyErr)
	lockCtx := in.ctx
	if in.s3 != nil {
		lockCtx = context.WithValue(in.ctx, s3SessionLockKey{}, s3SessionLock{admitBy: in.knownStart.Add(s3LockAdmission), timing: in.s3})
	}
	_, lockErr := e.store.WithSessionLock(lockCtx, in.env.Host, in.env.SessionID, in.env.ContextID, e.repoRootHash, initFn, func(st *SessionStateV2) (bool, error) {
		// Resolve stop_mode cleanly: explicit CLI > env > project policy > DEC-07 default advisory.
		st.StopGuard.StopMode = in.effStopMode
		if in.env.UnknownEditTool != "" {
			in.res.UnknownEditToolFlag = true
			if in.trace.Attempt == "" {
				in.res.telemetryEvents = append(in.res.telemetryEvents, TelemetryEvent{
					Host:           in.env.Host,
					FSMState:       in.env.FSMTrigger,
					RawEvent:       in.env.RawEvent,
					DegradedReason: "unknown_edit_tool",
				})
			}
		}
		stateSpec, ok := fsmStateHandlers[in.env.FSMTrigger]
		if !ok {
			return false, nil
		}
		return stateSpec.run(e, &fsmTransitionContext{
			ctx:         in.ctx,
			env:         in.env,
			localEnv:    localEnv,
			targets:     stageTargets,
			s2:          s2Prefetch,
			st:          st,
			snap:        in.snap,
			pack:        pack,
			s3:          in.s3,
			knownStart:  in.knownStart,
			versionSpec: in.versionSpec,
			hostOut:     in.hostOut,
			res:         in.res,
			exitCode:    in.exitCode,
		})
	})
	return lockErr
}

type envelopeTelemetryInput struct {
	tel         *TelemetryLogger
	identity    TelemetryIdentity
	trace       TelemetryIdentity
	deliveryID  string
	s3          *S3Diagnostic
	env         eventbus.EnvelopeV2
	versionSpec sessionVersionSpec
	lockErr     error
	start       time.Time
	res         *ProcessResult
}

func emitEnvelopeTelemetry(ctx context.Context, in envelopeTelemetryInput) {
	events := in.res.telemetryEvents
	in.res.telemetryEvents = nil
	telemetryStart := in.s3.stageStart()
	if in.trace.Attempt != "" {
		emitAttemptTelemetry(ctx, in, events)
	} else if in.lockErr == nil {
		logEngineTelemetry(in.tel, ctx, in.identity, events...)
	}
	if in.s3 != nil && (in.trace.Attempt != "" || (in.lockErr == nil && len(events) > 0)) {
		in.s3.TelemetryMS = durationMS(time.Since(telemetryStart))
	}
}

func emitAttemptTelemetry(ctx context.Context, in envelopeTelemetryInput, events []TelemetryEvent) {
	observed := editLifecycleEvent(in.env, in.lockErr == nil && in.res.deferredDisplay)
	if errors.Is(in.lockErr, ErrLockTimeout) && !in.versionSpec.useV3Evidence {
		observed.DegradedReason = "lock_timeout"
		observed.LatencyMS = time.Since(in.start).Milliseconds()
	}
	rows := []TelemetryEvent{observed}
	completed := in.lockErr == nil && in.res.validatedV3Edit
	if completed {
		observed.Lifecycle, observed.EventSequence = telemetryCompleted, 2
		rows = append(rows, observed)
	}
	if in.lockErr == nil {
		rows = append(rows, events...)
	}
	lastSequence := observed.EventSequence
	timing := logEngineTelemetry(in.tel, ctx, in.trace, rows...)
	if timing.lastSequence < lastSequence && in.deliveryID != "" {
		reportTelemetryAttemptFailure(completed, timing.attempt)
	}
}

type finalizeEnvelopeInput struct {
	env             eventbus.EnvelopeV2
	hostSpec        hostSpec
	s3              *S3Diagnostic
	hostOut         eventbus.HostOutput
	res             ProcessResult
	exitCode        int
	lockErr         error
	observedAttempt bool
	start           time.Time
}

func finalizeEnvelopeResult(ctx context.Context, e *Engine, in finalizeEnvelopeInput) (ProcessResult, error) {
	if errors.Is(in.lockErr, ErrLockTimeout) {
		failed, err := eventLockTimeout(e, ctx, in.env, in.start, in.observedAttempt)
		if in.s3 != nil {
			in.s3.degrade(e.opts.RepoRoot, in.env, "session_lock", "session_lock_timeout")
			failed.Envelope = in.env
			failed.S3Diagnostic = in.s3
			failed.LockTimedOut = true
		}
		return failed, err
	}
	if in.lockErr != nil {
		return in.res, in.lockErr
	}
	if fsmStateHandlers[in.env.FSMTrigger].gcExpiredOnSuccess {
		if _, gcErr := e.store.GCExpiredContext(ctx, DefaultSessionTTL); gcErr != nil {
			fmt.Fprintf(os.Stderr, "fsm: gc expired sessions: %v\n", gcErr)
		}
	}
	renderStart := in.s3.stageStart()
	stdout, fmtErr := in.hostSpec.formatResponse(in.env.RawEvent, in.hostOut)
	if in.s3 != nil {
		in.s3.HostRenderMS = durationMS(time.Since(renderStart))
	}
	if fmtErr != nil {
		return in.res, fmtErr
	}
	in.res.HostOutput = in.hostOut
	in.res.StdoutJSON = stdout
	in.res.ExitCode = in.exitCode
	in.res.LatencyMS = time.Since(in.start).Milliseconds()
	return in.res, nil
}

func eventLockTimeout(e *Engine, ctx context.Context, env eventbus.EnvelopeV2, start time.Time, observedAttempt bool) (ProcessResult, error) {
	hostSpec := resolveHostSpec(env.Host)
	versionSpec := resolveSessionVersionSpec(e.store.version)
	// A delivery decision must wait for the authoritative ledger. Preserve the
	// legacy no-injection behavior on other timed-out events.
	if versionSpec.useV3Evidence || (fsmStateHandlers[env.FSMTrigger].failClosedAgentLock &&
		!hostSpec.isDelivery()) {
		return ProcessResult{}, fmt.Errorf("%w: %w", ErrSessionState, ErrLockTimeout)
	}
	if !observedAttempt {
		emitEngineTelemetry(e, ctx, env, TelemetryEvent{
			Host:           env.Host,
			FSMState:       env.FSMTrigger,
			RawEvent:       env.RawEvent,
			DegradedReason: "lock_timeout",
			LatencyMS:      time.Since(start).Milliseconds(),
		})
	}
	stdout := []byte("{}")
	if hostSpec.timeoutStdout != "" {
		stdout = []byte(hostSpec.timeoutStdout)
	}
	if hostSpec.timeoutAllowEvents[env.RawEvent] {
		stdout = []byte(`{"decision":"allow"}`)
	}
	return ProcessResult{
		Envelope:     env,
		StdoutJSON:   stdout,
		ExitCode:     hostSpec.timeoutExitCode,
		LockTimedOut: true,
		S4L2Status:   "not_enabled",
		LatencyMS:    time.Since(start).Milliseconds(),
	}, nil
}

func emitEngineTelemetry(e *Engine, ctx context.Context, env eventbus.EnvelopeV2, events ...TelemetryEvent) {
	logEngineTelemetry(e.telemetry, ctx, engineTelemetryIdentity(e.opts.RepoRoot, env), events...)
}

func engineTelemetryIdentity(repoRoot string, env eventbus.EnvelopeV2) TelemetryIdentity {
	identity := TelemetryIdentity{Session: env.ContextID, Repo: repoRoot}
	if env.SessionID == env.Host+"-default-session" {
		identity.Session = ""
	}
	return identity
}

func logEngineTelemetry(tel *TelemetryLogger, ctx context.Context, identity TelemetryIdentity, events ...TelemetryEvent) TelemetryTiming {
	timing, err := tel.Log(ctx, identity, events...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "telemetry: %s wait_us=%d held_us=%d\n",
			strings.ReplaceAll(err.Error(), "\n", ","), timing.LockWait.Microseconds(), timing.LockHeld.Microseconds())
	}
	return timing
}

func reportTelemetryAttemptFailure(completed bool, attempt telemetryAttemptBinding) {
	if attempt.KeyGen == 0 {
		fmt.Fprintln(os.Stderr, "telemetry attempt: observed=true sink_write_failed=true identity_unavailable=true")
		return
	}
	fmt.Fprintf(os.Stderr, "telemetry attempt: observed=true completed=%t sink_write_failed=true host=%s scope=%s key_gen=%d operation_key=%s attempt_id=%s\n",
		completed, attempt.Host, attempt.Scope, attempt.KeyGen, attempt.OperationKey, attempt.AttemptID)
}

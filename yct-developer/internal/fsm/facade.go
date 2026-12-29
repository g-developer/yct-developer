// Package fsm implements the 6-act SessionFSM (S0..S5), telemetry, session ledger,
// deterministic fingerprinting, intent matching, and V3 evidence reconciliation.
package fsm

import (
	"context"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/intent"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/reconcile"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/telemetry"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
)

// Type aliases preserving 100% of external symbols across subpackages.
type (
	TelemetryEvent             = telemetry.TelemetryEvent
	TelemetryIdentity          = telemetry.TelemetryIdentity
	TelemetryLogger            = telemetry.TelemetryLogger
	TelemetryTiming            = telemetry.TelemetryTiming
	TelemetryDomain            = telemetry.TelemetryDomain
	TelemetryEpoch             = telemetry.TelemetryEpoch
	TelemetryDigest            = telemetry.TelemetryDigest
	EntityHealthReport         = telemetry.EntityHealthReport
	TelemetryAttemptRef        = telemetry.TelemetryAttemptRef
	TelemetryOpportunity       = telemetry.TelemetryOpportunity
	TelemetryPartition         = telemetry.TelemetryPartition
	TelemetryReconcileInput    = telemetry.TelemetryReconcileInput
	TelemetryReceipt           = telemetry.TelemetryReceipt
	TelemetryReconcileReport   = telemetry.TelemetryReconcileReport
	TelemetryReconciledAttempt = telemetry.TelemetryReconciledAttempt

	RepoProfileV2           = state.RepoProfileV2
	TokenBudgetV2           = state.TokenBudgetV2
	TurnChargeV2            = state.TurnChargeV2
	RuleInstanceV2          = state.RuleInstanceV2
	SiteObservationV2       = state.SiteObservationV2
	FileFingerprintStateV2  = state.FileFingerprintStateV2
	PendingInjectionV2      = state.PendingInjectionV2
	CooldownEntryV2         = state.CooldownEntryV2
	StopGuardV2             = state.StopGuardV2
	SessionStateV2          = state.SessionStateV2
	SessionStore            = state.SessionStore
	TieredObligationSummary = state.TieredObligationSummary
	TrackBObligationRow     = state.TrackBObligationRow
	TrackBResolveResult     = state.TrackBResolveResult
	S3Diagnostic            = state.S3Diagnostic
	BlobFingerprintResult   = state.BlobFingerprintResult
	SiteDeltaResult         = state.SiteDeltaResult
	ChangeClass             = state.ChangeClass

	S4Classification    = intent.S4Classification
	L2EvidenceCandidate = intent.L2EvidenceCandidate
)

// Exported constants preserved across telemetry, state, and intent.
const (
	MaxTelemetryRecordBytes = telemetry.MaxTelemetryRecordBytes
	MaxTelemetryFileBytes   = telemetry.MaxTelemetryFileBytes

	OutcomeDetected         = telemetry.OutcomeDetected
	OutcomeShown            = telemetry.OutcomeShown
	OutcomePrevented        = telemetry.OutcomePrevented
	OutcomeAdopted          = telemetry.OutcomeAdopted
	OutcomeIgnored          = telemetry.OutcomeIgnored
	OutcomeIrrelevant       = telemetry.OutcomeIrrelevant
	OutcomeNAFalsePositive  = telemetry.OutcomeNAFalsePositive
	OutcomeBudgetSuppressed = telemetry.OutcomeBudgetSuppressed
	OutcomeUnknown          = telemetry.OutcomeUnknown

	TelemetrySession   = telemetry.TelemetrySession
	TelemetryRepo      = telemetry.TelemetryRepo
	TelemetryOperation = telemetry.TelemetryOperation
	TelemetryAttempt   = telemetry.TelemetryAttempt

	SessionSchemaVersion = state.SessionSchemaVersion
	DefaultFlockTimeout  = state.DefaultFlockTimeout
	DefaultSessionTTL    = state.DefaultSessionTTL
	SessionExpand        = state.SessionExpand
	SessionV3            = state.SessionV3
	SessionLegacy        = state.SessionLegacy
	SessionV3Isolated    = state.SessionV3Isolated
	SessionVersionEnv    = state.SessionVersionEnv

	ParseStatusOK          = state.ParseStatusOK
	ParseStatusSyntaxError = state.ParseStatusSyntaxError
	ParseStatusPartial     = state.ParseStatusPartial
	ParseStatusUnparsed    = state.ParseStatusUnparsed

	S4L2Enabled = intent.S4L2Enabled
)

// Exported errors preserved across telemetry and state.
var (
	ErrTelemetryEnum       = telemetry.ErrTelemetryEnum
	ErrTelemetryPayload    = telemetry.ErrTelemetryPayload
	ErrTelemetryBudget     = telemetry.ErrTelemetryBudget
	ErrTelemetryLock       = telemetry.ErrTelemetryLock
	ErrTelemetryAccess     = telemetry.ErrTelemetryAccess
	ErrTelemetryPermission = telemetry.ErrTelemetryPermission
	ErrTelemetryCorrupt    = telemetry.ErrTelemetryCorrupt
	ErrTelemetryShortWrite = telemetry.ErrTelemetryShortWrite
	ErrTelemetryWrite      = telemetry.ErrTelemetryWrite
	ErrTelemetryKey        = telemetry.ErrTelemetryKey
	ErrTelemetryKeyIO      = telemetry.ErrTelemetryKeyIO

	ErrLockTimeout            = state.ErrLockTimeout
	ErrSessionVersionMismatch = state.ErrSessionVersionMismatch
	ErrSessionState           = state.ErrSessionState
	ErrSessionNotFound        = state.ErrSessionNotFound
)

// telemetry wrappers.

func NewTelemetryLogger(stateRoot string) *TelemetryLogger {
	return telemetry.NewTelemetryLogger(stateRoot)
}

func HashIdentifier(raw string) string {
	return telemetry.HashIdentifier(raw)
}

func WithTelemetryDeadline(ctx context.Context, deadline time.Time) context.Context {
	return telemetry.WithTelemetryDeadline(ctx, deadline)
}

func EvaluateEntityHealth(entityID string, events []TelemetryEvent, hasSecondSignal bool) EntityHealthReport {
	return telemetry.EvaluateEntityHealth(entityID, events, hasSecondSignal)
}

func DerivePlaybookOutcome(shown, editedRelatedFiles bool, linkedCardFired, linkedCardResolved bool) string {
	return telemetry.DerivePlaybookOutcome(shown, editedRelatedFiles, linkedCardFired, linkedCardResolved)
}

func WithTelemetryAttempt(ctx context.Context, deliveryID string) context.Context {
	return telemetry.WithTelemetryAttempt(ctx, deliveryID)
}

func ReconcileTelemetry(ctx context.Context, input TelemetryReconcileInput, paths []string) (TelemetryReconcileReport, error) {
	return telemetry.ReconcileTelemetry(ctx, input, paths)
}

// intent wrappers.

func ClassifyS4Error(rawOutput string) (S4Classification, bool) {
	return intent.ClassifyS4Error(rawOutput)
}

func MatchS4LocalCards(cls S4Classification, cards []tokenize.CardV2, repoLangs []string) []tokenize.CardV2 {
	return intent.MatchS4LocalCards(cls, cards, repoLangs)
}

func QueryS4L2Guarded(l2Enabled bool, candidates []L2EvidenceCandidate, repoLangs []string, unlockedLayers map[string]bool) ([]L2EvidenceCandidate, string) {
	return intent.QueryS4L2Guarded(l2Enabled, candidates, repoLangs, unlockedLayers)
}

// reconcile wrappers.

func ResolveManualAck(st *SessionStateV2, entityID, scopeKey string) error {
	return reconcile.ResolveManualAck(st, entityID, scopeKey)
}

// Internal compatibility aliases and wrappers used by fsm*.go and root package tests.
type (
	telemetryAttemptBinding = telemetry.TelemetryAttemptBinding
	telemetryDeadlineKey    = telemetry.TelemetryDeadlineKey

	s3SessionLockKey  = state.S3SessionLockKey
	s3SessionLock     = state.S3SessionLock
	s3FileObservation = state.S3FileObservation
	v3Observation     = state.V3Observation
	v3FileEvidence    = state.V3FileEvidence
	v3TopologyIssue   = state.V3TopologyIssue
	v3Issue           = state.V3Issue
	v3Operation       = state.V3Operation
	v3Resolution      = state.V3Resolution

	v3FileImage = fingerprints.V3FileImage
	v3LockView  = fingerprints.V3LockView

	workspaceEditTarget   = evidence.WorkspaceEditTarget
	preEditObservation    = evidence.PreEditObservation
	ruleInstanceLedger    = evidence.RuleInstanceLedger
	ruleInstanceUpsert    = evidence.RuleInstanceUpsert
	codeTransitionMatcher = evidence.CodeTransitionMatcher
	contractPathRule      = evidence.ContractPathRule
)

const (
	telemetryCompleted = telemetry.TelemetryCompleted

	s3LockAdmission              = state.S3LockAdmission
	s3TopologyPrepare            = state.S3TopologyPrepare
	s3ViewRecheck                = state.S3ViewRecheck
	s3ViewRecheckLimit           = state.S3ViewRecheckLimit
	removed                      = state.ChangeRemoved
	emptyLocalSnapshotGeneration = evidence.EmptyLocalSnapshotGeneration
)

func editTelemetryIdentity(base TelemetryIdentity, env eventbus.EnvelopeV2, deliveryID string) TelemetryIdentity {
	return telemetry.EditTelemetryIdentity(base, env, deliveryID)
}

func editLifecycleEvent(env eventbus.EnvelopeV2, deferred bool) TelemetryEvent {
	return telemetry.EditLifecycleEvent(env, deferred)
}

func telemetryAttemptFrom(ctx context.Context) string {
	return telemetry.TelemetryAttemptFrom(ctx)
}

func isTrackBID(id string) bool {
	return state.IsTrackBID(id)
}

func trackBFileFromAnchor(anchor string) string {
	return state.TrackBFileFromAnchor(anchor)
}

func countOpenTrackB(st *SessionStateV2) int {
	return state.CountOpenTrackB(st)
}

func formatTrackBNotice(opts EngineOptions, storeVersion string, env eventbus.EnvelopeV2, shown, total int) string {
	return state.FormatTrackBNotice(opts.RepoRoot, opts.StateRoot, storeVersion, env, shown, total)
}

// Package fsm implements the 6-act SessionFSM (S0..S5), telemetry, session ledger,
// deterministic fingerprinting, intent matching, and V3 evidence reconciliation.
package fsm

import (
	"context"
	"os"
	"time"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/evidence"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/fingerprints"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/intent"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/reconcile"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/state"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/telemetry"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/tokenize"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/worktree"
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

// state wrappers.

func NewDefaultSessionState(host, sessionID, contextID, repoRootHash, generationID string, profile RepoProfileV2) SessionStateV2 {
	return state.NewDefaultSessionState(host, sessionID, contextID, repoRootHash, generationID, profile)
}

func RepoRootHash(repoRoot string) string {
	return state.RepoRootHash(repoRoot)
}

func CollisionFreeSessionFilename(host, contextID, repoRootHash string) string {
	return state.CollisionFreeSessionFilename(host, contextID, repoRootHash)
}

func DefaultStateRoot() (string, error) {
	return state.DefaultStateRoot()
}

func NewSessionStore(stateRoot string, tel *TelemetryLogger) (*SessionStore, error) {
	return state.NewSessionStore(stateRoot, tel)
}

func NewVersionedSessionStore(stateRoot string, tel *TelemetryLogger, option string) (*SessionStore, error) {
	return state.NewVersionedSessionStore(stateRoot, tel, option)
}

func CooldownKey(contextID, entityID, scopeKey string) string {
	return state.CooldownKey(contextID, entityID, scopeKey)
}

func ParseSessionVersion(option string) (string, error) {
	return state.ParseSessionVersion(option)
}

func ParseTrackBAnchor(anchor string) (file, section string, lineStart, lineEnd int, ok bool) {
	return state.ParseTrackBAnchor(anchor)
}

func ResolveTrackBObligations(ctx context.Context, store *SessionStore, host, contextID, repoRoot string, resolutions []crosslang.AnchorObligationResolution) (TrackBResolveResult, error) {
	return state.ResolveTrackBObligations(ctx, store, host, contextID, repoRoot, resolutions)
}

func WithS3CLIStart(ctx context.Context, start time.Time) context.Context {
	return state.WithS3CLIStart(ctx, start)
}

// fingerprints wrappers.

func SiteScopeKey(s SiteObservationV2) string {
	return state.SiteScopeKey(s)
}

func BlobSHA256(data []byte) string {
	return state.BlobSHA256(data)
}

func ExtractFileSitesCached(stateRoot, repoRootHash, rel string, src []byte) BlobFingerprintResult {
	return fingerprints.ExtractFileSitesCached(stateRoot, repoRootHash, rel, src)
}

func ExtractFileSitesWithTxResolver(stateRoot, repoRootHash, rel string, src []byte, txResolver *analyzer.TxPackageResolver) BlobFingerprintResult {
	return fingerprints.ExtractFileSitesWithTxResolver(stateRoot, repoRootHash, rel, src, txResolver)
}

func ExtractFileSites(rel string, src []byte) BlobFingerprintResult {
	return fingerprints.ExtractFileSites(rel, src)
}

func ReconcileFileObservation(prev *FileFingerprintStateV2, next BlobFingerprintResult, pre *BlobFingerprintResult, currentTurn int) (FileFingerprintStateV2, SiteDeltaResult) {
	return fingerprints.ReconcileFileObservation(prev, next, pre, currentTurn)
}

func MigrateFileRename(st *SessionStateV2, oldRel, newRel string) int {
	return fingerprints.MigrateFileRename(st, oldRel, newRel)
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

	s3SessionLockKey    = state.S3SessionLockKey
	s3SessionLock       = state.S3SessionLock
	s3FileObservation   = state.S3FileObservation
	v3Observation       = state.V3Observation
	v3FileEvidence      = state.V3FileEvidence
	v3TopologyIssue     = state.V3TopologyIssue
	v3Issue             = state.V3Issue
	v3Operation         = state.V3Operation
	v3Resolution        = state.V3Resolution

	v3FileImage = fingerprints.V3FileImage
	v3LockView  = fingerprints.V3LockView

	workspaceEditTarget  = evidence.WorkspaceEditTarget
	preEditObservation   = evidence.PreEditObservation
	ruleInstanceLedger   = evidence.RuleInstanceLedger
	ruleInstanceUpsert   = evidence.RuleInstanceUpsert
	codeTransitionMatcher = evidence.CodeTransitionMatcher
	contractPathRule     = evidence.ContractPathRule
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

func newS3Diagnostic(ctx context.Context, version string, env eventbus.EnvelopeV2, start time.Time) (*S3Diagnostic, time.Time) {
	return state.NewS3Diagnostic(ctx, version, env, start)
}

func durationMS(d time.Duration) *float64 {
	return state.DurationMS(d)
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

func syncSessionFile(f *os.File) error {
	return state.SyncSessionFile(f)
}

func writeSessionAtomic(ctx context.Context, path string, payload any) error {
	return state.WriteSessionAtomic(ctx, path, payload)
}

func readSessionFile(path string) (SessionStateV2, bool, error) {
	return state.ReadSessionFile(path)
}

func cardCanBlockSite(card tokenize.CardV2, site SiteObservationV2) bool {
	return state.CardCanBlockSite(card, site)
}

func containsStr(sl []string, target string) bool {
	return state.ContainsStr(sl, target)
}

func localEventPath(configuredRoot, root, name string) string {
	return state.LocalEventPath(configuredRoot, root, name)
}

func newDiskTxResolver(repoRoot, hintRel string) *analyzer.TxPackageResolver {
	return fingerprints.NewDiskTxResolver(repoRoot, hintRel)
}

func collectDiskDependentTxGoFiles(repoRoot string, classifier *analyzer.RepoFileClassifier, changes []worktree.DirtyChange) []string {
	return fingerprints.CollectDiskDependentTxGoFiles(repoRoot, classifier, changes)
}

func newV3LockView(images map[string]v3FileImage) *v3LockView {
	return fingerprints.NewV3LockView(images)
}

func reanchorSiteInstances(st *SessionStateV2, oldSites, newSites []SiteObservationV2) {
	fingerprints.ReanchorSiteInstances(st, oldSites, newSites)
}

func resolveObservedSites(st *SessionStateV2, resolved []SiteObservationV2, reason string) {
	fingerprints.ResolveObservedSites(st, resolved, reason)
}

func loadSnapshot(root, path string) (tokenize.SnapshotV2, string, error) {
	return evidence.LoadSnapshot(root, path)
}

func minTime(a, b time.Time) time.Time {
	return evidence.MinTime(a, b)
}

func workspaceEditTargets(ctx context.Context, root string, env eventbus.EnvelopeV2) ([]workspaceEditTarget, error) {
	return evidence.WorkspaceEditTargets(ctx, root, env)
}

func workspaceObservationPaths(targets []workspaceEditTarget) []string {
	return evidence.WorkspaceObservationPaths(targets)
}

func checkS2HardContracts(ctx context.Context, root string, targets []workspaceEditTarget, resolvedPaths map[string]string, snap tokenize.SnapshotV2) string {
	return evidence.CheckS2HardContracts(ctx, root, targets, resolvedPaths, snap)
}

func applyS2SoftContracts(ctx context.Context, root string, targets []workspaceEditTarget, resolvedPaths map[string]string, snap tokenize.SnapshotV2, st *SessionStateV2) {
	evidence.ApplyS2SoftContracts(ctx, root, targets, resolvedPaths, snap, st)
}

func collectContractPathRules(cards []tokenize.CardV2) []contractPathRule {
	return evidence.CollectContractPathRules(cards)
}

func newV3Observation(e *Engine, in evidence.ObserveV3Input) (v3Observation, []crosslang.HighLevelSignal) {
	return evidence.ObserveV3(e.opts.RepoRoot, in)
}

func newRuleInstanceLedger(st *SessionStateV2) *ruleInstanceLedger {
	return evidence.NewRuleInstanceLedger(st)
}

func upsertRuleInstance(st *SessionStateV2, up ruleInstanceUpsert) *RuleInstanceV2 {
	return evidence.UpsertRuleInstance(st, up)
}

func recordDisplaySuppressed(st *SessionStateV2, entityType, entityID, scopeKey string) {
	evidence.RecordDisplaySuppressed(st, entityType, entityID, scopeKey)
}

func newCodeTransitionMatcher(cards []tokenize.CardV2) codeTransitionMatcher {
	return evidence.NewCodeTransitionMatcher(cards)
}

func takeV3Operations(st *SessionStateV2, env eventbus.EnvelopeV2, targets []workspaceEditTarget, configuredRoot, root string) (map[string]*v3Observation, map[string]v3FileImage) {
	return evidence.TakeV3Operations(st, env, targets, configuredRoot, root)
}

func recordV3Evidence(st *SessionStateV2, file string, before *v3Observation, after v3Observation, raw []crosslang.HighLevelSignal) []crosslang.TrackBAnchorObligation {
	return evidence.RecordV3Evidence(st, file, before, after, raw)
}

func markV3Unavailable(st *SessionStateV2, file string) {
	evidence.MarkV3Unavailable(st, file)
}

func attributedSites(before, after BlobFingerprintResult, st *SessionStateV2) SiteDeltaResult {
	return evidence.AttributedSites(before, after, st)
}

func coverageFor(o v3Observation, predicate string) archfacts.CoverageState {
	return evidence.CoverageFor(o, predicate)
}

func v3NeedsRefresh(st *SessionStateV2, snap tokenize.SnapshotV2) bool {
	return evidence.V3NeedsRefresh(st, snap)
}

func v3ResolvedBlocks(st *SessionStateV2) map[string]string {
	return evidence.V3ResolvedBlocks(st)
}

func v3StopRechecks(st *SessionStateV2, blocks map[string]string, observed map[string]bool) ([]string, bool) {
	return evidence.V3StopRechecks(st, blocks, observed)
}

func preEditDir(e *Engine, st *SessionStateV2) string {
	return evidence.PreEditDir(e.opts.StateRoot, e.repoRootHash, st)
}

func (c evidenceCoordinator) preEditDir(st *SessionStateV2) string {
	return preEditDir(c.engine, st)
}

func (e *Engine) scanGoLockPackage(dir string, images map[string]v3FileImage) fingerprints.V3LockPackage {
	return fingerprints.ScanGoLockPackage(e.opts.RepoRoot, dir, images)
}

func filterTxBoundarySites(sites []SiteObservationV2) []SiteObservationV2 {
	return reconcile.FilterTxBoundarySites(sites)
}

func checkAndConsumeBudget(st *SessionStateV2, tokens int, isNovelScene bool, isBlocking bool) (allowed bool, usedNovelty bool) {
	return reconcile.CheckAndConsumeBudget(st, tokens, isNovelScene, isBlocking)
}

func isCandidateAdapterPath(rel string) bool {
	return reconcile.IsCandidateAdapterPath(rel)
}

func isSourceParsableForTrackBClose(norm string, src []byte, goSQLParseOK bool) bool {
	return reconcile.IsSourceParsableForTrackBClose(norm, src, goSQLParseOK)
}

func reconcileFileTrackBObligationsWithLedger(ledger *ruleInstanceLedger, norm string, obs []crosslang.TrackBAnchorObligation, allowAutoClose bool, closeReason string) []crosslang.TrackBAnchorObligation {
	return reconcile.ReconcileFileTrackBObligationsWithLedger(ledger, norm, obs, allowAutoClose, closeReason)
}

func resolveFileTrackBDeleted(st *SessionStateV2, rel, reason string) {
	reconcile.ResolveFileTrackBDeleted(st, rel, reason)
}

func probeRepoProfile(repoRoot string) RepoProfileV2 {
	return reconcile.ProbeRepoProfile(repoRoot)
}

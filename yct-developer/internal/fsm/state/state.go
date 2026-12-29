package state

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/fsm/telemetry"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/eventbus"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// SessionSchemaVersion matches schemas/session-state.v2.json (`const: "2.1"`).
const SessionSchemaVersion = "2.1"

// DefaultFlockTimeout is the RFC §4.3.3 bounded flock ceiling (500 ms).
const DefaultFlockTimeout = 500 * time.Millisecond

// DefaultSessionTTL is the S0 lazy GC retention period (24 hours).
const DefaultSessionTTL = 24 * time.Hour

// ErrLockTimeout is returned when bounded flock acquisition expires without mutating state.
var ErrLockTimeout = errors.New("session state flock timeout")

// RepoProfileV2 captures detected repository stack metadata for SessionStateV2.
type RepoProfileV2 struct {
	Languages    []string `json:"languages"`
	Frameworks   []string `json:"frameworks"`
	Datastores   []string `json:"datastores"`
	PolicySHA256 string   `json:"policy_sha256"`
	BaseRef      string   `json:"base_ref"`
}

// TokenBudgetV2 implements the sliding-window (1,200 tok / 10 turns) + novelty reserve
// (first 3 unseen scenes x <= 300 tok) + compaction reset budget model (RFC §4.3.2 & §4.3.3).
type TokenBudgetV2 struct {
	WindowCharges                []TurnChargeV2 `json:"window_charges,omitempty"`
	WindowTurns                  int            `json:"window_turns"`
	WindowLimitTokens            int            `json:"window_limit_tokens"`
	WindowInjectedTokens         int            `json:"window_injected_tokens"`
	BlockingInjectedTokens       int            `json:"blocking_injected_tokens"`
	CurrentTurnInjectedTokens    int            `json:"current_turn_injected_tokens"`
	NoveltyReserveMaxScenes      int            `json:"novelty_reserve_max_scenes"`
	NoveltyReserveUsedScenes     int            `json:"novelty_reserve_used_scenes"`
	NoveltyReservePerSceneTokens int            `json:"novelty_reserve_per_scene_tokens"`
	CompactionResets             int            `json:"compaction_resets"`
	BudgetExhausted              bool           `json:"budget_exhausted"`
}

type TurnChargeV2 struct {
	Turn   int `json:"turn"`
	Tokens int `json:"tokens"`
}

// RuleInstanceV2 tracks a single rule/playbook instance with decoupled obligation_status vs display_state.
type RuleInstanceV2 struct {
	TrackBSeverity         string  `json:"track_b_severity,omitempty"`
	TrackBSummary          string  `json:"track_b_summary,omitempty"`
	TrackBPredicateID      string  `json:"track_b_predicate_id,omitempty"`
	TrackBPredicateVersion int     `json:"track_b_predicate_version,omitempty"`
	TrackBVerdict          string  `json:"track_b_verdict,omitempty"`
	TrackBOwner            string  `json:"track_b_owner,omitempty"`
	TrackBEvidence         string  `json:"track_b_evidence,omitempty"`
	TrackBResolutionNote   string  `json:"track_b_resolution_note,omitempty"`
	EntityType             string  `json:"entity_type"` // L0_core | L1_scene_playbook | L1_card | L2_evidence
	EntityID               string  `json:"entity_id"`
	ScopeKey               string  `json:"scope_key"`         // "session" or "rel_path::qualified_symbol::construct_identity"
	ObligationStatus       string  `json:"obligation_status"` // none | armed | open_required | resolved
	DisplayState           string  `json:"display_state"`     // DORMANT | ARMED | FIRED | RESOLVED | SUPPRESSED
	FiredCount             int     `json:"fired_count"`
	DisplaySuppressedCount int     `json:"display_suppressed_count"`
	LastTransitionAt       string  `json:"last_transition_at"`
	AutoResolvedReason     *string `json:"auto_resolved_reason"`
}

// SiteObservationV2 models a site-level fingerprint triple (rel_path, qualified_symbol, construct_identity).
type SiteObservationV2 struct {
	SiteID            string `json:"site_id"`
	RelPath           string `json:"rel_path"`
	QualifiedSymbol   string `json:"qualified_symbol"`
	ConstructIdentity string `json:"construct_identity"`
	Fingerprint       string `json:"fingerprint"`
	Confidence        string `json:"confidence"` // high | medium
	CleanAbsentCount  int    `json:"clean_absent_count"`
}

// FileFingerprintStateV2 tracks per-file parse_status and last trusted baseline (P0-C observation iron law).
type FileFingerprintStateV2 struct {
	BlobSHA256            string              `json:"blob_sha256"`
	ParseStatus           string              `json:"parse_status"` // ok | syntax_error | partial | unparsed
	LastTrustedBlobSHA256 *string             `json:"last_trusted_blob_sha256"`
	Sites                 []SiteObservationV2 `json:"sites"`
	UpdatedAtTurn         int                 `json:"updated_at_turn"`
}

// PendingInjectionV2 models one same-turn at-most-once deferred injection item (AGY PostToolUse -> PreInvocation).
type PendingInjectionV2 struct {
	TrackBNotice    bool     `json:"track_b_notice,omitempty"`
	InjectionID     string   `json:"injection_id"`
	EventDedupKey   string   `json:"event_dedup_key"`
	CreatedAtTurn   int      `json:"created_at_turn"`
	ValidTurn       int      `json:"valid_turn"`
	SameTurnOnly    bool     `json:"same_turn_only"`
	SourceEvent     string   `json:"source_event"`
	FSMState        string   `json:"fsm_state"`
	EntityIDs       []string `json:"entity_ids"`
	TokenEstimate   int      `json:"token_estimate"`
	PayloadMarkdown string   `json:"payload_markdown"`
	DeliveryState   string   `json:"delivery_state"`   // enqueued | emitted_to_stdout | dropped_turn_ended | dropped_budget | dropped_invalid_output
	HostConsumption string   `json:"host_consumption"` // unknown | observed_in_transcript
	EmittedAtStep   *int     `json:"emitted_at_step"`
}

// CooldownEntryV2 tracks display-only cooldown for `<context_id>|<entity_id>|<scope_key>`.
type CooldownEntryV2 struct {
	LastFiredTurn int    `json:"last_fired_turn"`
	CooldownScope string `json:"cooldown_scope"` // once_per_session | once_per_file | once_per_site | on_reintroduce
	RearmEligible bool   `json:"rearm_eligible"`
}

// StopGuardV2 tracks S5 Stop fast-path tree SHA, open_required_count, DEC-07 stop_mode, and dirty baseline.
type StopGuardV2 struct {
	LastWorktreeSHA         *string `json:"last_worktree_sha"`
	OpenRequiredCount       int     `json:"open_required_count"`
	StopMode                string  `json:"stop_mode"` // advisory (default per DEC-07) | enforce
	BaselineDirtyFilesCount int     `json:"baseline_dirty_files_count"`
	ContinuationCount       int     `json:"continuation_count"`
	LastStopDecision        string  `json:"last_stop_decision"` // allow | advisory_summary | continue | block | noop
}

// SessionStateV2 strictly conforms to schemas/session-state.v2.json (`additionalProperties: false`).
type SessionStateV2 struct {
	V3                    SessionV3Data                     `json:"-"`
	SchemaVersion         string                            `json:"schema_version"`
	SessionID             string                            `json:"session_id"`
	ContextID             string                            `json:"context_id"`
	Host                  string                            `json:"host"`
	RepoRootHash          string                            `json:"repo_root_hash"`
	KnowledgeGenerationID string                            `json:"knowledge_generation_id"`
	CreatedAt             string                            `json:"created_at"`
	UpdatedAt             string                            `json:"updated_at"`
	CurrentState          string                            `json:"current_state"`
	TurnIndex             int                               `json:"turn_index"`
	RepoProfile           RepoProfileV2                     `json:"repo_profile"`
	ActiveScenes          []string                          `json:"active_scenes"`
	TokenBudget           TokenBudgetV2                     `json:"token_budget"`
	RuleInstances         []RuleInstanceV2                  `json:"rule_instances"`
	FileFingerprints      map[string]FileFingerprintStateV2 `json:"file_fingerprints"`
	PendingInjections     []PendingInjectionV2              `json:"pending_injections"`
	CooldownRegistry      map[string]CooldownEntryV2        `json:"cooldown_registry"`
	StopGuard             StopGuardV2                       `json:"stop_guard"`
}

// SessionStore manages locked, 0600, atomic SessionStateV2 persistence under `<stateRoot>/sessions/`.
type SessionStore struct {
	StateRoot   string
	LockTimeout time.Duration
	Telemetry   *telemetry.TelemetryLogger
	version     string
}

// TieredObligationSummary breaks down open_required obligations across Track A & Track B severity tiers.
type TieredObligationSummary struct {
	BlockTrackA         int
	BlockTrackB         int
	AuditRequiredTrackA int
	AuditRequiredTrackB int
	DeferredTrackB      int
	AdvisoryTrackA      int
	AdvisoryTrackB      int
}

func (tb *TokenBudgetV2) AdvanceWindow(previousTurn, turn int) {
	recorded := 0
	for _, charge := range tb.WindowCharges {
		recorded += charge.Tokens
	}
	// Legacy states only record aggregate window tokens; attribute missing charges to previousTurn.
	if missing := tb.WindowInjectedTokens - recorded; missing > 0 {
		tb.RecordCharge(previousTurn, missing)
	}
	kept := tb.WindowCharges[:0]
	tb.WindowInjectedTokens = 0
	for _, charge := range tb.WindowCharges {
		if tb.WindowTurns <= 0 || charge.Turn > turn-tb.WindowTurns {
			kept = append(kept, charge)
			tb.WindowInjectedTokens += charge.Tokens
		}
	}
	tb.WindowCharges = kept
	tb.BudgetExhausted = tb.WindowInjectedTokens >= tb.WindowLimitTokens
}

// RecordCharge records or accumulates token consumption for turn.
func (tb *TokenBudgetV2) RecordCharge(turn, tokens int) {
	if n := len(tb.WindowCharges); n > 0 && tb.WindowCharges[n-1].Turn == turn {
		tb.WindowCharges[n-1].Tokens += tokens
		return
	}
	tb.WindowCharges = append(tb.WindowCharges, TurnChargeV2{Turn: turn, Tokens: tokens})
}

// NewDefaultSessionState initializes a valid SessionStateV2 with DEC-07 defaults (stop_mode="advisory").
func NewDefaultSessionState(host, sessionID, contextID, repoRootHash, generationID string, profile RepoProfileV2) SessionStateV2 {
	now := time.Now().UTC().Format(time.RFC3339)
	if len(sessionID) < 4 {
		sessionID = "sess-default"
	}
	if len(contextID) < 4 {
		contextID = sessionID
	}
	if len(generationID) < 4 {
		generationID = "v2-seed-g1"
	}
	if profile.Languages == nil {
		profile.Languages = []string{}
	}
	if profile.Frameworks == nil {
		profile.Frameworks = []string{}
	}
	if profile.Datastores == nil {
		profile.Datastores = []string{}
	}
	if len(profile.PolicySHA256) != 64 {
		sum := sha256.Sum256([]byte("default-policy"))
		profile.PolicySHA256 = hex.EncodeToString(sum[:])
	}
	if strings.TrimSpace(profile.BaseRef) == "" {
		profile.BaseRef = "HEAD"
	}
	return SessionStateV2{
		SchemaVersion:         SessionSchemaVersion,
		SessionID:             sessionID,
		ContextID:             contextID,
		Host:                  host,
		RepoRootHash:          repoRootHash,
		KnowledgeGenerationID: generationID,
		CreatedAt:             now,
		UpdatedAt:             now,
		CurrentState:          eventbus.StateS0SessionInit,
		TurnIndex:             0,
		RepoProfile:           profile,
		ActiveScenes:          []string{},
		TokenBudget: TokenBudgetV2{
			WindowTurns:                  10,
			WindowLimitTokens:            1200,
			WindowInjectedTokens:         0,
			BlockingInjectedTokens:       0,
			CurrentTurnInjectedTokens:    0,
			NoveltyReserveMaxScenes:      3,
			NoveltyReserveUsedScenes:     0,
			NoveltyReservePerSceneTokens: 300,
			CompactionResets:             0,
			BudgetExhausted:              false,
		},
		RuleInstances:     []RuleInstanceV2{},
		FileFingerprints:  map[string]FileFingerprintStateV2{},
		PendingInjections: []PendingInjectionV2{},
		CooldownRegistry:  map[string]CooldownEntryV2{},
		StopGuard: StopGuardV2{
			LastWorktreeSHA:         nil,
			OpenRequiredCount:       0,
			StopMode:                "advisory", // DEC-07 pilot default
			BaselineDirtyFilesCount: 0,
			ContinuationCount:       0,
			LastStopDecision:        "noop",
		},
	}
}

// RepoRootHash returns the deterministic SHA-256 hex digest of the canonical repository root path.
func RepoRootHash(repoRoot string) string {
	abs := repoRoot
	if a, err := filepath.Abs(repoRoot); err == nil {
		abs = a
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return hex.EncodeToString(sum[:])
}

// CollisionFreeSessionFilename computes `<host>-<base64RawURL(context_id)>-<repo_root_hash[:12]>.json`
// per RFC-001 v1.2.1 §4.3.3: strictly 1-to-1 collision-free with zero path traversal.
func CollisionFreeSessionFilename(host, contextID, repoRootHash string) string {
	encSID := base64.RawURLEncoding.EncodeToString([]byte(contextID))
	shortHash := repoRootHash
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	return fmt.Sprintf("%s-%s-%s.json", host, encSID, shortHash)
}

// DefaultStateRoot returns `~/.yct-dev` (never inside the user's Git repository).
func DefaultStateRoot() (string, error) {
	if env := strings.TrimSpace(os.Getenv("YCT_DEV_STATE_DIR")); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".yct-dev"), nil
}

// NewSessionStore constructs a SessionStore rooted at stateRoot (defaulting to `~/.yct-dev`).
func NewSessionStore(stateRoot string, tel *telemetry.TelemetryLogger) (*SessionStore, error) {
	return NewVersionedSessionStore(stateRoot, tel, "")
}

func NewVersionedSessionStore(stateRoot string, tel *telemetry.TelemetryLogger, option string) (*SessionStore, error) {
	version, err := ParseSessionVersion(option)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(stateRoot) == "" {
		var err error
		stateRoot, err = DefaultStateRoot()
		if err != nil {
			return nil, err
		}
	}
	return &SessionStore{
		StateRoot:   stateRoot,
		LockTimeout: DefaultFlockTimeout,
		Telemetry:   tel,
		version:     version,
	}, nil
}

// SessionsDir returns `<stateRoot>/sessions`.
func (s *SessionStore) SessionsDir() string {
	return filepath.Join(s.StateRoot, "sessions")
}

// SessionFilePath returns the collision-free session state JSON path.
func (s *SessionStore) SessionFilePath(host, contextID, repoRootHash string) string {
	return filepath.Join(s.SessionsDir(), CollisionFreeSessionFilename(host, contextID, repoRootHash))
}

// LockFilePath returns the companion `.lock` file path for bounded flock synchronization.
func (s *SessionStore) LockFilePath(host, contextID, repoRootHash string) string {
	return s.SessionFilePath(host, contextID, repoRootHash) + ".lock"
}

// WithSessionLock acquires an exclusive bounded flock on the session lockfile, loads existing state
// (or creates default via initFn), executes mutator, and atomically writes back on save==true.
// On flock timeout: NEVER mutates state, NEVER writes, returns ErrLockTimeout.
func (s *SessionStore) WithSessionLock(
	ctx context.Context,
	host, sessionID, contextID, repoRootHash string,
	initFn func() SessionStateV2,
	fn func(st *SessionStateV2) (save bool, err error),
) (SessionStateV2, error) {
	return SessionStoreOps{Store: s}.UpdateSession(ctx, SessionUpdateInput{
		Host:         host,
		SessionID:    sessionID,
		ContextID:    contextID,
		RepoRootHash: repoRootHash,
		InitFn:       initFn,
		Fn:           fn,
	})
}

type SessionStoreOps struct {
	Store *SessionStore
}

type SessionUpdateInput struct {
	Host            string
	SessionID       string
	ContextID       string
	RepoRootHash    string
	InitFn          func() SessionStateV2
	RequireExisting bool
	Fn              func(st *SessionStateV2) (save bool, err error)
}

func (o SessionStoreOps) UpdateSession(ctx context.Context, in SessionUpdateInput) (SessionStateV2, error) {
	name := CollisionFreeSessionFilename(in.Host, in.ContextID, in.RepoRootHash)
	if err := o.ProbeV3(name); err != nil {
		return SessionStateV2{}, err
	}
	var st SessionStateV2
	admission, _ := ctx.Value(S3SessionLockKey{}).(S3SessionLock)
	err := o.withFileLock(ctx, name, func() error {
		loaded, err := o.loadOrInitLocked(name, in, admission)
		if err != nil {
			return err
		}
		st = loaded
		NormalizeSessionMaps(&st)
		save, err := in.Fn(&st)
		if err != nil || !save {
			return err
		}
		return o.saveLockedSession(ctx, name, &st, admission)
	})
	if errors.Is(err, ErrLockTimeout) {
		if probeErr := o.ProbeV3(name); probeErr != nil {
			return st, probeErr
		}
	}
	return st, err
}

func (o SessionStoreOps) loadOrInitLocked(name string, in SessionUpdateInput, admission S3SessionLock) (SessionStateV2, error) {
	loadStart := admission.Timing.StageStart()
	st, exists, err := o.load(name, in.Host, in.ContextID, in.RepoRootHash)
	if admission.Timing != nil {
		admission.Timing.SessionLoadMS = DurationMS(time.Since(loadStart))
	}
	if err != nil {
		return SessionStateV2{}, err
	}
	if exists {
		return st, nil
	}
	if in.RequireExisting {
		return SessionStateV2{}, ErrSessionNotFound
	}
	if in.InitFn != nil {
		return in.InitFn(), nil
	}
	return NewDefaultSessionState(in.Host, in.SessionID, in.ContextID, in.RepoRootHash, "v2-seed-g1", RepoProfileV2{}), nil
}

func (o SessionStoreOps) saveLockedSession(ctx context.Context, name string, st *SessionStateV2, admission S3SessionLock) error {
	s := o.Store
	if admission.Timing != nil {
		commitStart := time.Now()
		defer func() { admission.Timing.SessionCommitMS = DurationMS(time.Since(commitStart)) }()
	}
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	st.SyncOpenRequiredCount()
	if s.version == SessionV3 {
		envelope, err := NewSessionV3(*st)
		if err != nil {
			return sessionStateError(SessionV3Path(s.StateRoot, name), err)
		}
		return commitSessionFile(ctx, SessionV3Path(s.StateRoot, name), envelope)
	}
	return commitSessionFile(ctx, filepath.Join(s.SessionsDir(), name), *st)
}

func commitSessionFile(ctx context.Context, path string, payload any) error {
	if err := WriteSessionAtomicContext(ctx, path, payload); err != nil {
		return sessionStateError(path, err)
	}
	return nil
}

func (o SessionStoreOps) withFileLock(ctx context.Context, name string, fn func() error) error {
	s := o.Store
	if err := ValidateSessionStatePath(name); err != nil {
		return err
	}
	admission, _ := ctx.Value(S3SessionLockKey{}).(S3SessionLock)
	if err := os.MkdirAll(s.SessionsDir(), 0o700); err != nil {
		return sessionStateError(s.SessionsDir(), err)
	}
	lockPath := filepath.Join(s.SessionsDir(), name+".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return sessionStateError(lockPath, err)
	}
	defer lockFile.Close()

	timeout, admitBy := effectiveFlockBudget(ctx, s.LockTimeout, admission.AdmitBy)
	waitStart := admission.Timing.StageStart()
	err = AcquireFlockBounded(lockFile.Fd(), timeout, admitBy)
	if admission.Timing != nil {
		admission.Timing.FlockWaitMS = DurationMS(time.Since(waitStart))
	}
	if err != nil {
		if errors.Is(err, ErrLockTimeout) {
			return err
		}
		return sessionStateError(lockPath, err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func effectiveFlockBudget(ctx context.Context, configured time.Duration, admitBy time.Time) (time.Duration, time.Time) {
	timeout := configured
	if timeout <= 0 {
		timeout = DefaultFlockTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
		if dl.Before(admitBy) {
			admitBy = dl
		}
	}
	return timeout, admitBy
}

func (o SessionStoreOps) ProbeV3(name string) error {
	s := o.Store
	if err := ValidateSessionStatePath(name); err != nil {
		return err
	}
	path := SessionV3Path(s.StateRoot, name)
	if s.version != SessionV3 {
		found, err := sessionFilePresent(path)
		if err != nil {
			return err
		}
		if found {
			return fmt.Errorf("%w: %s", ErrSessionVersionMismatch, path)
		}
	}
	return nil
}

func (o SessionStoreOps) load(name, host, contextID, repoRootHash string) (SessionStateV2, bool, error) {
	s := o.Store
	if err := ValidateSessionStatePath(name); err != nil {
		return SessionStateV2{}, false, err
	}
	path := SessionV3Path(s.StateRoot, name)
	found, err := sessionFilePresent(path)
	if err != nil {
		return SessionStateV2{}, false, err
	}
	if !found {
		st, legacyFound, racedV3, err := o.loadLegacyOrCheckRacedV3(name, path, host, contextID, repoRootHash)
		if err != nil || !racedV3 {
			return st, legacyFound, err
		}
	}
	if s.version != SessionV3 {
		return SessionStateV2{}, false, fmt.Errorf("%w: %s", ErrSessionVersionMismatch, path)
	}
	st, err := ReadSessionV3(path)
	if err != nil {
		return st, false, err
	}
	if err := CheckSessionIdentity(st, host, contextID, repoRootHash); err != nil {
		return SessionStateV2{}, false, sessionStateError(path, err)
	}
	return st, true, nil
}

func (o SessionStoreOps) loadLegacyOrCheckRacedV3(name, v3Path, host, contextID, repoRootHash string) (SessionStateV2, bool, bool, error) {
	s := o.Store
	legacyPath := filepath.Join(s.SessionsDir(), name)
	st, legacyFound, legacyErr := ReadLegacySession(legacyPath)
	// A first v3 commit may have raced the unlocked legacy read.
	found, err := sessionFilePresent(v3Path)
	if err != nil {
		return SessionStateV2{}, false, false, err
	}
	if found {
		return SessionStateV2{}, false, true, nil
	}
	if legacyErr != nil || !legacyFound {
		return st, legacyFound, false, legacyErr
	}
	if err := CheckSessionIdentity(st, host, contextID, repoRootHash); err != nil {
		return SessionStateV2{}, false, false, sessionStateError(legacyPath, err)
	}
	if s.version == SessionV3 {
		ImportLegacySession(&st)
	}
	return st, true, false, nil
}

package fsm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/g-developer/yct-developer-dist/yct-developer/v2/internal/archfacts"
)

const (
	SessionExpand     = "v2.1-expand"
	SessionV3         = "P3-V3"
	SessionLegacy     = "LEGACY-2.1"
	SessionV3Isolated = "P3-V3-ISOLATED"

	sessionV3SchemaVersion = "3.0"
	SessionVersionEnv      = "YCT_DEV_SESSION_VERSION"
)

var (
	ErrSessionVersionMismatch = errors.New("P3-V3-ISOLATED: DELIVERY: BLOCKED (VERSION_MISMATCH)")
	ErrSessionState           = errors.New("DELIVERY: BLOCKED (SESSION_STATE_INVALID)")
	ErrSessionNotFound        = errors.New("session not found")
)

func ParseSessionVersion(option string) (string, error) {
	if option == "" {
		option = os.Getenv(SessionVersionEnv)
	}
	switch strings.ToUpper(strings.TrimSpace(option)) {
	case "", "V2.1-EXPAND":
		return SessionExpand, nil
	case SessionV3:
		return SessionV3, nil
	default:
		return "", fmt.Errorf("invalid session version %q (want %s or %s)", option, SessionExpand, SessionV3)
	}
}

// The v3 envelope commits the runtime ledger and attributed observations together.
type sessionV3Envelope struct {
	SchemaVersion string               `json:"schema_version"`
	State         json.RawMessage      `json:"state"`
	Evidence      []v3FileEvidence     `json:"evidence"`
	Coverage      []archfacts.Coverage `json:"coverage"`
	Operations    []v3Operation        `json:"operations"`
}

func (s *SessionStore) Version() string {
	if s.version == SessionV3 {
		return SessionV3
	}
	return SessionLegacy
}

func (s *SessionStore) V3SessionFilePath(host, contextID, repoRootHash string) string {
	return sessionV3Path(s.StateRoot, CollisionFreeSessionFilename(host, contextID, repoRootHash))
}

func sessionV3Dir(stateRoot string) string {
	return filepath.Join(stateRoot, "sessions-v3")
}

func sessionV3Path(stateRoot, legacyName string) string {
	return filepath.Join(sessionV3Dir(stateRoot), strings.TrimSuffix(legacyName, ".json")+".v3.json")
}

func sessionStateError(path string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrSessionState, path, err)
}

func sessionFilePresent(path string) (bool, error) {
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, sessionStateError(path, err)
	}
	return true, nil
}

func strictSessionJSON(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("unexpected data after session JSON")
	}
	return nil
}

func readPersistedSession(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular session file")
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("session disappeared during read: %v", err)
	}
	return raw, err
}

func newerSessionMarker(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
		if key != "schema_version" {
			continue
		}
		version := strings.Trim(string(value), "\"")
		majorText, _, _ := strings.Cut(version, ".")
		major, err := strconv.Atoi(majorText)
		if version == SessionV3 || (err == nil && major >= 3) {
			return true
		}
	}
	return false
}

func readSessionV3(path string) (SessionStateV2, error) {
	var envelope sessionV3Envelope
	raw, err := readPersistedSession(path)
	if err == nil {
		err = strictSessionJSON(raw, &envelope)
	}
	if err == nil && (envelope.SchemaVersion != sessionV3SchemaVersion || envelope.State == nil ||
		envelope.Evidence == nil || envelope.Coverage == nil || envelope.Operations == nil) {
		err = errors.New("invalid v3 session envelope")
	}
	if err != nil {
		return SessionStateV2{}, sessionStateError(path, err)
	}
	st, err := decodeStoredSession(envelope.State)
	if err != nil {
		return st, sessionStateError(path, err)
	}
	st.v3 = sessionV3Data{envelope.Evidence, envelope.Coverage, envelope.Operations}
	if err := st.v3.validate(); err != nil {
		return st, sessionStateError(path, err)
	}
	return st, nil
}

func newSessionV3(st SessionStateV2) (sessionV3Envelope, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return sessionV3Envelope{}, err
	}
	return sessionV3Envelope{
		SchemaVersion: sessionV3SchemaVersion,
		State:         raw,
		Evidence:      emptySlice(st.v3.evidence),
		Coverage:      emptySlice(st.v3.coverage),
		Operations:    emptySlice(st.v3.operations),
	}, nil
}

func importLegacySession(st *SessionStateV2) {
	// The original file retains historical verdicts. They cannot close or
	// defer the imported ledger without v3 evidence of their own.
	for i := range st.RuleInstances {
		inst := &st.RuleInstances[i]
		legacyVerdict := inst.TrackBVerdict != "" || (inst.AutoResolvedReason != nil &&
			(*inst.AutoResolvedReason == "anchor_verified_safe" || *inst.AutoResolvedReason == "anchor_verified_violated"))
		if !legacyVerdict {
			continue
		}
		inst.ObligationStatus = "open_required"
		inst.DisplayState = "FIRED"
		inst.AutoResolvedReason = nil
		inst.TrackBVerdict = ""
		inst.TrackBOwner = ""
		inst.TrackBEvidence = ""
		inst.TrackBResolutionNote = ""
	}
	st.StopGuard.LastWorktreeSHA = nil
	st.StopGuard.LastStopDecision = "noop"
	st.StopGuard.ContinuationCount = 0
	st.DropUnemittedTurnInjections()
	st.SyncOpenRequiredCount()
}

func readLegacySession(path string) (SessionStateV2, bool, error) {
	raw, err := readPersistedSession(path)
	if os.IsNotExist(err) {
		return SessionStateV2{}, false, nil
	}
	if err != nil {
		return SessionStateV2{}, false, sessionStateError(path, err)
	}
	if newerSessionMarker(raw) {
		return SessionStateV2{}, false, fmt.Errorf("%w: newer state in legacy path %s", ErrSessionVersionMismatch, path)
	}
	st, err := decodeStoredSession(raw)
	if err != nil {
		return SessionStateV2{}, false, sessionStateError(path, err)
	}
	return st, true, nil
}

func decodeStoredSession(raw []byte) (SessionStateV2, error) {
	st, err := decodeSessionState(raw)
	if err != nil {
		return st, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return st, err
	}
	for _, key := range []string{
		"schema_version", "session_id", "context_id", "host", "repo_root_hash",
		"knowledge_generation_id", "created_at", "updated_at", "current_state",
		"turn_index", "repo_profile", "active_scenes", "token_budget", "rule_instances",
		"file_fingerprints", "pending_injections", "cooldown_registry", "stop_guard",
	} {
		if fields[key] == nil || bytes.Equal(fields[key], []byte("null")) {
			return st, fmt.Errorf("missing session field %q", key)
		}
	}
	if st.SchemaVersion != SessionSchemaVersion {
		return st, fmt.Errorf("unexpected runtime record version %q", st.SchemaVersion)
	}
	if _, err := time.Parse(time.RFC3339, st.UpdatedAt); err != nil {
		return st, fmt.Errorf("invalid updated_at: %w", err)
	}
	return st, nil
}

func checkSessionIdentity(st SessionStateV2, host, contextID, repoRootHash string) error {
	if st.Host != host || st.ContextID != contextID || st.RepoRootHash != repoRootHash {
		return errors.New("session identity does not match requested host, context, and repository")
	}
	return nil
}

func validateSessionStatePath(name string) error {
	if filepath.Base(name) != name {
		return sessionStateError(name, errors.New("invalid session filename"))
	}
	return nil
}
